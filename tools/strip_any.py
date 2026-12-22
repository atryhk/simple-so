#!/usr/bin/env python3
"""Strip wrapper: host strip if it reads the arch, else zig
objcopy, else zero the .comment section (inner Go builds are
already link-stripped with -s -w, so .comment is the residue;
arm64 inner.so has no host strip on x86 runners). Strict on
input and on outcome: missing/empty/non-ELF is a build
failure, and so is a strip that cannot be verified -- the
fallback must never silently ship an unstripped file."""
import os, shutil, struct, subprocess, sys


def check_elf(path):
    try:
        with open(path, "rb") as fh:
            head = fh.read(64)
    except OSError as exc:
        sys.exit("strip_any: cannot read %s: %s" % (path, exc))
    if len(head) < 64 or head[:4] != b"\x7fELF" or head[4] != 2:
        sys.exit("strip_any: %s is not an ELF64 file" % path)
    if os.path.getsize(path) == 0:
        sys.exit("strip_any: %s is empty" % path)


def zero_comment(path):
    """Zero the .comment section in place. Returns True only
    when the section table was parsed and .comment is absent
    or now zeroed; False on any structural surprise, so the
    caller can fail the build instead of shipping residue."""
    with open(path, "rb") as fh:
        data = bytearray(fh.read())
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return False
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if not e_shoff and not e_shnum:
        return True  # no section table: nothing left to strip
    if e_shentsize < 64 or not e_shnum or e_shstrndx >= e_shnum:
        return False
    if e_shoff + e_shnum * e_shentsize > len(data):
        return False

    def sh(i):
        off = e_shoff + i * e_shentsize
        name, typ = struct.unpack_from("<II", data, off)
        addr, offset, size = struct.unpack_from("<QQQ", data, off + 0x10)
        return name, typ, offset, size

    _, _, str_off, str_size = sh(e_shstrndx)
    if str_off + str_size > len(data):
        return False
    for i in range(e_shnum):
        name, typ, offset, size = sh(i)
        if name >= str_size:
            return False
        end = data.find(b"\0", str_off + name, str_off + str_size)
        if end < 0:
            return False
        if data[str_off + name:end] == b".symtab":
            return False  # unstripped outer: refuse, never ship symtab
        if data[str_off + name:end] == b".comment":
            if offset + size > len(data):
                return False
            data[offset:offset + size] = b"\0" * size
    with open(path, "wb") as fh:
        fh.write(data)
    return True


def main():
    if len(sys.argv) < 2:
        sys.exit("strip_any: no input file")
    path = sys.argv[-1]
    check_elf(path)
    for tool in ("strip", "llvm-strip", "aarch64-linux-gnu-strip"):
        exe = shutil.which(tool)
        if exe and subprocess.run([exe, "--strip-all", "-R", ".comment", path],
                                  capture_output=True).returncode == 0:
            check_elf(path)
            return
    zig = shutil.which("zig")
    if zig and subprocess.run([zig, "objcopy", "--strip-all", path, path + ".s"],
                              capture_output=True).returncode == 0:
        shutil.move(path + ".s", path)
        if not zero_comment(path):
            sys.exit("strip_any: %s .comment could not be verified zeroed" % path)
        check_elf(path)
        return
    if not zero_comment(path):
        sys.exit("strip_any: no strip tool worked and %s .comment "
                 "could not be verified zeroed; refusing to ship "
                 "an unstripped file" % path)
    check_elf(path)


if __name__ == "__main__":
    main()
