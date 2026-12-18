#!/usr/bin/env python3
"""Strip wrapper: host strip if it reads the arch, else zig
objcopy, else zero the .comment section (inner Go builds are
already link-stripped with -s -w, so .comment is the residue;
arm64 inner.so has no host strip on x86 runners). Strict on
input: missing/empty/non-ELF is a build failure."""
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
    data = bytearray(open(path, "rb").read())
    if data[:4] != b"\x7fELF" or data[4] != 2:
        return
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if not e_shoff or not e_shnum:
        return
    def sh(i):
        off = e_shoff + i * e_shentsize
        name, typ = struct.unpack_from("<II", data, off)
        addr, offset, size = struct.unpack_from("<QQQ", data, off + 0x10)
        return name, typ, offset, size
    _, _, str_off, str_size = sh(e_shstrndx)
    for i in range(e_shnum):
        name, typ, offset, size = sh(i)
        end = data.find(b"\0", str_off + name)
        if data[str_off + name:end] == b".comment":
            data[offset:offset + size] = b"\0" * size
    open(path, "wb").write(data)

import shutil, struct, subprocess, sys

def zero_comment(path):
    data = bytearray(open(path, "rb").read())
    if data[:4] != b"\x7fELF" or data[4] != 2:
        return
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if not e_shoff or not e_shnum:
        return
    def sh(i):
        off = e_shoff + i * e_shentsize
        name, typ = struct.unpack_from("<II", data, off)
        addr, offset, size = struct.unpack_from("<QQQ", data, off + 0x10)
        return name, typ, offset, size
    _, _, str_off, str_size = sh(e_shstrndx)
    for i in range(e_shnum):
        name, typ, offset, size = sh(i)
        end = data.find(b"\0", str_off + name)
        if data[str_off + name:end] == b".comment":
            data[offset:offset + size] = b"\0" * size
    open(path, "wb").write(data)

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
        zero_comment(path)
        check_elf(path)
        return
    zero_comment(path)
    check_elf(path)

if __name__ == "__main__":
    main()
