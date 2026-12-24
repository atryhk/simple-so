#!/usr/bin/env python3
"""Write imgkit manifest.json for the two codec builds.

Each input is validated before it is listed: ELF magic,
64-bit class, little-endian data encoding, ET_DYN type, the
expected e_machine for its slot (an x86/arm argument swap must
fail here, not on a placeholder machine at download time), the
jpeg_status export marker the launchers check for, and a
plausible size. The manifest is the launchers' only
integrity source, so a self-consistent but wrong manifest is
the failure this guards against.
"""
import hashlib, json, os, sys

MACHINES = {"x86_64": 62, "aarch64": 183}
MIN_SIZE = 100 << 10
MAX_SIZE = 64 << 20


def entry(path, name, arch):
    size = os.path.getsize(path)
    if not MIN_SIZE <= size <= MAX_SIZE:
        sys.exit("make_manifest: %s size %d outside %d..%d"
                 % (path, size, MIN_SIZE, MAX_SIZE))
    with open(path, "rb") as fh:
        data = fh.read()
    head = data[:64]
    if len(head) < 20 or head[:4] != b"\x7fELF":
        sys.exit("make_manifest: %s is not an ELF file" % path)
    if head[4] != 2:
        sys.exit("make_manifest: %s is not a 64-bit ELF (class %d)"
                 % (path, head[4]))
    if head[5] != 1:
        sys.exit("make_manifest: %s is not little-endian (data %d)"
                 % (path, head[5]))
    e_type = int.from_bytes(head[16:18], "little")
    if e_type != 3:  # ET_DYN
        sys.exit("make_manifest: %s e_type %d, want ET_DYN (3)"
                 % (path, e_type))
    machine = int.from_bytes(head[18:20], "little")
    if machine != MACHINES[arch]:
        sys.exit("make_manifest: %s e_machine %d, want %s (%d)"
                 % (path, machine, arch, MACHINES[arch]))
    if b"jpeg_status" not in data[:1 << 20]:
        sys.exit("make_manifest: %s lacks the jpeg_status marker; "
                 "not the service codec" % path)
    return {"file": name, "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest()}


def main():
    if len(sys.argv) != 5:
        sys.exit("usage: make_manifest.py X86 ARM OUT VERSION")
    x86, arm, out, version = sys.argv[1:5]
    if not (version.isascii() and version.isdigit()) or len(version) > 12 or int(version) <= 0:
        sys.exit("make_manifest: version must be a positive build number")
    manifest = {"version": int(version),
                "files": {
        "x86_64": entry(x86, "libjpeg-x86_64.so", "x86_64"),
        "aarch64": entry(arm, "libjpeg-aarch64.so", "aarch64"),
    }}
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(out, "w") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print("manifest written:", out)


if __name__ == "__main__":
    main()
