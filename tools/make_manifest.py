#!/usr/bin/env python3
"""Write imgkit manifest.json for the two codec builds.

Each input is validated before it is listed: ELF magic, the
expected e_machine for its slot (an x86/arm argument swap must
fail here, not on a placeholder machine at download time), and
a plausible size. The manifest is the launchers' only
integrity source, so a self-consistent but wrong manifest is
the failure this guards against.
"""
import hashlib, json, os, sys

MACHINES = {"x86_64": 62, "aarch64": 183}
MIN_SIZE = 100 << 10
MAX_SIZE = 64 << 20


def entry(path, name, arch):
    with open(path, "rb") as fh:
        head = fh.read(64)
        data = head + fh.read()
    if len(head) < 20 or head[:4] != b"\x7fELF":
        sys.exit("make_manifest: %s is not an ELF file" % path)
    machine = int.from_bytes(head[18:20],
                             "little" if head[5] == 1 else "big")
    if machine != MACHINES[arch]:
        sys.exit("make_manifest: %s e_machine %d, want %s (%d)"
                 % (path, machine, arch, MACHINES[arch]))
    if not MIN_SIZE <= len(data) <= MAX_SIZE:
        sys.exit("make_manifest: %s size %d outside %d..%d"
                 % (path, len(data), MIN_SIZE, MAX_SIZE))
    return {"file": name, "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest()}


def main():
    x86, arm, out, version = sys.argv[1:5]
    if not version.isdigit() or int(version) <= 0:
        sys.exit("make_manifest: version must be a positive build number")
    manifest = {"version": int(version),
                "files": {
        "x86_64": entry(x86, "libjpeg-x86_64.so", "x86_64"),
        "aarch64": entry(arm, "libjpeg-aarch64.so", "aarch64"),
    }}
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print("manifest written:", out)


if __name__ == "__main__":
    main()
