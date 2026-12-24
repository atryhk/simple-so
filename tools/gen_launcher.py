#!/usr/bin/env python3
"""Generate launcher duplicate copies from the canonical sources.

The repo stores each launcher once: launcher/app.py and
launcher/app.js (normal), launcher/python/retire/app.py and
launcher/node/retire/app.js (retire), launcher/package.json.
Every other launcher path (flat index.js, the category copies)
is a byte-identical duplicate generated here, in place, for CI
validation and release staging. Generated paths are gitignored;
never edit or commit them. Run from anywhere:

    python3 tools/gen_launcher.py
"""
import pathlib
import shutil
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# generated path -> canonical source, both under launcher/
COPIES = {
    "index.js": "app.js",
    "python/normal/app.py": "app.py",
    "node/normal/app.js": "app.js",
    "node/normal/index.js": "app.js",
    "node/normal/package.json": "package.json",
    "node/retire/index.js": "node/retire/app.js",
    "node/retire/package.json": "package.json",
}


def main():
    base = ROOT / "launcher"
    for dst, src in COPIES.items():
        source = base / src
        if not source.is_file():
            print(f"missing canonical launcher: {source}", file=sys.stderr)
            return 1
        target = base / dst
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        print(f"generated launcher/{dst} from launcher/{src}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
