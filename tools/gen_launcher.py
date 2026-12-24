#!/usr/bin/env python3
"""Generate launcher duplicate copies from the canonical sources.

The repo stores each normal launcher once: launcher/app.py,
launcher/index.js and launcher/package.json. Every category
copy is generated here, in place, for CI validation and
release staging:

  - python/normal, node/normal: byte-identical duplicates
    (gitignored, never commit them).
  - python/retire, node/retire: the retire editions, i.e.
    the normal launcher with a header note and the
    standalone switch flipped on -- nothing else. The
    rewrite itself is done by the engine core (the payload
    is embedded there), so the retire file carries no
    payload of its own and can never drift from the normal
    logic again. These two ARE committed, so the retire
    edition stays fetchable by its repo path; CI regenerates
    and fails if the committed copy differs.

Run from anywhere:

    python3 tools/gen_launcher.py
"""
import pathlib
import shutil
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# generated path -> canonical source, both under launcher/
COPIES = {
    "python/normal/app.py": "app.py",
    "node/normal/index.js": "index.js",
    "node/normal/package.json": "package.json",
    "node/retire/package.json": "package.json",
}

PY_HEADER = """\
# ============================================================
# RETIRE EDITION of the simple launcher.
# Same settings header, update, load and start logic as the
# normal launcher -- this file is generated from it with one
# switch flipped (_STANDALONE = True below). Once the engine
# is truly up, the codec rewrites THIS file into the pure
# standalone Driftline game + image preview server matching
# the site's public face. No launcher backup is kept and the
# mtime is not backdated.
# Trade-off, stated plainly: after the rewrite, a restart
# runs only the game - the engine will NOT come back until
# you re-upload this launcher file. Settings typed into the
# header below therefore only live on disk for those first
# seconds; keep your own copy of this file somewhere safe.
# ============================================================

"""

JS_HEADER = """\
// ============================================================
// RETIRE EDITION of the simple launcher.
// Same settings header, update, load and start logic as the
// normal launcher -- this file is generated from it with one
// switch flipped (const STANDALONE = true below). Once the
// engine is truly up, the codec rewrites THIS file into the
// pure standalone Driftline game + image preview server
// matching the site's public face (a legacy app.js twin
// beside it is rewritten too, so the old entry name cannot
// resurrect the engine). No launcher backup is kept and the
// mtime is not backdated.
// Trade-off, stated plainly: after the rewrite, a restart
// runs only the game - the engine will NOT come back until
// you re-upload this launcher file. Settings typed into the
// header below therefore only live on disk for those first
// seconds; keep your own copy of this file somewhere safe.
// ============================================================

"""


def retire_edition(source_text, header, off, on, name):
    if source_text.count(off) != 1:
        raise SystemExit(
            "gen_launcher: %s must contain exactly one %r" % (name, off))
    return header + source_text.replace(off, on, 1)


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
    retire = (
        ("python/retire/app.py", "app.py", PY_HEADER,
         "_STANDALONE = False", "_STANDALONE = True"),
        ("node/retire/index.js", "index.js", JS_HEADER,
         "const STANDALONE = false;", "const STANDALONE = true;"),
    )
    for dst, src, header, off, on in retire:
        source = base / src
        if not source.is_file():
            print(f"missing canonical launcher: {source}", file=sys.stderr)
            return 1
        target = base / dst
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(retire_edition(
            source.read_text(), header, off, on, src))
        print(f"generated launcher/{dst} from launcher/{src} (retire)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
