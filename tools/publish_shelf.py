#!/usr/bin/env python3
"""Sync the codec builds to the public shelf repository.

Clones the shelf, copies the two builds + manifest under
imgkit/assets/lib/ (isolated from the other kit's subtree,
which is never touched), commits and pushes. The token comes
from EDGE_TOKEN and reaches git through a credential helper
reading the environment: never in a URL, config or log line.
Missing token: exit 2 (the workflow warns and manual sync is
the established workaround). A shelf manifest newer than the
local build refuses the publish (exit 3): an old run rerun
must never downgrade the shelf. After pushing,
the published files are fetched back by commit and their
sha256 compared with the local builds.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

SHELF = "atryhk/edge-kit"
SUBDIR = os.path.join("imgkit", "assets", "lib")
FILES = ("libjpeg-x86_64.so", "libjpeg-aarch64.so", "manifest.json")


def run(cmd, cwd=None, env=None):
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def sha256(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def verify_published(src, commit):
    """Fetch the shelf files back by commit and compare hashes:
    a push that landed somewhere unexpected must not read as a
    successful publish."""
    base = ("https://raw.githubusercontent.com/%s/%s/%s/"
            % (SHELF, commit, SUBDIR.replace(os.sep, "/")))
    for name in FILES:
        want = sha256(os.path.join(src, name))
        last = None
        for attempt in range(5):
            try:
                with urllib.request.urlopen(base + name, timeout=30) as resp:
                    got = hashlib.sha256(resp.read()).hexdigest()
                if got == want:
                    break
                last = "hash mismatch"
            except Exception as exc:  # CDN propagation lag
                last = str(exc)
            time.sleep(3)
        else:
            print("shelf verify failed for %s: %s" % (name, last),
                  file=sys.stderr)
            return False
    print("shelf hashes verified at", commit[:12])
    return True


def manifest_version(path):
    """Strict build number from a manifest file, else None."""
    try:
        with open(path) as fh:
            value = json.load(fh).get("version")
    except Exception:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and 0 < value <= 999999999999:
        return value
    if isinstance(value, str):
        text = value.strip()
        if text.isascii() and text.isdigit() and len(text) <= 12:
            parsed = int(text)
            return parsed if parsed > 0 else None
    return None


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else "shelf"
    token = os.environ.get("EDGE_TOKEN", "")
    if not token:
        print("EDGE_TOKEN not configured; shelf NOT updated", file=sys.stderr)
        return 2
    for name in FILES:
        if not os.path.isfile(os.path.join(src, name)):
            print("missing build output:", name, file=sys.stderr)
            return 1
    # Local manifest self-consistency: entries must match the
    # .so files beside it, or a manual run could publish a
    # shelf whose manifest hashes point at nothing.
    try:
        with open(os.path.join(src, "manifest.json")) as fh:
            entries = json.load(fh).get("files")
        # Manifest files is a dict keyed by arch, not a list.
        if isinstance(entries, dict):
            entries = entries.values()
        by_name = {e.get("file"): e for e in entries}
        for name in FILES[:2]:
            entry = by_name[name]
            path = os.path.join(src, name)
            if entry.get("sha256") != sha256(path) or entry.get("size") != os.path.getsize(path):
                print("manifest entry mismatch for", name, file=sys.stderr)
                return 1
    except Exception as exc:
        print("local manifest self-check failed:", exc, file=sys.stderr)
        return 1
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    helper = ("!f() { echo username=x-access-token; "
              "echo password=$EDGE_TOKEN; }; f")
    with tempfile.TemporaryDirectory() as tmp:
        repo = os.path.join(tmp, "shelf")
        run(["git", "-c", "credential.helper=" + helper, "clone",
             "--depth", "1", "https://github.com/" + SHELF + ".git", repo],
            env=env)
        dest = os.path.join(repo, SUBDIR)
        os.makedirs(dest, exist_ok=True)
        # Monotonic gate: a rerun or late-finishing old run must
        # never downgrade the shelf. The cloned shelf manifest
        # is the authority; refusing here fails the job loudly
        # instead of publishing a rollback with green hashes.
        local_version = manifest_version(os.path.join(src, "manifest.json"))
        shelf_version = manifest_version(os.path.join(dest, "manifest.json"))
        if local_version is None:
            print("local manifest version unreadable; refusing to publish",
                  file=sys.stderr)
            return 1
        if shelf_version is None and any(
                os.path.isfile(os.path.join(dest, name))
                for name in FILES if name != "manifest.json"):
            # Library files without a manifest: the shelf is in
            # an inconsistent state and its version is unknowable;
            # publishing blind could downgrade it. A truly empty
            # subtree is the only bootstrap case.
            print("shelf has library files but no readable manifest; "
                  "refusing to publish blind", file=sys.stderr)
            return 3
        if shelf_version is not None and shelf_version > local_version:
            print("shelf already at %d, refusing to downgrade to %d"
                  % (shelf_version, local_version), file=sys.stderr)
            return 3
        if shelf_version is not None and shelf_version == local_version:
            # Same-version swap: allowed, never silent.
            try:
                with open(os.path.join(src, "manifest.json")) as fh:
                    local_files = json.load(fh).get("files")
                with open(os.path.join(dest, "manifest.json")) as fh:
                    shelf_files = json.load(fh).get("files")
            except Exception:
                local_files = shelf_files = None
            if local_files != shelf_files:
                print("warning: shelf already at %d with DIFFERENT "
                      "package hashes; same-version swap publishing"
                      % local_version, file=sys.stderr)
        for name in FILES:
            shutil.copyfile(os.path.join(src, name), os.path.join(dest, name))
        run(["git", "add", "--", SUBDIR], cwd=repo, env=env)
        if subprocess.run(["git", "diff", "--cached", "--quiet"],
                          cwd=repo, env=env).returncode == 0:
            print("shelf already current")
            commit = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, env=env,
                check=True, capture_output=True, text=True).stdout.strip()
            return 0 if verify_published(src, commit) else 1
        run(["git", "-c", "user.name=imgkit-ci",
             "-c", "user.email=ci@localhost",
             "commit", "-m", "imgkit: codec resource update"],
            cwd=repo, env=env)
        run(["git", "-c", "credential.helper=" + helper,
             "push", "origin", "HEAD:main"], cwd=repo, env=env)
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=repo, env=env,
            check=True, capture_output=True, text=True).stdout.strip()
    print("shelf updated:", SHELF, SUBDIR)
    return 0 if verify_published(src, commit) else 1


if __name__ == "__main__":
    sys.exit(main())
