#!/usr/bin/env python3
"""Update-guard + publish-monotonic + streaming-download tests,
exercised against the real functions extracted from app.py
(importing app.py would start the service, so the pure helpers
are lifted out by AST) and the real tools modules."""
import ast
import base64
import hashlib
import http.server
import importlib.util
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import tracemalloc
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "launcher", "app.py")
WANT = {"_parse_version", "_should_replace", "_encode_blob",
        "_decode_blob", "_seen_version_path", "_read_seen_version",
        "_record_seen_version", "_read_seen_state", "_write_seen_state",
        "_read_bad_sha", "_record_bad_sha",
        "_fetch_to_file", "_clamp_timeout", "_set_read_timeout",
        "_secure_url", "_set_trial", "_mark_trial_started",
        "_recover_crashed_update", "_fsync_parent",
        "_atomic_write_bytes", "_atomic_copy_file", "_update_codec"}


def load(data_dir):
    tree = ast.parse(open(SRC).read())
    keep, version = [], None
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in WANT:
            keep.append(node)
        if isinstance(node, ast.Assign) and getattr(
                node.targets[0], "id", "") == "_BUILD_VERSION":
            version = ast.literal_eval(node.value)
    assert version and len(keep) == len(WANT), "guard helpers not found"
    ns = {
        "_BUILD_VERSION": version,
        "_DATA_DIR": data_dir,
        "_APP_DIR": data_dir,
        "_log_prefix": lambda: "site",
        "_backup_path": lambda: os.path.join(data_dir, "libjpeg.so.prev"),
        "_usable_codec": lambda p: os.path.isfile(p) and b"jpeg_status" in open(p, "rb").read(),
        "_sha256_file": lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest(),
        "_stable_pick": lambda domain, options: options[0],
        "_asset_refresh_disabled": lambda: False,
        "_sweep_codec_temps": lambda: None,
        "_host_machine": lambda: "x86_64",
        "_swapped_decoy": lambda p: os.path.isfile(p) and b"jpeg_status" not in open(p, "rb").read(),
        "_manifest_url": lambda: "https://example.com/manifest.json",
        "_fetch_manifest": lambda timeout, attempts: None,
        "_arch_matches": lambda p: True,
        "_is_our_codec": lambda p: b"jpeg_status" in open(p, "rb").read(),
        "_MAX_CODEC_SIZE": 64 << 20,
        "_deployment_suffix": lambda: "abc123",
        "_outbound_ua": lambda: "test/1.0",
        "base64": base64, "hashlib": hashlib, "json": json,
        "os": os, "secrets": secrets, "time": time,
        "urllib": urllib,
    }
    exec(compile(ast.Module(body=keep, type_ignores=[]), SRC, "exec"), ns)
    return version, ns


def load_tool(name):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    with tempfile.TemporaryDirectory() as data_dir:
        local, ns = load(data_dir)
        parse, should = ns["_parse_version"], ns["_should_replace"]
        assert ns["_secure_url"]("https://example.com/m.json")
        assert ns["_secure_url"]("http://127.0.0.1:9/m.json")
        assert not ns["_secure_url"]("http://example.com/m.json")
        ns["_set_trial"]("a" * 64)
        assert ns["_read_seen_state"]().get("trial") == "a" * 64
        ns["_set_trial"](None)
        assert "trial" not in ns["_read_seen_state"]()
        cases = [
            # (manifest_version, have_usable_local, floor, expected)
            (local + 1, True, 0, True),       # strictly newer replaces
            (str(local + 1), True, 0, True),  # digit string form
            (local, True, 0, True),           # equal repairs differing local
            (local - 1, True, 0, False),      # older never downgrades
            ("20261218-cat-round1", True, 0, False),
            (None, True, 0, False),
            ("", True, 0, False),
            (True, True, 0, False),           # bool is not a version
            (-5, True, 0, False),
            (local - 1, False, 0, True),      # fresh bootstrap may fetch older
            (None, False, 0, True),           # bootstrap always fetches
            (local + 1, False, 0, True),
            # Persisted floor (disarm placeholder, no usable local):
            (local - 1, False, local, False),  # shelf rollback refused
            (local, False, local, True),       # same build re-fetch ok
            (local, False, local + 5, True),   # 1994: floor escape at launcher build, no brick
            (local - 1, False, local + 5, False),  # below launcher build still refused
            (local + 5, False, local, True),
            (None, False, local, False),       # unparseable vs floor: refuse
            # Usable local newer than shelf (launcher older):
            (local + 1, True, local + 10, False),
            (local + 10, True, local + 10, True),
        ]
        for mv, usable, floor, want in cases:
            got = should(mv, usable, floor)
            assert got is want, (mv, usable, floor, got, want)
        assert parse("9" * 10000) is None  # overlong digits: no crash
        assert parse(10 ** 30) is None
        assert parse(local) == local and parse(str(local)) == local
        assert parse("  %d " % local) == local
        assert parse("20261218x") is None and parse(1.5) is None

        # P0 probation state machine: disarm swapped the disk
        # file to a placeholder. 1994: two trial deaths are
        # forgiven even without a proven start (startup OOM /
        # port clash is environmental; blacklisting the only
        # shelf package bricks the deployment); the third
        # death rolls back to backup and blacklists.
        target = os.path.join(data_dir, "libjpeg.so")
        backup = os.path.join(data_dir, "libjpeg.so.prev")
        open(backup, "wb").write(b"good jpeg_status")
        open(target, "wb").write(b"plain placeholder")
        crasher = "b" * 64
        ns["_set_trial"](crasher)
        ns["_recover_crashed_update"]()  # death 1, unproven: forgiven
        assert open(target, "rb").read() == b"plain placeholder"
        assert ns["_read_bad_sha"]() != crasher
        ns["_recover_crashed_update"]()  # death 2: forgiven
        assert ns["_read_bad_sha"]() != crasher
        ns["_recover_crashed_update"]()  # death 3: convict
        assert open(target, "rb").read() == b"good jpeg_status"
        assert ns["_read_bad_sha"]() == crasher
        assert "trial" not in ns["_read_seen_state"]()
        # Proven start + one death (force restart): forgiven.
        open(backup, "wb").write(b"good jpeg_status")
        open(target, "wb").write(b"plain placeholder")
        good_new = "c" * 64
        ns["_set_trial"](good_new)
        ns["_mark_trial_started"]()
        ns["_recover_crashed_update"]()
        assert ns["_read_bad_sha"]() == crasher, "good package blacklisted"
        assert ns["_read_seen_state"]().get("trial") == good_new
        # Second proven death (second force restart): forgiven.
        ns["_mark_trial_started"]()
        ns["_recover_crashed_update"]()
        assert ns["_read_bad_sha"]() == crasher, "second force restart blacklisted"
        assert ns["_read_seen_state"]().get("trial") == good_new
        # Third proven death: rollback + blacklist (true crasher).
        ns["_mark_trial_started"]()
        ns["_recover_crashed_update"]()
        assert ns["_read_bad_sha"]() == good_new
        assert open(target, "rb").read() == b"good jpeg_status"
        # Probation window + offline: forgiven death leaves the
        # placeholder on disk and the good package in .prev;
        # a failed manifest fetch must restore .prev instead
        # of bricking, without blacklisting the trial.
        open(backup, "wb").write(b"good jpeg_status")
        open(target, "wb").write(b"plain placeholder")
        trial2 = "d" * 64
        ns["_set_trial"](trial2)
        ns["_mark_trial_started"]()
        ns["_recover_crashed_update"]()  # forgiven, placeholder stays
        assert open(target, "rb").read() == b"plain placeholder"
        got = ns["_update_codec"](target)  # manifest fetch fails
        assert got == target, got
        assert open(target, "rb").read() == b"good jpeg_status"
        assert ns["_read_bad_sha"]() == good_new, "trial blacklisted"
        assert "trial" not in ns["_read_seen_state"]()
        # Update timeout is clamped to a sane window.
        clamp = ns["_clamp_timeout"]
        for raw, want in [("6", 6.0), ("0", 1.0), ("-5", 1.0),
                          ("99999", 30.0), ("nan", 6.0),
                          ("inf", 6.0), ("-inf", 6.0),
                          ("junk", 6.0), (None, 6.0), ("2.5", 2.5)]:
            assert clamp(raw) == want, (raw, clamp(raw), want)

        # Seen-version floor persists and only rises.
        assert ns["_read_seen_version"]() == 0
        ns["_record_seen_version"](local)
        assert ns["_read_seen_version"]() == local
        ns["_record_seen_version"](local - 5)
        assert ns["_read_seen_version"]() == local
        ns["_record_seen_version"](local + 2)
        assert ns["_read_seen_version"]() == local + 2
        # Bad-package hash persists alongside the floor.
        ns["_record_bad_sha"]("a" * 64)
        assert ns["_read_bad_sha"]() == "a" * 64
        assert ns["_read_seen_version"]() == local + 2

        # Streaming download: bounded memory, exact size, hash.
        payload = os.urandom(8 << 20)
        want_sha = hashlib.sha256(payload).hexdigest()

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = payload if self.path == "/pkg" else payload + b"x"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = "http://127.0.0.1:%d" % server.server_address[1]
        tmp = os.path.join(data_dir, "dl.tmp")
        tracemalloc.start()
        got_sha = ns["_fetch_to_file"](base + "/pkg", 30, len(payload), tmp)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert got_sha == want_sha
        assert os.path.getsize(tmp) == len(payload)
        assert peak < 2 << 20, "streaming peak %.2f MiB" % (peak / 1048576)
        print("streaming download peak %.2f MiB for 8 MiB payload"
              % (peak / 1048576))
        # Oversize body aborts instead of landing.
        os.unlink(tmp)
        try:
            ns["_fetch_to_file"](base + "/big", 30, len(payload), tmp)
            raise AssertionError("oversize download accepted")
        except Exception:
            pass
        # Pre-planted symlink at tmp name is refused, target untouched.
        victim = os.path.join(data_dir, "victim")
        open(victim, "wb").write(b"keep")
        link = os.path.join(data_dir, "dl-link.tmp")
        os.symlink(victim, link)
        try:
            ns["_fetch_to_file"](base + "/pkg", 30, len(payload), link)
            raise AssertionError("symlink tmp accepted")
        except Exception:
            pass
        assert open(victim, "rb").read() == b"keep"
        server.shutdown()

    # Publish monotonic gate helpers.
    pub = load_tool("publish_shelf")
    with tempfile.TemporaryDirectory() as d:
        for name, value, want in [
                ("a.json", {"version": 2026121925}, 2026121925),
                ("b.json", {"version": "2026121925"}, 2026121925),
                ("c.json", {"version": True}, None),
                ("d.json", {}, None)]:
            path = os.path.join(d, name)
            with open(path, "w") as fh:
                json.dump(value, fh)
            assert pub.manifest_version(path) == want, name
        assert pub.manifest_version(os.path.join(d, "missing.json")) is None

    # make_manifest refuses arch-swapped / non-ELF inputs.
    mm = load_tool("make_manifest")
    with tempfile.TemporaryDirectory() as d:
        def fake_elf(machine, size=200 << 10, cls=2, data=1,
                     marker=b"jpeg_status"):
            head = bytearray(64)
            head[:4] = b"\x7fELF"
            head[4], head[5] = cls, data
            head[16:18] = (3).to_bytes(2, "little")  # ET_DYN
            head[18:20] = machine.to_bytes(2, "little")
            path = os.path.join(
                d, "f%d-%d-%d-%d.so" % (machine, cls, data, len(marker)))
            with open(path, "wb") as fh:
                fh.write(bytes(head) + marker + b"\0" * (size - 64 - len(marker)))
            return path

        x86, arm = fake_elf(62), fake_elf(183)
        assert mm.entry(x86, "libjpeg-x86_64.so", "x86_64")["size"] > 0
        for path, arch in [(arm, "x86_64"), (x86, "aarch64"),
                           (fake_elf(62, cls=1), "x86_64"),
                           (fake_elf(62, data=2), "x86_64"),
                           (fake_elf(62, marker=b""), "x86_64")]:
            try:
                mm.entry(path, "x.so", arch)
                raise AssertionError("bad manifest input accepted: %s" % path)
            except SystemExit:
                pass
    # Floor poisoning guard: neither launcher may record a
    # manifest-claimed version as the floor; only the loaded
    # codec's own reported build may raise it.
    app_py = open(SRC).read()
    assert "_record_seen_version(manifest" not in app_py
    assert "_record_seen_version(_codec_build(_codec))" in app_py
    assert "if not _on_probation:" in app_py
    for js_name in ("index.js",):
        app_js = open(os.path.join(HERE, "..", "launcher", js_name)).read()
        assert "recordSeenVersion(manifest" not in app_js, js_name
        assert "recordSeenVersion(runningVersion)" in app_js, js_name
        # stat/hash failure on the already-current check must
        # fall through to download, not abort the update.
        assert "alreadyCurrent" in app_js, js_name
        assert "markTrialStarted" in app_js, js_name
        assert "wantSha === readBadSha()) return fallback()" in app_js, js_name
        assert "if (!onProbation) recordSeenVersion(runningVersion)" in app_js, js_name

    # Insecure manifest = update skipped = keep codec env on
    # both launchers (no disarm placeholder / .prev deletion).
    assert 'not _secure_url(_manifest_url())' in app_py
    assert app_py.count('os.environ["IMGKIT_KEEP_CODEC"] = "1"') >= 2
    # Manual below-floor swap runs, fetched one refused.
    assert "_primary_sha == _fetched_sha" in app_py
    for js_name in ("index.js",):
        app_js = open(os.path.join(HERE, "..", "launcher", js_name)).read()
        assert "IMGKIT_KEEP_CODEC" in app_js, js_name
        assert "primarySha === fetchedSha" in app_js, js_name
        assert "findCodec" in app_js, js_name
        assert "elfArchMatches(backupPath())" in app_js, js_name
        assert "(state.tdeath || 0) < 2" in app_js, js_name

    # Scrub neighbour set: standalone prose is scrubbed, but
    # host:port / user@host / key=value functional forms stay.
    scrub = load_tool("scrub_inner")
    import random as _random
    data = bytearray(b" cloudflare cloudflare:443 user@cloudflare "
                     b"key=cloudflare end")
    scrub.scrub(data, _random.Random(1))
    text = bytes(data)
    assert b" cloudflare " not in text, text
    assert b"cloudflare:443" in text, text
    assert b"user@cloudflare" in text, text
    assert b"key=cloudflare" in text, text

    print("update guard ok (local build %d, %d cases)" % (local, len(cases)))


if __name__ == "__main__":
    sys.exit(main())
