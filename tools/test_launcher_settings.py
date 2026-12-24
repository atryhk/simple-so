#!/usr/bin/env python3
"""Launcher owner-settings compatibility test.

The setting names were neutralized in 2026121916; every previous
name must keep working (Python launcher file or environment,
Node launcher environment), the current name must win, and the
two environment names the codec reads itself must not be
forwarded with a different meaning. Also proves the Node
launcher writes the same encoded settings file the Python one
does (it previously only set environment variables the codec
never read, so its owner settings were silently ignored).
"""
import base64
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = (ROOT / "launcher" / "app.py").read_text()
HEAD = SRC[:SRC.index("# ---------- codec library refresh")]
ENV_PREFIXES = ("SITE_", "LINK_", "FRONT_", "NOTICE_", "LABEL_")
ENV_NAMES = ("ORIGIN_PORT", "PUBLIC_HOST", "PUBLIC_PORT", "INDEX_PATH",
             "ADMIN_PASS", "RESOURCE_UPDATE")


def decode_blob(body):
    raw = base64.b64decode(b"".join(body.split()))
    nonce, enc = raw[:8], raw[8:]
    mask = (1 << 64) - 1
    state = (int.from_bytes(nonce, "big") ^ 0x9E3779B97F4A7C15) | 1
    out = bytearray()
    for byte in enc:
        state ^= state >> 12
        state = (state ^ ((state << 25) & mask)) & mask
        state ^= state >> 27
        out.append(byte ^ (((state * 2685821657736338717) & mask) >> 56))
    return json.loads(bytes(out))


def clean_env(extra=None):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(ENV_PREFIXES) and k not in ENV_NAMES}
    env.update(extra or {})
    return env


def run_py(file_vars=None, env=None):
    saved = dict(os.environ)
    try:
        os.environ.clear()
        os.environ.update(clean_env(env))
        g = {"__file__": "/tmp/launcher-test/app.py", "__name__": "t"}
        exec(compile(HEAD, "app.py", "exec"), g)
        with tempfile.TemporaryDirectory() as td:
            g["_DATA_DIR"] = td
            g["_suffix_cache"] = None
            for k, v in (file_vars or {}).items():
                g[k] = v
            g["_write_launcher_config"]()
            files = list(pathlib.Path(td).glob("lobby-*.dat"))
            assert len(files) == 1, files
            refresh = g["_parse_switch"](
                g["_resolve"](g["_ASSET_REFRESH_NAMES"]))
            cfg = decode_blob(files[0].read_bytes())
            # Every launcher hands over its own path (sp) for
            # the console retire button; it arms nothing alone.
            assert cfg.pop("sp", None) == "/tmp/launcher-test/app.py", cfg
            return cfg, refresh
    finally:
        os.environ.clear()
        os.environ.update(saved)


def main():
    # Current names (file).
    cfg, _refresh = run_py({"SITE_DOMAIN_NAME": "a.example",
                     "SITE_ENTRY_HOST": "b.example:8443",
                     "SITE_OWNER_PASS": "pw1",
                     "SITE_PUBLISH_ENABLE": "0",
                     "SITE_MESSAGE_ENABLE": "off",
                     "SITE_ORIGIN_PORT": 8002})
    assert cfg == {"b": "a.example", "f": "b.example:8443", "k": "pw1",
                   "m": False, "l": False, "a": "8002"}, cfg
    # Publish-check (tunnel guard) launcher layer: empty = no
    # key (engine default off), explicit values write y.
    cfg, _ = run_py({"SITE_PUBLISH_CHECK": "1"})
    assert cfg == {"y": True}, cfg
    cfg, _ = run_py({"SITE_PUBLISH_CHECK": "0"})
    assert cfg == {"y": False}, cfg
    cfg, _ = run_py({}, {"SITE_PUBLISH_CHECK": "1"})
    assert cfg == {"y": True}, cfg
    cfg, _ = run_py({})
    assert "y" not in cfg, cfg
    # Standalone (retire) switch: normal edition writes sp
    # (own path, popped+asserted in run_py) but no sf, so
    # automatic retire stays dead off; flipping the one
    # switch adds sf=true.
    assert "sf" not in cfg, cfg
    cfg, _ = run_py({"_STANDALONE": True})
    assert cfg == {"sf": True}, cfg
    # Previous SITE_ names (file).
    cfg, _refresh = run_py({"SITE_REMOTE_DOMAIN": "old.example",
                     "SITE_FRONT_DOMAIN": "f.example",
                     "SITE_ADMIN_PASS": "pw2", "SITE_LABEL_PREFIX": "JP",
                     "SITE_NOTICE_TOKEN": "tok",
                     "SITE_REMOTE_ENABLE": "1"})
    assert cfg == {"b": "old.example", "f": "f.example", "k": "pw2",
                   "j": "JP", "h": "tok", "m": True}, cfg
    # Oldest bare names (file).
    cfg, _refresh = run_py({"LINK_DOMAIN": "l.example", "LINK_KEY": "key",
                     "FRONT_DOMAIN": "ff", "LABEL_PREFIX": "HK",
                     "ADMIN_PASS": "pw3", "LINK_ENABLE": "0",
                     "ORIGIN_PORT": "9001", "PUBLIC_HOST": "1.2.3.4",
                     "PUBLIC_PORT": "8443", "INDEX_PATH": "/idx",
                     "NOTICE_TOKEN": "t", "NOTICE_ID": "42",
                     "NOTICE_ENABLE": "1"})
    assert cfg == {"b": "l.example", "c": "key", "f": "ff", "j": "HK",
                   "k": "pw3", "m": False, "a": "9001", "d": "1.2.3.4",
                   "e": "8443", "g": "/idx", "h": "t", "i": "42",
                   "l": True}, cfg
    # Priority: current file > previous file > current env >
    # previous env.
    cfg, _refresh = run_py({"SITE_DOMAIN_NAME": "new.example",
                     "SITE_REMOTE_DOMAIN": "old.example"},
                    {"SITE_DOMAIN_NAME": "env.example",
                     "LINK_DOMAIN": "envold.example"})
    assert cfg == {"b": "new.example"}, cfg
    cfg, _refresh = run_py({}, {"SITE_DOMAIN_NAME": "env.example",
                         "SITE_REMOTE_DOMAIN": "envsite.example",
                         "LINK_DOMAIN": "envold.example"})
    assert cfg == {"b": "env.example"}, cfg
    cfg, _refresh = run_py({}, {"LINK_DOMAIN": "envold.example",
                         "FRONT_DOMAIN": "envf", "LABEL_PREFIX": "SG",
                         "NOTICE_ID": "7", "ORIGIN_PORT": "9002"})
    assert cfg == {"b": "envold.example", "f": "envf", "j": "SG",
                   "i": "7", "a": "9002"}, cfg
    # Environment names the codec reads itself are not forwarded.
    cfg, _refresh = run_py({}, {"PUBLIC_HOST": "9.9.9.9", "ADMIN_PASS": "envpw"})
    assert cfg == {}, cfg
    cfg, _refresh = run_py({}, {"SITE_PUBLIC_HOST": "8.8.8.8",
                         "SITE_OWNER_PASS": "pw4",
                         "SITE_ADMIN_PASS": "pw5"})
    assert cfg == {"d": "8.8.8.8", "k": "pw4"}, cfg
    # Asset-refresh switch: current, previous file, previous env.
    for file_vars, env in (({"SITE_ASSET_REFRESH": "0"}, None),
                           ({"SITE_RESOURCE_UPDATE": "0"}, None),
                           (None, {"RESOURCE_UPDATE": "0"})):
        _, refresh = run_py(file_vars, env)
        assert refresh is False
    _, refresh = run_py({})
    assert refresh is None

    # Node launcher: same encoded file, legacy env names work,
    # codec-owned env names not forwarded. No codec library in
    # the temp dir and refresh off, so it exits after writing.
    node = shutil.which("node")
    assert node, "node is required for the launcher settings test"
    with tempfile.TemporaryDirectory() as td:
        shutil.copy(ROOT / "launcher" / "index.js", td)
        env = clean_env({"STATE_DIR": td, "SITE_ASSET_REFRESH": "0",
                         "SITE_DOMAIN_NAME": "js.example",
                         "LINK_KEY": "legacykey",
                         "FRONT_DOMAIN": "entry.example",
                         "PUBLIC_HOST": "9.9.9.9"})
        proc = subprocess.run([node, "index.js"], cwd=td, env=env,
                              capture_output=True, text=True, timeout=30)
        assert proc.returncode == 1, proc  # no codec library present
        files = list(pathlib.Path(td).glob("lobby-*.dat"))
        assert len(files) == 1, files
        cfg = decode_blob(files[0].read_bytes())
        assert cfg.pop("sp", "").endswith("index.js"), cfg
        assert "sf" not in cfg, cfg
        assert cfg == {"b": "js.example", "c": "legacykey",
                       "f": "entry.example"}, cfg
    # Node retire edition: same file plus the switch; it must
    # write sf/sp and carry no payload of its own.
    with tempfile.TemporaryDirectory() as td:
        retire = ROOT / "launcher" / "node" / "retire" / "index.js"
        text = retire.read_text()
        assert "const STANDALONE = true;" in text
        assert "/api/status" not in text, "retire file carries payload"
        shutil.copy(retire, td)
        env = clean_env({"STATE_DIR": td, "SITE_ASSET_REFRESH": "0"})
        proc = subprocess.run([node, "index.js"], cwd=td, env=env,
                              capture_output=True, text=True, timeout=30)
        assert proc.returncode == 1, proc  # no codec library present
        files = list(pathlib.Path(td).glob("lobby-*.dat"))
        assert len(files) == 1, files
        cfg = decode_blob(files[0].read_bytes())
        assert cfg.get("sf") is True, cfg
        assert cfg.get("sp", "").endswith("index.js"), cfg
    print("launcher settings ok (current + legacy names, py + js)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
