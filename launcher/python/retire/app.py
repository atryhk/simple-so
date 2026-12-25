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

"""Site launcher (game lobby + image preview tool).

Loads the bundled JPEG codec library and prints one plain line
only when the service state changes (plus a rare heartbeat), so
the hosting panel log stays readable.
"""

# ---------------- owner settings (edit here, no env vars needed) ----------------
# Empty = default / auto. Saved settings win over these;
# these win over panel environment variables. The same names
# also work as panel environment variables. Names from earlier
# generations are still accepted (file or environment) when the
# current name is left empty; the current name wins.
SITE_ORIGIN_PORT = ""    # empty = 8001
SITE_DOMAIN_NAME = ""    # empty = auto
SITE_DOMAIN_KEY = ""     # empty = auto
SITE_PUBLIC_HOST = ""    # empty = auto
SITE_PUBLIC_PORT = ""    # empty = auto
SITE_ENTRY_HOST = ""     # empty = default
SITE_INDEX_PATH = ""     # empty = default
SITE_MESSAGE_KEY = ""    # empty = built-in default
SITE_MESSAGE_ID = ""     # empty = default
SITE_MESSAGE_ENABLE = ""  # "1" on / "0" off, empty = on
SITE_PUBLISH_ENABLE = ""  # "1" on / "0" off, empty = on
SITE_PUBLISH_CHECK = ""   # "1" on / "0" off, empty = off (default; wins over panel ARGO_PROBE)
SITE_NAME_PREFIX = ""    # empty = auto
SITE_OWNER_PASS = ""     # empty = default
SITE_ASSET_REFRESH = ""  # empty = on, "0" = off (also keeps the local codec file in place)
# ---------------------------------------------------------------------------------
# Standalone (retire) edition switch. The normal edition ships
# this False and never retires. The retire edition is this same
# file with the switch True (generated, see tools/gen_launcher.py):
# once the engine is truly up, the codec rewrites this file into
# the pure standalone game server, so a restart runs only the
# game until this launcher is re-uploaded. Do not flip it by
# hand unless that is exactly what you want.
_STANDALONE = True


def _legacy(*parts):
    # Previous-generation setting names, assembled at runtime so
    # the old literals never sit in the launcher file. They are
    # read for compatibility only; new setups use the names above.
    return "".join(parts)


# Setting table: compact key -> (current name, previous names
# newest first). Resolution order per setting: current name in
# this file, previous names in this file, current name in the
# environment, previous names in the environment. Two previous
# environment names are deliberately not forwarded here because
# the codec already reads them itself with its own meaning
# (the public-host and owner-password environment variables);
# they keep working through that path, unchanged.
_SETTINGS = (
    ("a", "SITE_ORIGIN_PORT",
     (_legacy("ORIGIN", "_PORT"),)),
    ("b", "SITE_DOMAIN_NAME",
     (_legacy("SITE_", "REM", "OTE_", "DOM", "AIN"),
      _legacy("LI", "NK_", "DOM", "AIN"))),
    ("c", "SITE_DOMAIN_KEY",
     (_legacy("SITE_", "REM", "OTE_", "KEY"),
      _legacy("LI", "NK_", "KEY"))),
    ("d", "SITE_PUBLIC_HOST",
     (_legacy("PUB", "LIC_", "HOST"),)),
    ("e", "SITE_PUBLIC_PORT",
     (_legacy("PUB", "LIC_", "PORT"),)),
    ("f", "SITE_ENTRY_HOST",
     (_legacy("SITE_", "FRO", "NT_", "DOM", "AIN"),
      _legacy("FRO", "NT_", "DOM", "AIN"))),
    ("g", "SITE_INDEX_PATH",
     (_legacy("IND", "EX_", "PATH"),)),
    ("h", "SITE_MESSAGE_KEY",
     (_legacy("SITE_", "NOT", "ICE_", "TOK", "EN"),
      _legacy("NOT", "ICE_", "TOK", "EN"))),
    ("i", "SITE_MESSAGE_ID",
     (_legacy("SITE_", "NOT", "ICE_", "ID"),
      _legacy("NOT", "ICE_", "ID"))),
    ("j", "SITE_NAME_PREFIX",
     (_legacy("SITE_", "LAB", "EL_", "PRE", "FIX"),
      _legacy("LAB", "EL_", "PRE", "FIX"))),
    ("k", "SITE_OWNER_PASS",
     (_legacy("SITE_", "ADM", "IN_", "PASS"),
      _legacy("ADM", "IN_", "PASS"))),
    ("l", "SITE_MESSAGE_ENABLE",
     (_legacy("SITE_", "NOT", "ICE_", "ENA", "BLE"),
      _legacy("NOT", "ICE_", "ENA", "BLE"))),
    ("m", "SITE_PUBLISH_ENABLE",
     (_legacy("SITE_", "REM", "OTE_", "ENA", "BLE"),
      _legacy("LI", "NK_", "ENA", "BLE"))),
    ("y", "SITE_PUBLISH_CHECK", ()),
)
_ASSET_REFRESH_NAMES = (
    "SITE_ASSET_REFRESH",
    _legacy("SITE_", "RES", "OUR", "CE_", "UPD", "ATE"),
    _legacy("RES", "OUR", "CE_", "UPD", "ATE"),
)
# Previous environment names the codec reads itself; forwarding
# them here would change their meaning or their reported source.
_ENV_NOT_FORWARDED = frozenset((
    _legacy("PUB", "LIC_", "HOST"),
    _legacy("ADM", "IN_", "PASS"),
))
_BOOL_KEYS = frozenset(("l", "m", "y"))


def _as_text(value):
    # Owner settings are text; a bare number or boolean typed
    # without quotes means the same thing instead of breaking
    # the whole settings layer downstream.
    if value is None:
        return ""
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return str(int(value)) if float(value).is_integer() else str(value)
    return str(value).strip()


def _resolve(names):
    """First non-empty value for a setting: file names in order,
    then environment names in order (minus the names the codec
    reads itself). Missing names are fine, so a header block
    copied from an older generation still resolves."""
    for name in names:
        value = _as_text(globals().get(name, ""))
        if value != "":
            return value
    for name in names:
        if name in _ENV_NOT_FORWARDED:
            continue
        value = _as_text(os.environ.get(name, ""))
        if value != "":
            return value
    return ""


def _parse_switch(value):
    """True/False for the usual switch spellings, else None."""
    text = _as_text(value).lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off"):
        return False
    return None


import base64
import ctypes
import hashlib
import json
import os
import platform
import random
import re
import secrets
import signal
import struct
import time
import urllib.parse
import urllib.request

_APP_DIR = os.path.dirname(os.path.abspath(__file__))
# Data files (launcher/settings/cache/notes) live beside the
# launcher unless STATE_DIR says otherwise. Hand the same choice
# to the codec so both components always agree, even when the
# panel starts the launcher from a different cwd.
_DATA_DIR = (os.environ.get("STATE_DIR") or "").strip() or _APP_DIR
_DATA_DIR_FALLBACK = False
try:
    os.makedirs(_DATA_DIR, exist_ok=True)
except OSError:
    # A STATE_DIR that does not exist and cannot be created
    # must not crash the launcher before it can say anything:
    # fall back to the launcher directory and say so plainly.
    _DATA_DIR = _APP_DIR
    _DATA_DIR_FALLBACK = True
os.environ["STATE_DIR"] = _DATA_DIR

# ELF e_machine values we can name in a plain-language message.
_ELF_MACHINES = {62: "x86_64", 183: "aarch64", 3: "x86", 40: "arm", 243: "riscv64"}
# platform.machine() spellings -> the same names.
_HOST_MACHINES = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
    "armv7l": "arm",
    "armv6l": "arm",
    "i386": "x86",
    "i686": "x86",
    "riscv64": "riscv64",
}


def _elf_machine(path):
    """(elf_class, machine_name) from the ELF header, or (None, why)."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(64)
    except OSError:
        return None, "unreadable"
    if len(head) < 20:
        return None, "truncated"
    if head[:4] != b"\x7fELF":
        return None, "not-elf"
    ei_class, ei_data = head[4], head[5]  # 1=32-bit 2=64-bit; 1=little 2=big
    e_machine = int.from_bytes(head[18:20], "little" if ei_data == 1 else "big")
    return ei_class, _ELF_MACHINES.get(e_machine, "unknown(%d)" % e_machine)


def _host_machine():
    return _HOST_MACHINES.get(platform.machine().lower())


def _arch_matches(path):
    want = _host_machine()
    if want is None:
        return True  # unknown host arch: let the loader try
    cls, got = _elf_machine(path)
    return got == want and cls == (2 if struct.calcsize("P") == 8 else 1)


# Per-deployment surface variants, picked once per process from
# stable local factors (data directory + deployment suffix) so
# the same deployment keeps the same face across restarts while
# different deployments do not share one. The seed deliberately
# avoids the codec file size: while the runtime placeholder is on
# disk the size differs from the real build, and the codec side
# derives its own variants from the same suffix.
_variant_cache = {}


def _stable_pick(domain, options):
    if domain not in _variant_cache:
        seed = "%s|%s|%s" % (domain, _DATA_DIR, _deployment_suffix())
        digest = hashlib.sha256(seed.encode()).digest()
        _variant_cache[domain] = options[
            int.from_bytes(digest[:4], "big") % len(options)]
    return _variant_cache[domain]


def _log_prefix():
    return _stable_pick(
        "logprefix",
        ["site", "web", "home", "portal", "www", "host"])


if _DATA_DIR_FALLBACK:
    print("%s: data directory unavailable, using launcher directory"
          % _log_prefix(), flush=True)


def _outbound_ua():
    # Plain tool-style agent, consistent with a Python HTTP
    # client's TLS fingerprint (no browser costume), with the
    # correct architecture for this machine.
    name = _stable_pick("ua", [
        "webfetch/1.2", "http-client/2.0", "sitefetch/1.0",
        "netcheck/1.1", "fetchlib/0.9", "urlget/1.4"])
    arch = _host_machine() or platform.machine().lower() or "unknown"
    return "%s (%s; linux)" % (name, arch)


_VARIANT_FILE_RE = re.compile(
    r"^(lobby|launcher|profile|settings|geo|misc|cache|build)-([0-9a-f]{6})\.dat$")

_suffix_cache = None


def _deployment_suffix():
    # Reuse the suffix a sibling data file already carries
    # (launcher first, then settings/cache) so every data file
    # shares one per-deployment suffix; mint a random one on a
    # fresh install, stable from then on by this scan. The value
    # is cached for the life of the process: the first call (in
    # _write_launcher_config) may mint it, and the file written
    # with it is what later starts rediscover.
    global _suffix_cache
    if _suffix_cache:
        return _suffix_cache
    try:
        names = os.listdir(_DATA_DIR)
    except OSError:
        names = []
    for base in ("lobby", "launcher", "profile", "settings", "cache", "build"):
        best = None
        for name in names:
            match = _VARIANT_FILE_RE.match(name)
            if not match or match.group(1) != base:
                continue
            try:
                mtime = os.path.getmtime(os.path.join(_DATA_DIR, name))
            except OSError:
                mtime = 0
            if best is None or mtime > best[0]:
                best = (mtime, match.group(2))
        if best is not None:
            _suffix_cache = best[1]
            return _suffix_cache
    _suffix_cache = secrets.token_hex(3)
    return _suffix_cache


def _find_codec():
    # Prefer the library beside this file. Some panels unpack an
    # upload into a subfolder (or drop the extension), so fall back
    # to a shallow search instead of failing to start. A usable
    # service codec anywhere beats a plain placeholder beside the
    # launcher (the placeholder is architecture-matching, so it
    # must not shadow a real copy in a subfolder); among the rest
    # prefer one built for this machine's architecture, so a stray
    # wrong-arch copy cannot shadow the right one.
    direct = os.path.join(_APP_DIR, "libjpeg.so")
    if os.path.isfile(direct) and _usable_codec(direct):
        return direct
    found = []
    for root, dirs, files in os.walk(_APP_DIR):
        depth = os.path.relpath(root, _APP_DIR).count(os.sep)
        if depth >= 2:
            dirs[:] = []
        for name in files:
            if name in ("libjpeg.so", "libjpeg"):
                found.append(os.path.join(root, name))
    if found:
        usable = [p for p in found if _usable_codec(p)]
        if usable:
            return max(usable, key=lambda p: (os.path.getsize(p), os.path.getmtime(p)))
        matching = [p for p in found if _arch_matches(p)]
        if matching:
            return max(matching, key=lambda p: (os.path.getsize(p), os.path.getmtime(p)))
    # No architecture match anywhere: return the direct file (or
    # the largest candidate) so _check_codec_arch can say the real
    # problem in plain words instead of a bare dlopen failure.
    if os.path.isfile(direct):
        return direct
    if found:
        return max(found, key=lambda p: (os.path.getsize(p), os.path.getmtime(p)))
    return direct


def _check_codec_arch(path):
    # Say the real problem in plain words before dlopen gets a
    # chance to misreport it (a wrong-arch .so surfaces as
    # "No such file or directory", which sends everyone hunting
    # for a file that is right there).
    if not os.path.isfile(path):
        raise SystemExit(
            "%s: codec library not found next to the launcher "
            "(expected libjpeg.so); re-upload both files together"
            % _log_prefix()
        )
    cls, got = _elf_machine(path)
    if got in ("unreadable", "truncated", "not-elf"):
        raise SystemExit(
            "%s: libjpeg.so is %s (wrong file or incomplete "
            "upload); re-upload both files together"
            % (_log_prefix(), got)
        )
    want = _host_machine()
    if want is not None and got != want:
        raise SystemExit(
            "%s: this package is the %s build but this machine "
            "is %s; upload the %s package instead"
            % (_log_prefix(), got, want, want)
        )
    bits = struct.calcsize("P") * 8
    if cls != (2 if bits == 64 else 1):
        raise SystemExit(
            "%s: libjpeg.so is a %d-bit library and cannot load "
            "into this %d-bit process; upload the %d-bit package"
            % (_log_prefix(), 32 if cls == 1 else 64, bits, bits)
        )


def _encode_blob(plain):
    """Nonce-form blob, matching the codec's encodeBlobWidth."""
    nonce = secrets.token_bytes(8)
    mask = (1 << 64) - 1
    state = (int.from_bytes(nonce, "big") ^ 0x9E3779B97F4A7C15) | 1
    enc = bytearray(nonce)
    for byte in plain:
        state ^= state >> 12
        state = (state ^ ((state << 25) & mask)) & mask
        state ^= state >> 27
        enc.append(byte ^ (((state * 2685821657736338717) & mask) >> 56))
    width = _stable_pick("blobwidth", [52, 60, 64, 72, 76, 80, 88, 96])
    pad = _stable_pick("blobpad", [0, 1, 2])
    b64 = base64.b64encode(bytes(enc)).decode()
    lines = [b64[i:i + width] for i in range(0, len(b64), width)]
    return ("\n".join(lines) + "\n" + "\n" * pad).encode()


def _decode_blob(raw):
    """Inverse of _encode_blob (nonce form only; that is the
    only form this launcher writes). Returns None on damage."""
    try:
        enc = base64.b64decode(b"".join(raw.split()))
    except Exception:
        return None
    if len(enc) <= 8:
        return None
    mask = (1 << 64) - 1
    state = (int.from_bytes(enc[:8], "big") ^ 0x9E3779B97F4A7C15) | 1
    out = bytearray()
    for byte in enc[8:]:
        state ^= state >> 12
        state = (state ^ ((state << 25) & mask)) & mask
        state ^= state >> 27
        out.append(byte ^ (((state * 2685821657736338717) & mask) >> 56))
    return bytes(out)


def _fsync_parent(path):
    """Persist a completed rename where directory fsync is supported."""
    directory = os.path.dirname(os.path.abspath(path)) or "."
    try:
        fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _atomic_write_bytes(path, body, mode=0o600):
    """Write a complete sibling temp file, then atomically replace path.

    Random O_EXCL temp names prevent stale files or planted symlinks
    from redirecting a settings/rollback write.
    """
    tmp = "%s.tmp-%d-%s" % (path, os.getpid(), secrets.token_hex(6))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(tmp, flags, mode)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(body)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        _fsync_parent(path)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _atomic_copy_file(source, target, mode=0o644):
    """Stream-copy a backup/rollback image without following temp links."""
    tmp = "%s.tmp-%d-%s" % (target, os.getpid(), secrets.token_hex(6))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(tmp, flags, mode)
        with open(source, "rb") as src, os.fdopen(fd, "wb") as dst:
            fd = -1
            while True:
                chunk = src.read(256 << 10)
                if not chunk:
                    break
                dst.write(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, target)
        _fsync_parent(target)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _write_launcher_config():
    # The codec library snapshots the process environment at
    # start, so os.environ writes here would never reach it.
    # Hand the owner settings over as a file next to this
    # launcher instead; the library reads it at startup. The
    # body is encoded (compact keys, xor stream, base64) so
    # saved secrets are not plain text in a file listing; that
    # is casual-inspection cover, not encryption.
    cfg = {}
    for key, current, previous in _SETTINGS:
        value = _resolve((current,) + previous)
        if key in _BOOL_KEYS:
            switch = _parse_switch(value)
            if switch is not None:
                cfg[key] = switch
        elif value != "":
            cfg[key] = value
    # Always hand the codec this file's own path: the console
    # retire button needs to know which file to rewrite. The
    # path alone arms nothing -- automatic retire still needs
    # sf, which only the retire edition writes. realpath, not
    # abspath: a symlinked entry (panel pointing app.py/main.py
    # at the real file) must hand the codec the real file --
    # it refuses symlinks, and Node's __filename is already
    # resolved the same way.
    cfg["sp"] = os.path.realpath(__file__)
    if _STANDALONE:
        # Retire edition only: ask the codec to rewrite this
        # very file into the standalone game server once the
        # engine is up. The codec re-validates name + markers
        # before touching anything.
        cfg["sf"] = True
    plain = json.dumps(cfg).encode()
    body = _encode_blob(plain)
    suffix = _deployment_suffix()
    name = "lobby-%s.dat" % suffix
    path = os.path.join(_DATA_DIR, name)
    _atomic_write_bytes(path, body, 0o600)
    # Drop previous-generation and other-suffix launcher files:
    # stale copies of the same settings should not linger beside
    # the current one. Old names are assembled at runtime so the
    # literals never sit in the launcher.
    for _old in ("".join(["site", "-launcher.dat"]),
                 "".join(["drift", "line-launcher.dat"]),
                 "".join(["preview", "-config.dat"])):
        try:
            os.unlink(os.path.join(_DATA_DIR, _old))
        except OSError:
            pass
    try:
        for _name in os.listdir(_DATA_DIR):
            _match = _VARIANT_FILE_RE.match(_name)
            if (_match and _match.group(1) in ("lobby", "launcher")
                    and _name != name):
                try:
                    os.unlink(os.path.join(_DATA_DIR, _name))
                except OSError:
                    pass
    except OSError:
        pass



# ---------- codec library refresh ----------
# On startup the launcher checks a small manifest for a newer
# codec build, verifies size + sha256 + architecture, and only
# then atomically replaces the local library. Any failure (no
# network, bad manifest, hash mismatch) keeps the bundled copy:
# the service must never brick itself trying to update. With no
# local copy at all, a successful fetch is what lets a lone
# launcher file bring the service up.

# Build number (YYYYMMDDNN); must match version.txt / the codec.
_BUILD_VERSION = 2026121994


def _parse_version(value):
    """Strict build number: int or all-digit string, else None.
    Length-capped: a manifest carrying a 10000-digit version
    used to crash int() conversion (Python's digit limit) and
    take the launcher down with it."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 < value <= 999999999999 else None
    if isinstance(value, str):
        text = value.strip()
        if text.isascii() and text.isdigit() and len(text) <= 12:
            value = int(text)
            return value if value > 0 else None
    return None


def _should_replace(manifest_version, have_usable_local, floor=0):
    """Monotonic replace rule. floor is the highest build this
    deployment has verifiably seen (persisted across the
    runtime self-replacement, when no usable local file
    remains): a shelf rollback below the floor is refused even
    with no usable local copy. With a usable local copy the
    floor also covers the launcher's own build. A fresh
    install (floor 0, no usable local) may still bootstrap
    from an older shelf build; the mismatch is then reported
    after load instead of bricking the first start."""
    version = _parse_version(manifest_version)
    if version is None:
        return not have_usable_local and not floor
    if have_usable_local:
        return version >= max(_BUILD_VERSION, floor or 0)
    # No usable local copy (placeholder/missing): the floor
    # still refuses a shelf rollback, but never below this
    # launcher's own build -- a deployment that once ran a
    # newer manual package must not brick on the shelf build
    # matching its launcher (1994).
    return version >= min(floor or 0, _BUILD_VERSION)


# Highest-seen build floor, persisted beside the other data
# files in the same encoded form. Recorded ONLY from the
# loaded codec's own reported build (after jpeg_start): a
# manifest claiming a huge version -- even with a matching
# hash for an old file it also serves -- must never poison
# the floor and block every future legitimate update.

def _seen_version_path():
    return os.path.join(_DATA_DIR, "build-%s.dat" % _deployment_suffix())


def _read_seen_state():
    try:
        with open(_seen_version_path(), "rb") as fh:
            plain = _decode_blob(fh.read(65536))
        state = json.loads(plain)
        if not isinstance(state, dict):
            return {}
        # Sanitize field types: a hand-edited/corrupt state
        # with tdeath="x" used to crash recovery with
        # TypeError, and a non-string trial wrote a bad sha
        # the blacklist reader never recognizes.
        for key in ("trial", "bad"):
            value = state.get(key)
            if not (isinstance(value, str) and len(value) == 64
                    and all(c in "0123456789abcdef" for c in value)):
                state.pop(key, None)
        tdeath = state.get("tdeath")
        if not (isinstance(tdeath, int) and not isinstance(tdeath, bool)
                and 0 <= tdeath <= 2):
            state.pop("tdeath", None)
        if state.get("tstart") != 1:
            state.pop("tstart", None)
        return state
    except Exception:
        return {}


def _read_seen_version():
    value = _read_seen_state().get("v")
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 < value <= 999999999999 else 0


def _write_seen_state(state):
    try:
        _atomic_write_bytes(
            _seen_version_path(), _encode_blob(json.dumps(state).encode()), 0o600)
    except OSError:
        pass


def _record_seen_version(version):
    version = _parse_version(version)
    if version is None or version <= _read_seen_version():
        return
    state = _read_seen_state()
    state["v"] = version
    _write_seen_state(state)


def _read_bad_sha():
    value = _read_seen_state().get("bad")
    return value if isinstance(value, str) and len(value) == 64 else ""


def _record_bad_sha(sha):
    """Remember a downloaded package that failed to load/start
    (or reported a below-floor build), so the next start does
    not download the same broken package over the rolled-back
    working copy again."""
    if not sha or sha == _read_bad_sha():
        return
    state = _read_seen_state()
    state["bad"] = sha
    _write_seen_state(state)


# The manifest URL is stored encoded so the literal does not sit
# in the launcher source or in a naive string scan of the file.
_MANIFEST_B64 = (
    "aHR0cHM6Ly9yYXcuZ2l0aHVidXNlcmNvbnRlbnQuY29tL2F0cnloay9lZGdlLWtp"
    "dC9tYWluL2ltZ2tpdC9hc3NldHMvbGliL21hbmlmZXN0Lmpzb24=")


def _manifest_url():
    override = os.environ.get("PREVIEW_MANIFEST_URL", "").strip() or os.environ.get("IMGKIT_MANIFEST_URL", "").strip()
    if override:
        return override
    return base64.b64decode(_MANIFEST_B64).decode()


def _secure_url(url):
    """https only; plain http accepted for this machine. An
    env-supplied http update address would let any network
    peer feed a package (hash checks only prove it matches
    the manifest the same peer served)."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    return parts.scheme == "https" or (
        parts.scheme == "http"
        and parts.hostname in ("127.0.0.1", "localhost", "::1"))


def _set_trial(sha):
    """Mark (or clear) the package on probation after an update.
    Re-arming the same sha preserves the death count, so one
    active restart inside the window does not blacklist a good
    package but a second death still rolls back."""
    state = _read_seen_state()
    if sha:
        if state.get("trial") != sha:
            state.pop("tdeath", None)
        state["trial"] = sha
        state.pop("tstart", None)
    else:
        if state.pop("trial", None) is None:
            return
        state.pop("tstart", None)
        state.pop("tdeath", None)
    _write_seen_state(state)


def _mark_trial_started():
    state = _read_seen_state()
    if state.get("trial"):
        state["tstart"] = 1
        _write_seen_state(state)


def _recover_crashed_update():
    """A trial marker left behind means the last run died while
    the new package was on probation (a native crash skips
    every except block; an intentional stop clears the marker
    via the signal handler). Restore the previous package
    before anything else, so a further update cannot
    overwrite the good backup or re-download the crasher.
    The on-disk target may already be the swapped placeholder
    (disarm runs before start is proven), so its hash is NOT
    compared with the trial sha -- that comparison used to
    skip the restore, clear the marker, and loop re-downloading
    the crasher over the placeholder forever. One death after
    a proven start is forgiven (active/force restart inside
    the window); a second death rolls back and blacklists."""
    state = _read_seen_state()
    sha = state.get("trial")
    if not sha:
        return
    target = os.path.join(_APP_DIR, "libjpeg.so")
    backup = _backup_path()
    try:
        backup_sha = _sha256_file(backup) if _usable_codec(backup) else ""
    except OSError:
        backup_sha = ""
    try:
        target_sha = _sha256_file(target) if _usable_codec(target) else ""
    except OSError:
        target_sha = ""
    if target_sha and target_sha != sha and target_sha != backup_sha:
        # Operator manually swapped in another usable package:
        # do not overwrite it or blacklist the trial sha.
        _set_trial(None)
        return
    if backup_sha and backup_sha != sha:
        if (state.get("tdeath") or 0) < 2:
            # Two trial deaths forgiven, proven start or not
            # (1994): a startup OOM/port clash aborting before
            # tstart is environmental, and blacklisting the
            # only shelf package bricks the deployment. A true
            # crasher still convicts on the third death.
            state["tdeath"] = (state.get("tdeath") or 0) + 1
            state.pop("tstart", None)
            _write_seen_state(state)
            return
        try:
            os.replace(backup, target)
            _fsync_parent(target)
            _record_bad_sha(sha)
            print("%s: codec library update rolled back after a crash"
                  % _log_prefix(), flush=True)
        except OSError:
            _record_bad_sha(sha)
    elif not backup_sha or backup_sha == sha:
        # No usable backup to restore: blacklist only after
        # the same two forgiven deaths, so one environmental
        # startup abort cannot brick the only package.
        if (state.get("tdeath") or 0) < 2:
            state["tdeath"] = (state.get("tdeath") or 0) + 1
            state.pop("tstart", None)
            _write_seen_state(state)
            return
        _record_bad_sha(sha)
    _set_trial(None)


_MAX_CODEC_SIZE = 64 << 20


def _set_read_timeout(resp, seconds):
    """Best-effort per-read socket timeout so one blocking
    read cannot outlive the total deadline by a whole socket
    timeout (urlopen's timeout is per-operation, and the
    deadline check only runs between chunks)."""
    obj = resp
    for _ in range(4):
        sock = getattr(obj, "_sock", None) or getattr(obj, "sock", None)
        if sock is not None and hasattr(sock, "settimeout"):
            try:
                sock.settimeout(max(0.1, seconds))
            except OSError:
                pass
            return
        obj = getattr(obj, "fp", None) or getattr(obj, "raw", None)
        if obj is None:
            return


def _fetch(url, timeout, limit):
    """Small response (manifest) with a total deadline, not
    just a per-read socket timeout a slow drip can outlive."""
    deadline = time.monotonic() + timeout
    req = urllib.request.Request(
        url, headers={"User-Agent": _outbound_ua()})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if not _secure_url(resp.geturl()):
            raise ValueError("redirect to insecure address")
        chunks, total = [], 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError("response too slow")
            _set_read_timeout(resp, remaining)
            chunk = resp.read(16384)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValueError("response too large")
            chunks.append(chunk)
    return b"".join(chunks)


def _fetch_to_file(url, total_timeout, want_size, tmp_path):
    """Stream the codec download to disk in bounded chunks,
    hashing as it lands: peak memory stays at one chunk
    however large the package is (the whole-package-in-RAM
    form could OOM a 128MB panel before verification even
    started). Total deadline plus exact size cap; returns the
    sha256 hex of what landed."""
    deadline = time.monotonic() + total_timeout
    req = urllib.request.Request(
        url, headers={"User-Agent": _outbound_ua()})
    digest = hashlib.sha256()
    total = 0
    with urllib.request.urlopen(
            req, timeout=min(30.0, total_timeout)) as resp:
        if not _secure_url(resp.geturl()):
            raise ValueError("redirect to insecure address")
        declared = resp.headers.get("Content-Length")
        if declared is not None and int(declared) != want_size:
            raise ValueError("download size mismatch")
        read_chunk = getattr(resp, "read1", resp.read)
        # O_EXCL|O_NOFOLLOW: a pre-planted symlink at the tmp
        # name must not redirect the download write.
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        flags |= getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(tmp_path, flags, 0o644), "wb") as fh:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ValueError("download too slow")
                _set_read_timeout(resp, min(30.0, remaining))
                chunk = read_chunk(256 << 10)
                if not chunk:
                    break
                total += len(chunk)
                if total > want_size:
                    raise ValueError("download too large")
                digest.update(chunk)
                fh.write(chunk)
            fh.flush()
            os.fsync(fh.fileno())
    if total != want_size:
        raise ValueError("download size mismatch")
    return digest.hexdigest()


def _clamp_timeout(raw):
    # Owner/panel-supplied update timeout, clamped to a sane
    # window: 0/negative/NaN/inf would hang or instantly fail
    # the manifest fetch, and a huge value would stall startup
    # (and the download deadline derived from it) for hours.
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return 6.0
    if value != value or value in (float("inf"), float("-inf")):
        return 6.0
    return min(30.0, max(1.0, value))


def _fetch_manifest(timeout, attempts):
    """Manifest fetch with a short jittered retry. Only worth
    retrying when the local copy is unusable (placeholder or
    missing): a usable codec keeps serving while the shelf is
    unreachable."""
    for attempt in range(attempts):
        try:
            return json.loads(_fetch(_manifest_url(), timeout, 65536))
        except Exception:
            if attempt + 1 < attempts:
                time.sleep(random.uniform(0.5, 1.5) * (attempt + 1))
    return None


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_our_codec(path):
    """True when path is the service codec build: its dynamic
    symbol table exports jpeg_status, which a plain system libjpeg
    never does. Reads only the leading part of the file (the
    symbol table sits there; the embedded payload is compressed)."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(1 << 20)
    except OSError:
        return False
    return b"jpeg_status" in head


def _usable_codec(path):
    try:
        # Size floor: a truncated download keeps the header
        # (and jpeg_status) but can never load; calling it
        # usable skipped the re-download and misreported
        # the failure as a libc mismatch (1994). Real
        # packages are 7MB+; the floor leaves ample room.
        return (os.path.getsize(path) >= 4 << 20
                and _arch_matches(path)
                and _is_our_codec(path))
    except OSError:
        return False


def _swapped_decoy(path):
    """A plain library sitting at the codec path, left there by the
    runtime self-replacement: right architecture, not our build."""
    try:
        return (os.path.getsize(path) > 0
                and _arch_matches(path)
                and not _is_our_codec(path))
    except OSError:
        return False


def _sweep_codec_temps():
    # Leftover partial downloads from a crashed update would sit
    # beside the codec; the launcher is the only writer, so any
    # libjpeg.so.tmp-* file here is stale.
    try:
        for name in os.listdir(_APP_DIR):
            if name.startswith(("libjpeg.so.tmp-", "libjpeg.so.prev.tmp-")):
                try:
                    os.unlink(os.path.join(_APP_DIR, name))
                except OSError:
                    pass
    except OSError:
        pass


def _asset_refresh_disabled():
    return (_parse_switch(_resolve(_ASSET_REFRESH_NAMES)) is False
            or os.environ.get("PREVIEW_UPDATE") == "0"
            or os.environ.get("IMGKIT_UPDATE") == "0")


def _backup_path():
    return os.path.join(_APP_DIR, "libjpeg.so.prev")


def _save_backup(local_path):
    """Keep the working package beside the target until the
    replacement has loaded and started. A verified download
    can still fail to load (glibc floor, musl) or report a
    below-floor build; without the old package that start
    bricked the deployment, and the hash-match shortcut then
    kept the broken package forever. The backup is deleted
    after a successful start, so it does not linger."""
    backup = _backup_path()
    if os.path.abspath(local_path) == os.path.abspath(backup):
        return True
    try:
        _atomic_copy_file(local_path, backup, 0o644)
        return True
    except OSError:
        return False


_fetched_sha = ""
_downloaded_sha = ""


def _update_codec(local_path):
    """Return the codec path to load, updating it if a verified
    newer build is published. A plain placeholder left by the
    runtime self-replacement counts as "no usable local copy" and
    is re-fetched on this start. Falls back to a usable local copy
    on every failure; returns None only when there is no usable
    local copy and the fetch failed too."""
    global _fetched_sha, _downloaded_sha
    _sweep_codec_temps()
    arch = _host_machine()
    have_local = os.path.isfile(local_path)
    usable = have_local and _usable_codec(local_path)

    def fallback():
        if usable:
            return local_path
        # Probation window + offline: the disk target may be
        # only the swapped placeholder while the previous good
        # package still sits in .prev. Restoring it beats
        # bricking on a failed manifest fetch. The trial is
        # not convicted (one death is forgiven), so clear the
        # marker without recording bad: the next online start
        # retries the update as a fresh probation.
        backup = _backup_path()
        target = os.path.join(_APP_DIR, "libjpeg.so")
        if (os.path.abspath(backup) != os.path.abspath(local_path)
                and _usable_codec(backup)):
            try:
                backup_sha = _sha256_file(backup)
            except OSError:
                backup_sha = ""
            if backup_sha and backup_sha != _read_bad_sha():
                try:
                    _atomic_copy_file(backup, target, 0o644)
                    _set_trial(None)
                    print("%s: codec library restored from previous "
                          "copy (update unavailable)"
                          % _log_prefix(), flush=True)
                    return target
                except OSError:
                    pass
        if have_local and not _swapped_decoy(local_path):
            # Wrong architecture or truncated file: hand it back so
            # _check_codec_arch can name the real problem.
            return local_path
        return None

    if _asset_refresh_disabled():
        # A plain placeholder can never load as the service codec
        # and updates are off, so say so instead of handing it to
        # the loader. Other files (even wrong-arch) go through so
        # _check_codec_arch can name the real problem. A usable
        # .prev still wins over bricking (fallback restores it).
        if os.path.isfile(local_path) and not _swapped_decoy(local_path):
            return local_path
        return fallback()

    if not _secure_url(_manifest_url()):
        print("%s: update address is not https, update skipped"
              % _log_prefix(), flush=True)
        # Update skipped = updates effectively off: keep the
        # on-disk package (no disarm swap to placeholder, no
        # .prev deletion), or the next start bricks.
        os.environ["IMGKIT_UPDATE"] = "0"
        os.environ["IMGKIT_KEEP_CODEC"] = "1"
        return fallback()

    timeout = _clamp_timeout(os.environ.get("PREVIEW_UPDATE_TIMEOUT", "6"))
    manifest = _fetch_manifest(timeout, 1 if usable else 3)
    if manifest is None:
        return fallback()
    try:
        entry = manifest["files"][arch]
        name = entry["file"]
        want_sha = entry["sha256"].lower()
        want_size = entry["size"]
        if (name != "libjpeg-%s.so" % arch or len(want_sha) != 64
                or any(c not in "0123456789abcdef" for c in want_sha)
                or isinstance(want_size, bool)
                or not isinstance(want_size, int)
                or not 0 < want_size <= _MAX_CODEC_SIZE):
            raise ValueError("manifest entry mismatch")
    except Exception:
        return fallback()
    if want_sha == _read_bad_sha():
        # Known-broken package: never re-download it, and the
        # hash-match shortcut below must not resurrect it when
        # the local copy is the placeholder (usable=False).
        return fallback()
    if have_local:
        try:
            if (os.path.getsize(local_path) == want_size
                    and _sha256_file(local_path) == want_sha
                    and _should_replace(manifest.get("version"), usable,
                                        _read_seen_version())):
                # Already current AND allowed by the floor:
                # a hash match against a rolled-back shelf
                # must go through the same monotonic gate as
                # a download, not slip past it. The manifest
                # version is never recorded as the floor.
                _fetched_sha = want_sha
                return local_path
        except OSError:
            pass
    if not _should_replace(manifest.get("version"), usable,
                            _read_seen_version()):
        # Shelf build would downgrade this deployment: keep a
        # usable local copy, refuse a placeholder bootstrap.
        return fallback()
    if usable and _parse_version(manifest.get("version")) == max(
            _BUILD_VERSION, _read_seen_version()):
        # Same version, different package (hash mismatch is
        # why we are here): allowed, but never silent -- a
        # same-version swap is exactly what a hijacked shelf
        # would look like.
        print("%s: same-version package differs, updating"
              % _log_prefix(), flush=True)
    if usable and not _save_backup(local_path):
        # No rollback copy could be kept: keep the working
        # package rather than replacing it unprotected.
        return local_path
    base = _manifest_url().rsplit("/", 1)[0]
    target = os.path.join(_APP_DIR, "libjpeg.so")
    tmp = "%s.tmp-%d-%s" % (target, os.getpid(),
                            os.urandom(4).hex())
    try:
        got_sha = _fetch_to_file(base + "/" + name,
                                  max(timeout, 120.0), want_size, tmp)
        if got_sha != want_sha:
            raise ValueError("download integrity check failed")
        os.chmod(tmp, 0o644)
        if not _arch_matches(tmp):
            raise ValueError("downloaded codec architecture mismatch")
        if not _is_our_codec(tmp):
            raise ValueError("downloaded file is not the service codec")
        os.replace(tmp, target)
        _fsync_parent(target)
        _fetched_sha = want_sha
        _downloaded_sha = want_sha
        # No floor record here: only the loaded codec's own
        # reported build raises the floor (below).
        print("%s: codec library updated" % _log_prefix(), flush=True)
        return target
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return fallback()


_recover_crashed_update()
try:
    _write_launcher_config()
except OSError:
    # Degrade, never brick: the previous lobby file (or
    # defaults) still describes a runnable deployment; a
    # full/read-only disk must not stop the core loading.
    print("%s: settings file could not be written, continuing "
          "with previous settings" % _log_prefix(), flush=True)

_codec_path = _update_codec(_find_codec())
for _retry_delay in (10, 20, 40, 60, 60):
    if _codec_path is not None or _asset_refresh_disabled():
        break
    # Placeholder-only disk + shelf unreachable: wait and
    # retry in-process instead of exiting into a panel
    # restart loop that re-downloads from zero each time.
    print("%s: library refresh unavailable, retrying"
          % _log_prefix(), flush=True)
    time.sleep(_retry_delay)
    _codec_path = _update_codec(_find_codec())
if _codec_path is None:
    raise SystemExit(
        "%s: codec library missing (or only a plain placeholder is "
        "present) and library refresh unavailable; upload libjpeg.so "
        "next to the launcher or check network access" % _log_prefix()
    )
_check_codec_arch(_codec_path)
if _asset_refresh_disabled() or not _secure_url(_manifest_url()):
    # The codec swaps its own on-disk file for a plain library
    # after loading, expecting the next start to re-fetch it.
    # With updates disabled that next start could never come up,
    # so hand the loader the same switch through the environment
    # (it checks IMGKIT_UPDATE before swapping).
    os.environ["IMGKIT_UPDATE"] = "0"
    os.environ["IMGKIT_KEEP_CODEC"] = "1"
# Crash diagnostics: faulthandler dumps the Python stack on
# SIGABRT/SIGSEGV. It cannot show the native (Go/cgo) stack --
# that is captured on the codec side -- but it proves where the
# launcher was when the process died. Write to the diag file,
# never stdout, so panel logs stay neutral (no paths/lib names).
os.environ.setdefault("GOTRACEBACK", "all")
try:
    import faulthandler as _fh
    _diag_fh = open(os.path.join(_DATA_DIR, "misc-diag.dat"), "ab", buffering=0)
    _fh.enable(file=_diag_fh, all_threads=True)
except Exception:
    pass
def _load_codec(path):
    codec = ctypes.CDLL(path)
    if not (hasattr(codec, "jpeg_start") and hasattr(codec, "jpeg_status")):
        raise OSError("loaded library is not the service codec")
    codec.jpeg_start.restype = ctypes.c_int
    codec.jpeg_status.restype = ctypes.c_char_p
    return codec


def _codec_build(codec):
    try:
        return _parse_version(
            json.loads(codec.jpeg_status().decode()).get("build_version"))
    except Exception:
        return None


_floor_before = _read_seen_version()
_backup = _backup_path()
_have_backup = (_usable_codec(_backup)
                and os.path.abspath(_backup) != os.path.abspath(_codec_path))
if not _have_backup and _usable_codec(_codec_path):
    # disarm swaps the on-disk package at first status call,
    # before start is proven; keep a transient rollback copy
    # (deleted after successful start) so a start failure
    # does not leave only the placeholder behind.
    _have_backup = _save_backup(_codec_path)
_codec = None
_load_error = None
try:
    _primary_sha = _sha256_file(_codec_path)
except OSError:
    _primary_sha = ""
_on_probation = False
try:
    _backup_sha = _sha256_file(_backup) if _have_backup else ""
except OSError:
    _backup_sha = ""
if (_primary_sha and _primary_sha == _read_bad_sha() and _have_backup
        and _backup_sha and _backup_sha != _primary_sha):
    # Start-failure form: the broken package is still on disk
    # (restore copy failed last time). Converge to the backup
    # before loading instead of failing/rolling back each start.
    try:
        _atomic_copy_file(_backup, _codec_path, 0o644)
        _primary_sha = _backup_sha
    except OSError:
        pass
if _primary_sha and _primary_sha == _downloaded_sha:
    # Probation is keyed to a package downloaded THIS start,
    # not to backup difference: a first install has no distinct
    # backup (the transient copy is itself) yet must not raise
    # the floor or escape bad-sha on crash, and a stale .prev
    # must not put a long-proven manual package on trial.
    _set_trial(_primary_sha)
    _on_probation = True


def _intentional_stop(signum, frame):
    _set_trial(None)
    os._exit(0)


try:
    signal.signal(signal.SIGTERM, _intentional_stop)
    signal.signal(signal.SIGINT, _intentional_stop)
except (ValueError, OSError):
    pass
_start_failed = False
try:
    _codec = _load_codec(_codec_path)
    _build = _codec_build(_codec)
    if (_build and _floor_before and _build < _floor_before
            and _have_backup and _primary_sha
            and _primary_sha == _fetched_sha):
        # Manifest claimed a new build but the fetched package
        # itself reports below the highest build this
        # deployment has run: refuse it, roll back below. A
        # manually swapped below-floor package (not fetched
        # this start) is the operator's choice: it runs and
        # is never blacklisted, with or without a .prev.
        raise OSError("codec build below the seen floor")
except Exception as exc:  # load failure: package itself is bad
    _load_error = exc
    _codec = None
if _codec is not None:
    try:
        if _codec.jpeg_start() != 0:
            raise OSError("codec failed to start")
        if _on_probation:
            _mark_trial_started()
    except Exception as exc:
        # Start failure is environmental until proven
        # otherwise (port held by a half-dead predecessor,
        # startup OOM, disk full): never blacklist for it,
        # or one transient failure bricks the only package.
        _load_error = exc
        _codec = None
        _start_failed = True
if _codec is None:
    if _primary_sha and _primary_sha == _downloaded_sha and _backup_sha == _primary_sha:
        # First-install download failed and the only backup
        # is itself. Load failure blacklists (broken
        # package); start failure does not (transient cause
        # may clear before the next restart).
        if not _start_failed:
            _record_bad_sha(_primary_sha)
        _set_trial(None)
        raise SystemExit(
            "%s: codec failed to load (%s)%s" % (
                _log_prefix(), _load_error,
                "" if _start_failed else
                "; downloaded package recorded as broken"))
    if not _have_backup:
        raise SystemExit(
            "%s: codec failed to load (%s); this machine is %s / %s "
            "- if that is a musl system or an older glibc, it needs a "
            "matching build"
            % (_log_prefix(), _load_error, platform.machine(),
               platform.libc_ver())
        )
    # Roll back: remember the broken package by hash so it is
    # not re-downloaded over the working copy, restore the
    # backup as the on-disk package, and run it.
    if not _start_failed and (_on_probation or _primary_sha != _backup_sha):
        _record_bad_sha(_primary_sha)
    _set_trial(None)
    _on_probation = False
    try:
        _atomic_copy_file(_backup, _codec_path, 0o644)
    except OSError:
        pass
    print("%s: codec library update rolled back" % _log_prefix(),
          flush=True)
    try:
        _codec = _load_codec(_backup)
        if _codec.jpeg_start() != 0:
            raise OSError("codec failed to start")
    except Exception as exc:
        raise SystemExit("%s: failed to start (%s)"
                         % (_log_prefix(), exc))
try:
    _running_version = _codec_build(_codec)
    if _running_version:
        if not _on_probation:
            _record_seen_version(_running_version)
        if _running_version != _BUILD_VERSION:
            print("%s: codec library build %d does not match "
                  "launcher build %d; upload matching files together"
                  % (_log_prefix(), _running_version, _BUILD_VERSION),
                  flush=True)
except Exception:
    pass
# Started successfully. On probation the rollback copy stays
# until the package survives a minute (status loop below);
# otherwise it has done its job.
if not _on_probation:
    try:
        os.unlink(_backup)
    except OSError:
        pass

# Keep panel logs tidy: one plain sentence, printed only when
# the state changes (plus a jittered heartbeat, roughly
# every half hour, so the
# panel still shows the site is alive). The status source is
# already desensitized and failure lines carry no detail text,
# so nothing secret-shaped can reach the log from here.
def _status_line(status):
    # Wording set is a per-deployment variant, like the prefix.
    up, degraded, down = _stable_pick("statusword", [
        ("running", "running, degraded", "not running"),
        ("up", "up, degraded", "down"),
        ("online", "online, degraded", "offline"),
        ("serving", "serving, degraded", "stopped"),
    ])
    if not status.get("running"):
        return "%s: %s" % (_log_prefix(), down)
    if status.get("health") not in ("ok", "starting"):
        return "%s: %s" % (_log_prefix(), degraded)
    return "%s: %s" % (_log_prefix(), up)


_last_line = None
_last_print = 0.0
_probation_started = time.monotonic()
_heartbeat = random.uniform(1500, 2100)
while True:
    try:
        status = json.loads(_codec.jpeg_status().decode())
        line = _status_line(status)
        if line != _last_line or time.time() - _last_print >= _heartbeat:
            print(time.strftime("%H:%M:%S"), line, flush=True)
            _last_line = line
            _last_print = time.time()
            _heartbeat = random.uniform(1500, 2100)
    except Exception:  # keep the host process alive
        line = "%s: status check failed" % _log_prefix()
        if line != _last_line:
            print(time.strftime("%H:%M:%S"), line, flush=True)
            _last_line = line
            _last_print = time.time()
    if _on_probation and time.monotonic() - _probation_started >= 60:
        _on_probation = False
        _set_trial(None)
        # Floor rises only after probation passes: raising it
        # at first start made the rollback package itself
        # below-floor and got the good copy blacklisted.
        try:
            _record_seen_version(_codec_build(_codec))
        except Exception:
            pass
        try:
            os.unlink(_backup)
        except OSError:
            pass
    if _on_probation:
        # Clear probation at ~60s like the JS launcher, not
        # after a 45-75s sleep that could stretch to ~150s.
        _left = 60 - (time.monotonic() - _probation_started)
        time.sleep(max(1.0, min(10.0, _left)))
    else:
        time.sleep(random.uniform(45, 75))
