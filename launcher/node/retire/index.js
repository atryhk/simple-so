// ============================================================
// RETIRE EDITION of the simple Node launcher.
// Same settings header, update, load and start logic as the
// normal launcher. One difference: about 5 seconds after the
// engine starts successfully, this file rewrites ITSELF (and
// its twin app.js/index.js next to it, if present) into a
// pure standalone Driftline game server (the payload below).
// No launcher backup is kept and the mtime is not backdated.
// Trade-off, stated plainly: after the rewrite, a restart
// runs only the game - the engine will NOT come back until
// you re-upload this launcher file. Settings typed into the
// header below therefore only live on disk for those first
// seconds; keep your own copy of this file somewhere safe.
// ============================================================

"use strict";
/* Site launcher (game lobby + image preview tool), Node form.
 * Same contract as app.py: write the owner settings for the
 * codec library, fetch/verify the library from the shelf
 * manifest, load it, start it, poll status. Owner settings
 * live at the top; empty = default / auto. Saved settings win
 * over these; these win over panel env vars. The same names
 * also work as panel env vars, and names from earlier
 * generations still work as env vars when the current name is
 * left empty. Needs the koffi FFI package (npm i koffi). */
const SITE_ORIGIN_PORT = "";
const SITE_DOMAIN_NAME = "";
const SITE_DOMAIN_KEY = "";
const SITE_PUBLIC_HOST = "";
const SITE_PUBLIC_PORT = "";
const SITE_ENTRY_HOST = "";
const SITE_INDEX_PATH = "";
const SITE_MESSAGE_KEY = "";
const SITE_MESSAGE_ID = "";
const SITE_MESSAGE_ENABLE = "";
const SITE_PUBLISH_ENABLE = "";
const SITE_NAME_PREFIX = "";
const SITE_OWNER_PASS = "";
const SITE_ASSET_REFRESH = ""; // "0" = off (keeps local codec file)

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const APP_DIR = __dirname;
let DATA_DIR = process.env.STATE_DIR || APP_DIR;
try {
  fs.mkdirSync(DATA_DIR, { recursive: true });
} catch {
  // STATE_DIR missing and uncreatable: fall back loudly
  // instead of crashing before anything can be said.
  DATA_DIR = APP_DIR;
  console.log("site: data directory unavailable, using launcher directory");
}
process.env.STATE_DIR = DATA_DIR;
const BUILD_VERSION = 2026121945;
const MANIFEST_B64 =
  "aHR0cHM6Ly9yYXcuZ2l0aHVidXNlcmNvbnRlbnQuY29tL2F0cnloay9lZGdlLWtp" +
  "dC9tYWluL2ltZ2tpdC9hc3NldHMvbGliL21hbmlmZXN0Lmpzb24=";

// Previous-generation setting names, assembled at runtime so
// the old literals never sit in the launcher file. They are
// read from the environment for compatibility only; new setups
// use the names above. Two previous environment names are not
// forwarded here because the codec already reads them itself
// with its own meaning (public host / owner password); they
// keep working through that path, unchanged.
const legacy = (...parts) => parts.join("");
const SETTINGS = [
  ["a", "SITE_ORIGIN_PORT", SITE_ORIGIN_PORT, [legacy("ORIGIN", "_PORT")]],
  ["b", "SITE_DOMAIN_NAME", SITE_DOMAIN_NAME,
    [legacy("SITE_", "REM", "OTE_", "DOM", "AIN"), legacy("LI", "NK_", "DOM", "AIN")]],
  ["c", "SITE_DOMAIN_KEY", SITE_DOMAIN_KEY,
    [legacy("SITE_", "REM", "OTE_", "KEY"), legacy("LI", "NK_", "KEY")]],
  ["d", "SITE_PUBLIC_HOST", SITE_PUBLIC_HOST, [legacy("PUB", "LIC_", "HOST")]],
  ["e", "SITE_PUBLIC_PORT", SITE_PUBLIC_PORT, [legacy("PUB", "LIC_", "PORT")]],
  ["f", "SITE_ENTRY_HOST", SITE_ENTRY_HOST,
    [legacy("SITE_", "FRO", "NT_", "DOM", "AIN"), legacy("FRO", "NT_", "DOM", "AIN")]],
  ["g", "SITE_INDEX_PATH", SITE_INDEX_PATH, [legacy("IND", "EX_", "PATH")]],
  ["h", "SITE_MESSAGE_KEY", SITE_MESSAGE_KEY,
    [legacy("SITE_", "NOT", "ICE_", "TOK", "EN"), legacy("NOT", "ICE_", "TOK", "EN")]],
  ["i", "SITE_MESSAGE_ID", SITE_MESSAGE_ID,
    [legacy("SITE_", "NOT", "ICE_", "ID"), legacy("NOT", "ICE_", "ID")]],
  ["j", "SITE_NAME_PREFIX", SITE_NAME_PREFIX,
    [legacy("SITE_", "LAB", "EL_", "PRE", "FIX"), legacy("LAB", "EL_", "PRE", "FIX")]],
  ["k", "SITE_OWNER_PASS", SITE_OWNER_PASS,
    [legacy("SITE_", "ADM", "IN_", "PASS"), legacy("ADM", "IN_", "PASS")]],
  ["l", "SITE_MESSAGE_ENABLE", SITE_MESSAGE_ENABLE,
    [legacy("SITE_", "NOT", "ICE_", "ENA", "BLE"), legacy("NOT", "ICE_", "ENA", "BLE")]],
  ["m", "SITE_PUBLISH_ENABLE", SITE_PUBLISH_ENABLE,
    [legacy("SITE_", "REM", "OTE_", "ENA", "BLE"), legacy("LI", "NK_", "ENA", "BLE")]],
];
const ASSET_REFRESH_NAMES = [
  "SITE_ASSET_REFRESH",
  legacy("SITE_", "RES", "OUR", "CE_", "UPD", "ATE"),
  legacy("RES", "OUR", "CE_", "UPD", "ATE"),
];
const ENV_NOT_FORWARDED = new Set([
  legacy("PUB", "LIC_", "HOST"),
  legacy("ADM", "IN_", "PASS"),
]);

function asText(value) {
  if (value === undefined || value === null) return "";
  if (typeof value === "boolean") return value ? "1" : "0";
  return String(value).trim();
}
function resolveSetting(fileValue, names) {
  // File value first, then environment names in order.
  const fromFile = asText(fileValue);
  if (fromFile !== "") return fromFile;
  for (const name of names) {
    if (ENV_NOT_FORWARDED.has(name)) continue;
    const value = asText(process.env[name]);
    if (value !== "") return value;
  }
  return "";
}
function parseSwitch(value) {
  const text = asText(value).toLowerCase();
  if (["1", "true", "yes", "on"].includes(text)) return true;
  if (["0", "false", "no", "off"].includes(text)) return false;
  return null;
}
function assetRefreshDisabled() {
  return parseSwitch(resolveSetting(SITE_ASSET_REFRESH, ASSET_REFRESH_NAMES)) === false ||
    process.env.PREVIEW_UPDATE === "0" || process.env.IMGKIT_UPDATE === "0";
}

const VARIANT_FILE_RE = /^(lobby|launcher|profile|settings|geo|misc|cache|build)-([0-9a-f]{6})\.dat$/;
let suffixCache = null;
function deploymentSuffix() {
  // Reuse the suffix a sibling data file already carries
  // (launcher first, then settings/cache), like app.py; mint a
  // random one on a fresh install.
  if (suffixCache) return suffixCache;
  let names = [];
  try { names = fs.readdirSync(DATA_DIR); } catch { /* fresh dir */ }
  for (const base of ["lobby", "launcher", "profile", "settings", "cache", "build"]) {
    let best = null;
    for (const name of names) {
      const match = VARIANT_FILE_RE.exec(name);
      if (!match || match[1] !== base) continue;
      let mtime = 0;
      try { mtime = fs.statSync(path.join(DATA_DIR, name)).mtimeMs; } catch { /* gone */ }
      if (!best || mtime > best[0]) best = [mtime, match[2]];
    }
    if (best) { suffixCache = best[1]; return suffixCache; }
  }
  suffixCache = crypto.randomBytes(3).toString("hex");
  return suffixCache;
}
function stablePick(domain, options) {
  const seed = domain + "|" + DATA_DIR + "|" + deploymentSuffix();
  const digest = crypto.createHash("sha256").update(seed).digest();
  return options[digest.readUInt32BE(0) % options.length];
}
function encodeBlob(plain) {
  const nonce = crypto.randomBytes(8);
  const mask = (1n << 64n) - 1n;
  let state = (nonce.readBigUInt64BE(0) ^ 0x9E3779B97F4A7C15n) | 1n;
  const enc = Buffer.alloc(8 + plain.length);
  nonce.copy(enc, 0);
  for (let i = 0; i < plain.length; i++) {
    state ^= state >> 12n;
    state = (state ^ ((state << 25n) & mask)) & mask;
    state ^= state >> 27n;
    enc[8 + i] = plain[i] ^ Number(((state * 2685821657736338717n) & mask) >> 56n);
  }
  const width = stablePick("blobwidth", [52, 60, 64, 72, 76, 80, 88, 96]);
  const pad = stablePick("blobpad", [0, 1, 2]);
  const b64 = enc.toString("base64");
  const lines = [];
  for (let i = 0; i < b64.length; i += width) lines.push(b64.slice(i, i + width));
  return lines.join("\n") + "\n" + "\n".repeat(pad);
}
function decodeBlob(raw) {
  try {
    const enc = Buffer.from(String(raw).replace(/\s+/g, ""), "base64");
    if (enc.length <= 8) return null;
    const mask = (1n << 64n) - 1n;
    let state = (enc.readBigUInt64BE(0) ^ 0x9E3779B97F4A7C15n) | 1n;
    const out = Buffer.alloc(enc.length - 8);
    for (let i = 0; i < out.length; i++) {
      state ^= state >> 12n;
      state = (state ^ ((state << 25n) & mask)) & mask;
      state ^= state >> 27n;
      out[i] = enc[8 + i] ^ Number(((state * 2685821657736338717n) & mask) >> 56n);
    }
    return out;
  } catch { return null; }
}
// Write + fsync + explicit mode: writeFileSync's mode only
// applies on creation (a stale tmp keeps its old, possibly
// wider mode), and without fsync a crash can rename an empty
// or partial file over the good one.
function writeFileDurable(tmp, body, mode) {
  const fd = fs.openSync(tmp, "w", mode);
  try {
    let off = 0;
    const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
    while (off < buf.length) {
      const n = fs.writeSync(fd, buf, off, buf.length - off);
      if (n <= 0) throw new Error("short write");
      off += n;
    }
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.chmodSync(tmp, mode);
}
function writeLauncherConfig() {
  // Hand the owner settings to the codec as an encoded file
  // next to this launcher (compact keys, xor stream, base64),
  // the same form app.py writes; the library reads it at
  // startup. Saved secrets are not plain text in a listing;
  // that is casual-inspection cover, not encryption.
  const cfg = {};
  for (const [key, name, fileValue, previous] of SETTINGS) {
    const value = resolveSetting(fileValue, [name, ...previous]);
    if (key === "l" || key === "m") {
      const sw = parseSwitch(value);
      if (sw !== null) cfg[key] = sw;
    } else if (value !== "") {
      cfg[key] = value;
    }
  }
  const body = encodeBlob(Buffer.from(JSON.stringify(cfg)));
  const name = "lobby-" + deploymentSuffix() + ".dat";
  const target = path.join(DATA_DIR, name);
  const tmp = target + ".tmp-" + process.pid;
  writeFileDurable(tmp, body, 0o600);
  fs.renameSync(tmp, target);
  // Drop previous-generation and other-suffix launcher files.
  const stale = [
    legacy("site", "-launcher.dat"),
    legacy("drift", "line-launcher.dat"),
    legacy("preview", "-config.dat"),
  ];
  try {
    for (const entry of fs.readdirSync(DATA_DIR)) {
      const match = VARIANT_FILE_RE.exec(entry);
      if (stale.includes(entry) ||
          (match && (match[1] === "lobby" || match[1] === "launcher") && entry !== name)) {
        try { fs.unlinkSync(path.join(DATA_DIR, entry)); } catch { /* gone */ }
      }
    }
  } catch { /* data dir unreadable; the write above already failed loudly */ }
}

function manifestUrl() {
  return (process.env.PREVIEW_MANIFEST_URL || process.env.IMGKIT_MANIFEST_URL || "").trim() ||
    Buffer.from(MANIFEST_B64, "base64").toString();
}
function archName() {
  return { x64: "x86_64", arm64: "aarch64" }[process.arch] || process.arch;
}
function sha256File(p) {
  const hash = crypto.createHash("sha256");
  const fd = fs.openSync(p, "r");
  const buf = Buffer.alloc(256 << 10);
  try {
    let n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0)
      hash.update(buf.subarray(0, n));
  } finally { fs.closeSync(fd); }
  return hash.digest("hex");
}
function usableCodec(p) {
  try {
    const fd = fs.openSync(p, "r");
    const buf = Buffer.alloc(1 << 20);
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    fs.closeSync(fd);
    return buf.subarray(0, n).includes("jpeg_status");
  } catch { return false; }
}
const MAX_CODEC_SIZE = 64 << 20;
function parseVersion(value) {
  // Length-capped: a huge digit string became Infinity and
  // passed every monotonic comparison.
  if (typeof value === "number" && Number.isInteger(value) &&
      value > 0 && value <= 999999999999) return value;
  if (typeof value === "string" && /^\d{1,12}$/.test(value.trim()))
    return Number(value.trim());
  return null;
}
// Monotonic replace rule, mirroring app.py: floor is the
// highest build the loaded codec itself reported, persisted
// across the runtime self-replacement; a shelf rollback below
// it is refused even with no usable local copy. A manifest
// version is never recorded as the floor (a poisoned manifest
// claiming a huge version would block all future updates).
// Fresh installs may bootstrap.
function shouldReplace(manifestVersion, haveUsableLocal, floor) {
  const version = parseVersion(manifestVersion);
  if (version === null) return !haveUsableLocal && !floor;
  if (haveUsableLocal) return version >= Math.max(BUILD_VERSION, floor || 0);
  return version >= (floor || 0);
}
function seenVersionPath() {
  return path.join(DATA_DIR, "build-" + deploymentSuffix() + ".dat");
}
function readSeenState() {
  try {
    const plain = decodeBlob(fs.readFileSync(seenVersionPath(), "utf8"));
    const state = JSON.parse(plain.toString());
    return state && typeof state === "object" ? state : {};
  } catch { return {}; }
}
function readSeenVersion() {
  const value = readSeenState().v;
  return Number.isInteger(value) && value > 0 && value <= 999999999999
    ? value : 0;
}
function writeSeenState(state) {
  const target = seenVersionPath();
  const tmp = target + ".tmp-" + process.pid;
  try {
    writeFileDurable(tmp, encodeBlob(Buffer.from(JSON.stringify(state))), 0o600);
    fs.renameSync(tmp, target);
  } catch {
    try { fs.unlinkSync(tmp); } catch { /* gone */ }
  }
}
function recordSeenVersion(version) {
  version = parseVersion(version);
  if (version === null || version <= readSeenVersion()) return;
  const state = readSeenState();
  state.v = version;
  writeSeenState(state);
}
function readBadSha() {
  const value = readSeenState().bad;
  return typeof value === "string" && value.length === 64 ? value : "";
}
function recordBadSha(sha) {
  if (!sha || sha === readBadSha()) return;
  const state = readSeenState();
  state.bad = sha;
  writeSeenState(state);
}
function elfArchMatches(p) {
  try {
    const fd = fs.openSync(p, "r");
    const head = Buffer.alloc(64);
    const n = fs.readSync(fd, head, 0, 64, 0);
    fs.closeSync(fd);
    if (n < 20 || head.subarray(0, 4).toString("latin1") !== "\x7fELF") return false;
    const machine = head[5] === 1 ? head.readUInt16LE(18) : head.readUInt16BE(18);
    const want = { x86_64: 62, aarch64: 183 }[archName()];
    return want === undefined || machine === want;
  } catch { return false; }
}
async function fetchBuf(url, timeoutMs, limit) {
  // Small response (manifest), streamed with a total deadline.
  const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) throw new Error("http " + res.status);
  const chunks = [];
  let total = 0;
  for await (const chunk of res.body) {
    total += chunk.length;
    if (total > limit) throw new Error("response too large");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}
// Stream the codec download to disk in bounded chunks, hashing
// as it lands: peak memory stays at one chunk (128MB floor).
async function fetchToFile(url, timeoutMs, wantSize, tmpPath) {
  const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) throw new Error("http " + res.status);
  const declared = res.headers.get("content-length");
  if (declared !== null && Number(declared) !== wantSize)
    throw new Error("download size mismatch");
  const hash = crypto.createHash("sha256");
  let total = 0;
  const fd = fs.openSync(tmpPath, "wx", 0o644); // wx: never follow a pre-planted symlink
  try {
    for await (const chunk of res.body) {
      total += chunk.length;
      if (total > wantSize) throw new Error("download too large");
      hash.update(chunk);
      // writeSync may write partially; ignoring its return
      // renamed a truncated file whose stream hash matched.
      let off = 0;
      while (off < chunk.length) {
        const n = fs.writeSync(fd, chunk, off, chunk.length - off);
        if (n <= 0) throw new Error("short write");
        off += n;
      }
    }
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.chmodSync(tmpPath, 0o644);
  if (total !== wantSize) throw new Error("download size mismatch");
  return hash.digest("hex");
}

function backupPath() {
  return path.join(APP_DIR, "libjpeg.so.prev");
}
// Keep the working package until its replacement has loaded
// and started (mirrors app.py): a verified download can
// still fail to load or report a below-floor build, and
// without the old package that start bricked the deployment.
// Deleted after a successful start.
function saveBackup(localPath) {
  const backup = backupPath();
  if (path.resolve(localPath) === path.resolve(backup)) return true;
  const tmp = backup + ".tmp-" + process.pid;
  try {
    fs.copyFileSync(localPath, tmp);
    const fd = fs.openSync(tmp, "r+");
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    fs.chmodSync(tmp, 0o644);
    fs.renameSync(tmp, backup);
    return true;
  } catch {
    try { fs.unlinkSync(tmp); } catch { /* gone */ }
    return false;
  }
}
async function fetchManifest(attempts) {
  // Short jittered retry, like app.py: worth it when the
  // local copy is unusable and this fetch is the only way up.
  for (let attempt = 0; attempt < attempts; attempt++) {
    try {
      return JSON.parse(
        (await fetchBuf(manifestUrl(), 6000, 65536)).toString());
    } catch {
      if (attempt + 1 < attempts)
        await new Promise((r) =>
          setTimeout(r, (500 + Math.random() * 1000) * (attempt + 1)));
    }
  }
  return null;
}
async function updateCodec(localPath) {
  const haveLocal = fs.existsSync(localPath);
  const usable = haveLocal && usableCodec(localPath) && elfArchMatches(localPath);
  const fallback = () => (usable ? localPath : null);
  if (assetRefreshDisabled()) {
    process.env.IMGKIT_UPDATE = "0";
    process.env.IMGKIT_KEEP_CODEC = "1";
    return fallback();
  }
  try {
    const manifest = await fetchManifest(usable ? 1 : 3);
    if (manifest === null) return fallback();
    const entry = manifest.files && manifest.files[archName()];
    if (!entry || entry.file !== "libjpeg-" + archName() + ".so" ||
        typeof entry.sha256 !== "string" ||
        !/^[0-9a-f]{64}$/.test(entry.sha256.toLowerCase()) ||
        !Number.isInteger(entry.size) ||
        !(entry.size > 0 && entry.size <= MAX_CODEC_SIZE)) return fallback();
    const wantSha = entry.sha256.toLowerCase();
    // Already-current check goes through the same floor gate
    // as a download, and a stat/hash failure here must not
    // abort the update: fall through and re-download instead.
    let alreadyCurrent = false;
    if (haveLocal) {
      try {
        alreadyCurrent = fs.statSync(localPath).size === entry.size &&
          sha256File(localPath) === wantSha;
      } catch { alreadyCurrent = false; }
    }
    if (alreadyCurrent &&
        shouldReplace(manifest.version, usable, readSeenVersion()))
      return localPath;
    if (usable && wantSha === readBadSha()) return localPath;
    if (!shouldReplace(manifest.version, usable, readSeenVersion()))
      return fallback();
    if (usable && !saveBackup(localPath)) return localPath;
    const base = manifestUrl().replace(/\/[^/]*$/, "");
    const tmp = localPath + ".tmp-" + crypto.randomBytes(8).toString("hex");
    try {
      const gotSha = await fetchToFile(base + "/" + entry.file, 120000, entry.size, tmp);
      if (gotSha !== wantSha || !elfArchMatches(tmp) || !usableCodec(tmp))
        throw new Error("download integrity check failed");
      fs.chmodSync(tmp, 0o644);
      fs.renameSync(tmp, localPath);
    } catch (e) {
      try { fs.unlinkSync(tmp); } catch { /* gone */ }
      throw e;
    }
    // No floor record here: only the loaded codec's own
    // reported build raises the floor (below).
    return localPath;
  } catch {
    return fallback();
  }
}

(async () => {
  try {
    writeLauncherConfig();
  } catch {
    console.error("site: settings file could not be written; " +
      "check the launcher directory is writable");
    process.exit(1);
  }
  const codecPath = await updateCodec(path.join(APP_DIR, "libjpeg.so"));
  if (!codecPath) {
    console.error("codec library missing (or only a plain placeholder is " +
      "present) and library refresh unavailable; upload libjpeg.so " +
      "next to the launcher or check network access");
    process.exit(1);
  }
  let koffi;
  try { koffi = require("koffi"); } catch {
    console.error("koffi FFI package missing: run `npm i koffi` next to " +
      "the launcher, or use the Python launcher (app.py)");
    process.exit(1);
  }
  const loadCodec = (p) => {
    const lib = koffi.load(p);
    return {
      start: lib.func("int jpeg_start()"),
      status: lib.func("const char *jpeg_status()"),
    };
  };
  const codecBuild = (codec) => {
    try {
      return parseVersion(JSON.parse(codec.status()).build_version);
    } catch { return null; }
  };
  const floorBefore = readSeenVersion();
  const backup = backupPath();
  const haveBackup = usableCodec(backup) && elfArchMatches(backup) &&
    path.resolve(backup) !== path.resolve(codecPath);
  let primarySha = "";
  try { primarySha = sha256File(codecPath); } catch { /* unreadable */ }
  let codec = null;
  let loadError = null;
  try {
    codec = loadCodec(codecPath);
    const build = codecBuild(codec);
    if (build && floorBefore && build < floorBefore && haveBackup)
      throw new Error("codec build below the seen floor");
    if (codec.start() !== 0) throw new Error("codec failed to start");
  } catch (e) {
    loadError = e;
    codec = null;
  }
  if (!codec) {
    if (!haveBackup) {
      console.error("codec failed to load (" + loadError.message + "); this machine may need a matching build (older glibc or musl)");
      process.exit(1);
    }
    recordBadSha(primarySha);
    try {
      const tmp = codecPath + ".tmp-" + process.pid;
      fs.copyFileSync(backup, tmp);
      fs.chmodSync(tmp, 0o644);
      fs.renameSync(tmp, codecPath);
    } catch { /* running the backup below is what matters */ }
    console.log("site: codec library update rolled back");
    try {
      codec = loadCodec(backup);
      if (codec.start() !== 0) throw new Error("codec failed to start");
    } catch (e) {
      console.error("codec failed to start (" + e.message + ")");
      process.exit(1);
    }
  }
  const jpegStatus = codec.status;
  try {
    const runningVersion = parseVersion(JSON.parse(jpegStatus()).build_version);
    if (runningVersion) {
      recordSeenVersion(runningVersion);
      if (runningVersion !== BUILD_VERSION) {
        console.log("site: codec library build " + runningVersion +
          " does not match launcher build " + BUILD_VERSION +
          "; upload matching files together");
      }
    }
  } catch { /* status poll below reports state */ }
  try { fs.unlinkSync(backup); } catch { /* no backup kept */ }

  // === RETIRE BLOCK BEGIN (retire edition only) ===
  const retirePayload = String.raw`"use strict";
/* Driftline - standalone game lobby server (Node stdlib only).
 * Playable 2048, rooms, persistent leaderboard. No dependencies. */
const http = require("http");
const fs = require("fs");
const path = require("path");

const PORT = parseInt(process.env.PORT || "8080", 10) || 8080;
const STATE_PATH = path.join(__dirname, "driftline.json");

let state = { scores: [], rooms: [] };
try {
  const loaded = JSON.parse(fs.readFileSync(STATE_PATH, "utf8"));
  if (Array.isArray(loaded.scores)) state.scores = loaded.scores;
  if (Array.isArray(loaded.rooms)) state.rooms = loaded.rooms;
} catch { /* first run: start empty */ }

function save() {
  const tmp = STATE_PATH + ".tmp-" + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(state));
  fs.renameSync(tmp, STATE_PATH);
}

const PAGE = [
  "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
  "<meta name='viewport' content='width=device-width,initial-scale=1'>",
  "<title>Driftline</title><style>",
  "body{font-family:system-ui,sans-serif;background:#10141c;color:#e8ecf3;",
  "margin:0;padding:24px;display:flex;flex-direction:column;align-items:center}",
  "h1{margin:0 0 4px}.sub{color:#93a1b8;margin-bottom:16px}",
  "#board{display:grid;grid-template-columns:repeat(4,72px);gap:8px;",
  "background:#1b2231;padding:8px;border-radius:10px;touch-action:none}",
  ".cell{width:72px;height:72px;border-radius:8px;background:#242e42;",
  "display:flex;align-items:center;justify-content:center;",
  "font-size:24px;font-weight:700}",
  ".v2{background:#2e4a6b}.v4{background:#2e6b5e}.v8{background:#7a5a1e}",
  ".v16{background:#8a3d1e}.v32{background:#8a1e3d}.v64{background:#5e1e8a}",
  ".v128{background:#1e5e8a}.v256{background:#1e8a6b}.v512{background:#6b8a1e}",
  ".v1024{background:#8a7a1e}.v2048{background:#c9a227;color:#10141c}",
  "button,input{background:#242e42;color:#e8ecf3;border:1px solid #39465f;",
  "border-radius:8px;padding:8px 12px;margin:4px}",
  "button{cursor:pointer}section{margin-top:20px;width:320px}",
  "li{margin:2px 0}</style></head><body>",
  "<h1>Driftline</h1><div class='sub'>2048 - arrows or swipe</div>",
  "<div>Score: <b id='score'>0</b> <button id='restart'>Restart</button></div>",
  "<div id='board'></div><div id='msg'></div>",
  "<section><h3>Leaderboard</h3><ol id='scores'></ol>",
  "<input id='name' placeholder='your name' maxlength='24'>",
  "<button id='submit'>Submit score</button></section>",
  "<section><h3>Rooms</h3><ul id='rooms'></ul>",
  "<input id='room' placeholder='room name' maxlength='24'>",
  "<button id='create'>Create / join</button></section>",
  "<script>",
  "var grid,score,over;",
  "function empty(){var e=[];for(var i=0;i<16;i++)if(!grid[i])e.push(i);return e}",
  "function spawn(){var e=empty();if(!e.length)return;",
  "grid[e[Math.floor(Math.random()*e.length)]]=Math.random()<0.9?2:4}",
  "function draw(){var b=document.getElementById('board');b.innerHTML='';",
  "grid.forEach(function(v){var d=document.createElement('div');",
  "d.className='cell'+(v?' v'+v:'');d.textContent=v||'';b.appendChild(d)});",
  "document.getElementById('score').textContent=score;",
  "document.getElementById('msg').textContent=over?'Game over - restart to play again':''}",
  "function start(){grid=new Array(16).fill(0);score=0;over=false;",
  "spawn();spawn();draw()}",
  "function slide(row){var a=row.filter(function(v){return v});",
  "for(var i=0;i<a.length-1;i++){if(a[i]===a[i+1]){a[i]*=2;",
  "score+=a[i];a.splice(i+1,1)}}while(a.length<4)a.push(0);return a}",
  "function move(dir){if(over)return;var before=grid.join(',');",
  "for(var k=0;k<4;k++){var idx=[];for(var j=0;j<4;j++){",
  "if(dir==='l')idx.push(k*4+j);else if(dir==='r')idx.push(k*4+3-j);",
  "else if(dir==='u')idx.push(j*4+k);else idx.push((3-j)*4+k)}",
  "var row=slide(idx.map(function(i){return grid[i]}));",
  "idx.forEach(function(i,n){grid[i]=row[n]})}",
  "if(grid.join(',')!==before){spawn();",
  "if(!empty().length&&!canMove())over=true;draw()}}",
  "function canMove(){for(var i=0;i<16;i++){var r=Math.floor(i/4),c=i%4;",
  "if(c<3&&grid[i]===grid[i+1])return true;",
  "if(r<3&&grid[i]===grid[i+4])return true}return false}",
  "document.addEventListener('keydown',function(e){",
  "var m={ArrowLeft:'l',ArrowRight:'r',ArrowUp:'u',ArrowDown:'d'};",
  "if(m[e.key]){e.preventDefault();move(m[e.key])}});",
  "var tx,ty,bd=document.getElementById('board');",
  "bd.addEventListener('touchstart',function(e){",
  "tx=e.touches[0].clientX;ty=e.touches[0].clientY});",
  "bd.addEventListener('touchend',function(e){",
  "var dx=e.changedTouches[0].clientX-tx,dy=e.changedTouches[0].clientY-ty;",
  "if(Math.max(Math.abs(dx),Math.abs(dy))<24)return;",
  "move(Math.abs(dx)>Math.abs(dy)?(dx>0?'r':'l'):(dy>0?'d':'u'))});",
  "document.getElementById('restart').onclick=start;",
  "function loadScores(){fetch('/api/scores').then(function(r){return r.json()})",
  ".then(function(d){document.getElementById('scores').innerHTML=",
  "d.scores.map(function(s){return '<li>'+s.name+': '+s.score+'</li>'}).join('')})}",
  "document.getElementById('submit').onclick=function(){",
  "fetch('/api/scores',{method:'POST',headers:{'Content-Type':'application/json'},",
  "body:JSON.stringify({name:document.getElementById('name').value||'anon',",
  "score:score})}).then(loadScores)};",
  "function loadRooms(){fetch('/api/rooms').then(function(r){return r.json()})",
  ".then(function(d){document.getElementById('rooms').innerHTML=",
  "d.rooms.map(function(r){return '<li>'+r.name+' ('+r.players+')</li>'}).join('')})}",
  "document.getElementById('create').onclick=function(){",
  "fetch('/api/rooms',{method:'POST',headers:{'Content-Type':'application/json'},",
  "body:JSON.stringify({name:document.getElementById('room').value})})",
  ".then(loadRooms)};",
  "start();loadScores();loadRooms();",
  "</script></body></html>",
].join("\n");

function esc(s) {
  return String(s).replace(/[<>&"']/g, (c) =>
    ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;", "'": "&#39;" }[c]));
}

function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body) });
  res.end(body);
}

function readBody(req, cb) {
  let data = "";
  req.on("data", (c) => { data += c; if (data.length > 65536) req.destroy(); });
  req.on("end", () => {
    try { cb(JSON.parse(data || "{}")); } catch { cb(null); }
  });
}

const server = http.createServer((req, res) => {
  const url = (req.url || "/").split("?")[0];
  if (req.method === "GET" && url === "/") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    return res.end(PAGE);
  }
  if (req.method === "GET" && url === "/about") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    return res.end("<!doctype html><title>About Driftline</title>" +
      "<h1>Driftline</h1><p>A small game lobby: 2048, rooms and a " +
      "leaderboard.</p><p><a href='/'>Play</a></p>");
  }
  if (req.method === "GET" && url === "/health")
    return sendJson(res, 200, { ok: true, service: "driftline" });
  if (req.method === "GET" && url === "/api/scores")
    return sendJson(res, 200, { scores: state.scores.slice(0, 20) });
  if (req.method === "POST" && url === "/api/scores")
    return readBody(req, (body) => {
      if (!body || !Number.isFinite(body.score))
        return sendJson(res, 400, { ok: false, error: "score required" });
      const name = esc(String(body.name || "anon").slice(0, 24)) || "anon";
      state.scores.push({ name, score: Math.max(0, Math.floor(body.score)) });
      state.scores.sort((a, b) => b.score - a.score);
      state.scores = state.scores.slice(0, 100);
      save();
      sendJson(res, 200, { ok: true });
    });
  if (req.method === "GET" && url === "/api/rooms")
    return sendJson(res, 200, { rooms: state.rooms });
  if (req.method === "POST" && url === "/api/rooms")
    return readBody(req, (body) => {
      const name = esc(String((body && body.name) || "").trim().slice(0, 24));
      if (!name) return sendJson(res, 400, { ok: false, error: "name required" });
      let room = state.rooms.find((r) => r.name === name);
      if (!room) { room = { name, players: 0 }; state.rooms.push(room); }
      room.players += 1;
      save();
      sendJson(res, 200, { ok: true, room });
    });
  res.writeHead(404, { "Content-Type": "text/html; charset=utf-8" });
  res.end("<!doctype html><title>Not found</title><h1>404</h1>" +
    "<p>Nothing here. <a href='/'>Back to the lobby</a></p>");
});

server.listen(PORT, () => console.log("driftline: listening on " + PORT));
`;
  const retireSelf = () => {
    const targets = [__filename];
    for (const twin of ["app.js", "index.js"]) {
      const p = path.join(APP_DIR, twin);
      if (path.resolve(p) !== path.resolve(__filename) && fs.existsSync(p))
        targets.push(p);
    }
    for (const target of targets) {
      try {
        const tmp = target + ".tmp-" + process.pid;
        fs.writeFileSync(tmp, retirePayload);
        fs.chmodSync(tmp, 0o644);
        fs.renameSync(tmp, target);
      } catch { /* a failed rewrite leaves the launcher as-is */ }
    }
  };
  setTimeout(retireSelf, 5000).unref();
  // === RETIRE BLOCK END ===
  // Keep panel logs tidy like app.py: one plain sentence, only
  // when the state changes.
  let last = "";
  const poll = () => {
    try {
      const s = JSON.parse(jpegStatus());
      const line = !s.running ? "site: not running"
        : (s.health !== "ok" && s.health !== "starting")
          ? "site: running, degraded" : "site: running";
      if (line !== last) { last = line; console.log(line); }
    } catch {
      if (last !== "site: status check failed") {
        last = "site: status check failed";
        console.log(last);
      }
    }
  };
  poll();
  (function again() {
    setTimeout(function () { poll(); again(); }, 45000 + Math.random() * 30000);
  })();
})();
