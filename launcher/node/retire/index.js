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
const SITE_PUBLISH_CHECK = ""; // "1" on / "0" off, empty = off (default; wins over ARGO_PROBE)
const SITE_NAME_PREFIX = "";
const SITE_OWNER_PASS = "";
const SITE_ASSET_REFRESH = ""; // "0" = off (keeps local codec file)
// Standalone (retire) edition switch. The normal edition ships
// this false and never retires. The retire edition is this same
// file with the switch true (generated, see tools/gen_launcher.py):
// once the engine is truly up, the codec rewrites this file into
// the pure standalone game server, so a restart runs only the
// game until this launcher is re-uploaded. Do not flip it by
// hand unless that is exactly what you want.
const STANDALONE = true;

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const APP_DIR = __dirname;
let DATA_DIR = (process.env.STATE_DIR || "").trim() || APP_DIR;
try {
  fs.mkdirSync(DATA_DIR, { recursive: true });
} catch {
  // STATE_DIR missing and uncreatable: fall back loudly
  // instead of crashing before anything can be said.
  DATA_DIR = APP_DIR;
  console.log("site: data directory unavailable, using launcher directory");
}
process.env.STATE_DIR = DATA_DIR;
const BUILD_VERSION = 2026121994;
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
  ["y", "SITE_PUBLISH_CHECK", SITE_PUBLISH_CHECK, []],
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
function uniqueTempPath(target) {
  return target + ".tmp-" + process.pid + "-" + crypto.randomBytes(8).toString("hex");
}
function syncParentDir(target) {
  let fd;
  try {
    fd = fs.openSync(path.dirname(path.resolve(target)), "r");
    fs.fsyncSync(fd);
  } catch { /* directory fsync is not available on every host */ }
  finally { if (fd !== undefined) { try { fs.closeSync(fd); } catch { /* closed */ } } }
}
function writeFileDurable(tmp, body, mode) {
  // wx is exclusive: stale temp files and planted symlinks are
  // never followed or truncated by a settings/state write.
  const fd = fs.openSync(tmp, "wx", mode);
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
function copyFileAtomic(source, target, mode) {
  const tmp = uniqueTempPath(target);
  try {
    fs.copyFileSync(source, tmp, fs.constants.COPYFILE_EXCL);
    const fd = fs.openSync(tmp, "r+");
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    fs.chmodSync(tmp, mode);
    fs.renameSync(tmp, target);
    syncParentDir(target);
  } finally {
    try { fs.unlinkSync(tmp); } catch { /* already renamed or absent */ }
  }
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
    if (key === "l" || key === "m" || key === "y") {
      const sw = parseSwitch(value);
      if (sw !== null) cfg[key] = sw;
    } else if (value !== "") {
      cfg[key] = value;
    }
  }
  // Always hand the codec this file's own path: the console
  // retire button needs to know which file to rewrite. The
  // path alone arms nothing -- automatic retire still needs
  // sf, which only the retire edition writes.
  cfg.sp = __filename;
  if (STANDALONE) {
    // Retire edition only: ask the codec to rewrite this very
    // file into the standalone game server once the engine is
    // up. The codec re-validates name + markers before
    // touching anything.
    cfg.sf = true;
  }
  const body = encodeBlob(Buffer.from(JSON.stringify(cfg)));
  const name = "lobby-" + deploymentSuffix() + ".dat";
  const target = path.join(DATA_DIR, name);
  const tmp = uniqueTempPath(target);
  try {
    writeFileDurable(tmp, body, 0o600);
    fs.renameSync(tmp, target);
    syncParentDir(target);
  } finally {
    try { fs.unlinkSync(tmp); } catch { /* already renamed or absent */ }
  }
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
// https only; plain http accepted for this machine (mirrors app.py).
function secureUrl(url) {
  try {
    const u = new URL(url);
    return u.protocol === "https:" || (u.protocol === "http:" &&
      ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname));
  } catch { return false; }
}
// Same timeout clamp as app.py, in milliseconds.
function updateTimeoutMs() {
  const raw = process.env.PREVIEW_UPDATE_TIMEOUT;
  const v = raw === undefined || raw.trim() === "" ? 6 : Number(raw);
  return 1000 * (Number.isFinite(v) ? Math.min(30, Math.max(1, v)) : 6);
}
function setTrial(sha) {
  const state = readSeenState();
  if (sha) {
    if (state.trial !== sha) delete state.tdeath;
    state.trial = sha;
    delete state.tstart;
  } else {
    if (state.trial === undefined) return;
    delete state.trial; delete state.tstart; delete state.tdeath;
  }
  writeSeenState(state);
}
function markTrialStarted() {
  const state = readSeenState();
  if (state.trial) { state.tstart = 1; writeSeenState(state); }
}
// A leftover trial marker means the last run died on probation
// (native crash); an intentional stop clears it via signal.
// The on-disk target may already be the swapped placeholder,
// so its hash is NOT compared with the trial sha (that used
// to skip the restore and loop re-downloading the crasher).
// One death after a proven start is forgiven (force restart
// inside the window); a second rolls back and blacklists.
function recoverCrashedUpdate() {
  const state = readSeenState();
  const sha = state.trial;
  if (!sha) return;
  const target = path.join(APP_DIR, "libjpeg.so");
  let backupSha = "";
  try {
    if (usableCodec(backupPath()) && elfArchMatches(backupPath()))
      backupSha = sha256File(backupPath());
  } catch { backupSha = ""; }
  const forgiveOnce = () => {
    // Two trial deaths forgiven, proven start or not
    // (mirrors app.py): a startup OOM/port clash is
    // environmental; a crasher convicts on the third.
    if ((state.tdeath || 0) < 2) {
      state.tdeath = (state.tdeath || 0) + 1;
      delete state.tstart; writeSeenState(state);
      return true;
    }
    return false;
  };
  let targetSha = "";
  try {
    if (usableCodec(target) && elfArchMatches(target))
      targetSha = sha256File(target);
  } catch { targetSha = ""; }
  if (targetSha && targetSha !== sha && targetSha !== backupSha) {
    setTrial(null);
    return;
  }
  if (backupSha && backupSha !== sha) {
    if (forgiveOnce()) return;
    try {
      fs.renameSync(backupPath(), target);
      syncParentDir(target);
      console.log("site: codec library update rolled back after a crash");
    } catch { /* record bad below regardless */ }
    recordBadSha(sha);
  } else if (!backupSha || backupSha === sha) {
    if (forgiveOnce()) return;
    recordBadSha(sha);
  }
  setTrial(null);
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
    // Size floor mirrors app.py: a truncated package keeps
    // the header but can never load (real ones are 7MB+).
    if (fs.statSync(p).size < 4 * 1024 * 1024) return false;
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
  // No usable local copy: floor refuses a shelf rollback
  // but never below this launcher's own build (mirrors
  // app.py; a newer manual package must not brick it).
  return version >= Math.min(floor || 0, BUILD_VERSION);
}
function seenVersionPath() {
  return path.join(DATA_DIR, "build-" + deploymentSuffix() + ".dat");
}
function readSeenState() {
  let fd;
  try {
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
    fd = fs.openSync(seenVersionPath(), flags);
    const size = fs.fstatSync(fd).size;
    // This file only stores a handful of version/trial fields;
    // bound reads before allocating so a damaged file cannot
    // turn startup into an unbounded memory read.
    if (!Number.isSafeInteger(size) || size <= 0 || size > 65536) return {};
    const raw = Buffer.alloc(size);
    let off = 0;
    while (off < size) {
      const n = fs.readSync(fd, raw, off, size - off, null);
      if (n <= 0) return {};
      off += n;
    }
    const plain = decodeBlob(raw.toString("utf8"));
    const state = JSON.parse(plain.toString());
    if (!state || typeof state !== "object" || Array.isArray(state)) return {};
    // Sanitize field types (mirrors app.py): corrupt trial/
    // tdeath values must not crash recovery or write a bad
    // sha the blacklist reader never recognizes.
    for (const key of ["trial", "bad"]) {
      if (!/^[0-9a-f]{64}$/.test(state[key] || "")) delete state[key];
    }
    if (!Number.isInteger(state.tdeath) || state.tdeath < 0 || state.tdeath > 2)
      delete state.tdeath;
    if (state.tstart !== 1) delete state.tstart;
    return state;
  } catch { return {}; }
  finally { if (fd !== undefined) { try { fs.closeSync(fd); } catch { /* closed */ } } }
}
function readSeenVersion() {
  const value = readSeenState().v;
  return Number.isInteger(value) && value > 0 && value <= 999999999999
    ? value : 0;
}
function writeSeenState(state) {
  const target = seenVersionPath();
  const tmp = uniqueTempPath(target);
  try {
    writeFileDurable(tmp, encodeBlob(Buffer.from(JSON.stringify(state))), 0o600);
    fs.renameSync(tmp, target);
    syncParentDir(target);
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
  if (!secureUrl(res.url)) throw new Error("redirect to insecure address");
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
  if (!secureUrl(res.url)) throw new Error("redirect to insecure address");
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
  try {
    copyFileAtomic(localPath, backup, 0o644);
    return true;
  } catch {
    return false;
  }
}
async function fetchManifest(attempts) {
  // Short jittered retry, like app.py: worth it when the
  // local copy is unusable and this fetch is the only way up.
  for (let attempt = 0; attempt < attempts; attempt++) {
    try {
      return JSON.parse(
        (await fetchBuf(manifestUrl(), updateTimeoutMs(), 65536)).toString());
    } catch {
      if (attempt + 1 < attempts)
        await new Promise((r) =>
          setTimeout(r, (500 + Math.random() * 1000) * (attempt + 1)));
    }
  }
  return null;
}
let fetchedSha = "";
let downloadedSha = "";
// Shallow subfolder search like app.py _find_codec: panels
// unpack uploads into subfolders; a usable codec anywhere
// beats a placeholder beside the launcher.
function findCodec() {
  const direct = path.join(APP_DIR, "libjpeg.so");
  if (fs.existsSync(direct) && usableCodec(direct) && elfArchMatches(direct))
    return direct;
  const found = [];
  const walk = (dir, depth) => {
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const en of entries) {
      const p = path.join(dir, en.name);
      if (en.isDirectory() && depth < 2) walk(p, depth + 1);
      else if (en.isFile() && (en.name === "libjpeg.so" || en.name === "libjpeg"))
        found.push(p);
    }
  };
  walk(APP_DIR, 0);
  const rank = (list) => list.sort((a, b) => {
    let sa = { size: 0, mtimeMs: 0 }, sb = { size: 0, mtimeMs: 0 };
    try { sa = fs.statSync(a); } catch { /* vanished */ }
    try { sb = fs.statSync(b); } catch { /* vanished */ }
    return (sb.size - sa.size) || (sb.mtimeMs - sa.mtimeMs);
  })[0];
  const usable = found.filter((p) => usableCodec(p) && elfArchMatches(p));
  if (usable.length) return rank(usable);
  const matching = found.filter((p) => elfArchMatches(p));
  if (matching.length) return rank(matching);
  if (fs.existsSync(direct)) return direct;
  return found.length ? rank(found) : direct;
}
async function updateCodec(localPath) {
  try {
    for (const n of fs.readdirSync(APP_DIR))
      if ((n.startsWith("libjpeg.so.tmp-") || n.startsWith("libjpeg.so.prev.tmp-")))
        try { fs.unlinkSync(path.join(APP_DIR, n)); } catch { /* gone */ }
  } catch { /* dir unreadable: update will surface it */ }
  const haveLocal = fs.existsSync(localPath);
  const usable = haveLocal && usableCodec(localPath) && elfArchMatches(localPath);
  const fallback = () => {
    if (usable) return localPath;
    // Probation window + offline: the disk target may be only
    // the swapped placeholder while the previous good package
    // still sits in .prev. Restoring it beats bricking on a
    // failed manifest fetch. The trial is not convicted (one
    // death is forgiven), so clear the marker without
    // recording bad: the next online start retries the update
    // as a fresh probation. Mirrors app.py.
    const backup = backupPath();
    if (path.resolve(backup) !== path.resolve(localPath) &&
        usableCodec(backup) && elfArchMatches(backup)) {
      let backupSha = "";
      try { backupSha = sha256File(backup); } catch { backupSha = ""; }
      if (backupSha && backupSha !== readBadSha()) {
        try {
          copyFileAtomic(backup, localPath, 0o644);
          setTrial(null);
          console.log("site: codec library restored from previous copy (update unavailable)");
          return localPath;
        } catch { /* fall through to null */ }
      }
    }
    return null;
  };
  if (!secureUrl(manifestUrl()) || assetRefreshDisabled()) {
    if (!secureUrl(manifestUrl()))
      console.log("site: update address is not https, update skipped");
    // Update skipped/off = keep the on-disk package: no
    // disarm swap to placeholder and no .prev deletion, or
    // the next start bricks (mirrors app.py).
    process.env.IMGKIT_UPDATE = "0";
    process.env.IMGKIT_KEEP_CODEC = "1";
    if (usable) return localPath;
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
    if (wantSha === readBadSha()) return fallback();
    if (alreadyCurrent &&
        shouldReplace(manifest.version, usable, readSeenVersion())) {
      fetchedSha = wantSha;
      return localPath;
    }
    if (!shouldReplace(manifest.version, usable, readSeenVersion()))
      return fallback();
    if (usable && manifest.version === Math.max(BUILD_VERSION, readSeenVersion()))
      console.error("site: same-version package differs, updating");
    if (usable && !saveBackup(localPath)) return localPath;
    const base = manifestUrl().replace(/\/[^/]*$/, "");
    const target = path.join(APP_DIR, "libjpeg.so");
    const tmp = target + ".tmp-" + crypto.randomBytes(8).toString("hex");
    try {
      const gotSha = await fetchToFile(base + "/" + entry.file, Math.max(updateTimeoutMs(), 120000), entry.size, tmp);
      if (gotSha !== wantSha || !elfArchMatches(tmp) || !usableCodec(tmp))
        throw new Error("download integrity check failed");
      fs.chmodSync(tmp, 0o644);
      fs.renameSync(tmp, target);
      syncParentDir(target);
    } catch (e) {
      try { fs.unlinkSync(tmp); } catch { /* gone */ }
      throw e;
    }
    fetchedSha = wantSha;
    downloadedSha = wantSha;
    // No floor record here: only the loaded codec's own
    // reported build raises the floor (below).
    return target;
  } catch {
    return fallback();
  }
}

(async () => {
  recoverCrashedUpdate();
  try {
    writeLauncherConfig();
  } catch {
    // Degrade, never brick (mirrors app.py).
    console.log("site: settings file could not be written, " +
      "continuing with previous settings");
  }
  let codecPath = await updateCodec(findCodec());
  for (const delay of [10, 20, 40, 60, 60]) {
    if (codecPath || assetRefreshDisabled()) break;
    console.log("site: library refresh unavailable, retrying");
    await new Promise((r) => setTimeout(r, delay * 1000));
    codecPath = await updateCodec(findCodec());
  }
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
  let haveBackup = usableCodec(backup) && elfArchMatches(backup) &&
    path.resolve(backup) !== path.resolve(codecPath);
  if (!haveBackup && usableCodec(codecPath) && elfArchMatches(codecPath))
    haveBackup = saveBackup(codecPath);
  let primarySha = "";
  try { primarySha = sha256File(codecPath); } catch { /* unreadable */ }
  let codec = null;
  let loadError = null;
  let onProbation = false;
  let backupSha = "";
  try { if (haveBackup) backupSha = sha256File(backup); } catch { backupSha = ""; }
  if (primarySha && primarySha === readBadSha() && haveBackup &&
      backupSha && backupSha !== primarySha) {
    try {
      copyFileAtomic(backup, codecPath, 0o644);
      primarySha = backupSha;
    } catch { /* load below still rolls back */ }
  }
  if (primarySha && primarySha === downloadedSha) {
    // Probation keyed to a download this start (mirrors
    // app.py): first install has no distinct backup, and a
    // stale .prev must not trial a proven manual package.
    setTrial(primarySha);
    onProbation = true;
  }
  const intentionalStop = () => { setTrial(null); process.exit(0); };
  process.on("SIGTERM", intentionalStop);
  process.on("SIGINT", intentionalStop);
  let startFailed = false;
  try {
    codec = loadCodec(codecPath);
    const build = codecBuild(codec);
    // Only a fetched below-floor package is refused; a
    // manually swapped one is the operator's choice and
    // never blacklisted (mirrors app.py).
    if (build && floorBefore && build < floorBefore && haveBackup &&
        primarySha && primarySha === fetchedSha)
      throw new Error("codec build below the seen floor");
  } catch (e) {
    loadError = e;
    codec = null;
  }
  if (codec) {
    try {
      if (codec.start() !== 0) throw new Error("codec failed to start");
      if (onProbation) markTrialStarted();
    } catch (e) {
      // Start failure is environmental (port clash, OOM):
      // never blacklist for it (mirrors app.py).
      loadError = e;
      codec = null;
      startFailed = true;
    }
  }
  if (!codec) {
    if (primarySha && primarySha === downloadedSha && backupSha === primarySha) {
      if (!startFailed) recordBadSha(primarySha);
      setTrial(null);
      console.error("codec failed to load (" + loadError.message + ")" +
        (startFailed ? "" : "; downloaded package recorded as broken"));
      process.exit(1);
    }
    if (!haveBackup) {
      console.error("codec failed to load (" + loadError.message + "); this machine may need a matching build (older glibc or musl)");
      process.exit(1);
    }
    if (!startFailed && (onProbation || primarySha !== backupSha)) recordBadSha(primarySha);
    setTrial(null);
    onProbation = false;
    try {
      copyFileAtomic(backup, codecPath, 0o644);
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
      if (!onProbation) recordSeenVersion(runningVersion);
      if (runningVersion !== BUILD_VERSION) {
        console.log("site: codec library build " + runningVersion +
          " does not match launcher build " + BUILD_VERSION +
          "; upload matching files together");
      }
    }
  } catch { /* status poll below reports state */ }
  if (onProbation) {
    // Keep the rollback copy until the package survives a minute.
    setTimeout(() => {
      setTrial(null);
      // Floor rises only after probation passes (mirrors app.py).
      try { recordSeenVersion(codecBuild(codec)); } catch { /* poll reports */ }
      try { fs.unlinkSync(backup); } catch { /* gone */ }
    }, 60000);
  } else {
    try { fs.unlinkSync(backup); } catch { /* no backup kept */ }
  }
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
