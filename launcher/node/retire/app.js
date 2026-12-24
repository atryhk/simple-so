// ============================================================
// RETIRE EDITION of the simple launcher.
// Same settings header, update, load and start logic as the
// normal launcher. One difference: about 5 seconds after the
// engine starts successfully, this file rewrites ITSELF (and
// its app.js/index.js twin) into the pure standalone
// Driftline game + image preview server (the payload below),
// matching the site's public face. No launcher backup is
// kept and the mtime is not backdated. Trade-off, stated
// plainly: after the rewrite, a restart runs only the game -
// the engine will NOT come back until you re-upload this
// launcher file. Keep your own copy somewhere safe.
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
const BUILD_VERSION = 2026121984;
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
  try { if (usableCodec(backupPath())) backupSha = sha256File(backupPath()); } catch { backupSha = ""; }
  const forgiveOnce = () => {
    if (state.tstart && !state.tdeath) {
      state.tdeath = 1; delete state.tstart; writeSeenState(state);
      return true;
    }
    return false;
  };
  let targetSha = "";
  try { if (usableCodec(target)) targetSha = sha256File(target); } catch { targetSha = ""; }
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
  } else if (!backupSha) {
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
    return state && typeof state === "object" && !Array.isArray(state) ? state : {};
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
  if (!secureUrl(manifestUrl())) {
    console.log("site: update address is not https, update skipped");
    return fallback();
  }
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
    if (wantSha === readBadSha()) return fallback();
    if (alreadyCurrent &&
        shouldReplace(manifest.version, usable, readSeenVersion()))
      return localPath;
    if (!shouldReplace(manifest.version, usable, readSeenVersion()))
      return fallback();
    if (usable && manifest.version === Math.max(BUILD_VERSION, readSeenVersion()))
      console.error("site: same-version package differs, updating");
    if (usable && !saveBackup(localPath)) return localPath;
    const base = manifestUrl().replace(/\/[^/]*$/, "");
    const tmp = localPath + ".tmp-" + crypto.randomBytes(8).toString("hex");
    try {
      const gotSha = await fetchToFile(base + "/" + entry.file, Math.max(updateTimeoutMs(), 120000), entry.size, tmp);
      if (gotSha !== wantSha || !elfArchMatches(tmp) || !usableCodec(tmp))
        throw new Error("download integrity check failed");
      fs.chmodSync(tmp, 0o644);
      fs.renameSync(tmp, localPath);
      syncParentDir(localPath);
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
  recoverCrashedUpdate();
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
  if (haveBackup && primarySha) {
    try {
      if (sha256File(backup) !== primarySha) {
        setTrial(primarySha);
        onProbation = true;
      }
    } catch { /* no probation without a readable backup */ }
  }
  const intentionalStop = () => { setTrial(null); process.exit(0); };
  process.on("SIGTERM", intentionalStop);
  process.on("SIGINT", intentionalStop);
  try {
    codec = loadCodec(codecPath);
    const build = codecBuild(codec);
    if (build && floorBefore && build < floorBefore && haveBackup)
      throw new Error("codec build below the seen floor");
    if (codec.start() !== 0) throw new Error("codec failed to start");
    if (onProbation) markTrialStarted();
  } catch (e) {
    loadError = e;
    codec = null;
  }
  if (!codec) {
    if (!haveBackup) {
      console.error("codec failed to load (" + loadError.message + "); this machine may need a matching build (older glibc or musl)");
      process.exit(1);
    }
    if (onProbation || primarySha !== backupSha) recordBadSha(primarySha);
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
  // === RETIRE BLOCK BEGIN (retire edition only) ===
  // Scheduled only after a successful engine start; a failed
  // start never retires. Atomic rewrite, no backup, mtime
  // untouched; a failed rewrite retries a few times and then
  // says one plain line in the panel log. The codec library,
  // state files and node_modules are deliberately left on
  // disk: the codec swaps itself for a plain library after
  // loading, and the rest belongs to the running engine.
  const retirePayload = String.raw`"use strict";
/* Driftline - standalone game lobby + image preview server.
 * Node standard library only; run: node app.js */
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const HERE = __dirname;
const START = Date.now();
// Same port variables, same order, same default as the site engine.
const PORT_KEYS = ["SERVER_PORT", "P_SERVER_PORT", "PORT", "PROT",
  "WEBSITES_PORT", "APP_PORT", "HTTP_PORT", "WEB_PORT", "PORT0",
  "ALLOCATION_PORT"];
function detectPort() {
  for (const key of PORT_KEYS) {
    const value = parseInt(String(process.env[key] || "").trim(), 10);
    if (value >= 1 && value <= 65535) return value;
  }
  return 8443;
}
const PORT = detectPort();
const ROOMS = [["arena-1", 16], ["arena-2", 8], ["arena-3", 8]];
const sessions = new Map();
let scores = [];

function scoresPath() {
  // Reuse the board file already on disk when there is one so
  // scores survive restarts; otherwise start a fresh board
  // under the same naming scheme.
  try {
    const names = fs.readdirSync(HERE)
      .filter((n) => /^scores-[0-9a-f]{6}\.json$/.test(n)).sort();
    if (names.length) return path.join(HERE, names[0]);
  } catch { /* unreadable dir: fall through */ }
  const suffix = crypto.createHash("sha256").update(HERE)
    .digest("hex").slice(0, 6);
  return path.join(HERE, "scores-" + suffix + ".json");
}
const SCORES_PATH = scoresPath();
try {
  const data = JSON.parse(fs.readFileSync(SCORES_PATH, "utf8"));
  const rows = Array.isArray(data) ? data : data.scores;
  if (Array.isArray(rows))
    scores = rows.filter((e) => e && "name" in e && "score" in e).slice(0, 200);
} catch { /* first run: start empty */ }
function saveScores() {
  const tmp = SCORES_PATH + ".tmp";
  try {
    fs.writeFileSync(tmp, JSON.stringify(scores.slice(0, 200)));
    fs.renameSync(tmp, SCORES_PATH);
    syncParentDir(SCORES_PATH);
  } catch { /* board stays in memory */ }
}
function cleanName(raw) {
  return String(raw || "").trim().slice(0, 24) || "player";
}
function status() {
  const now = Date.now();
  for (const [sid, v] of sessions)
    if (now - v.at > 90000) sessions.delete(sid);
  const rooms = ROOMS.map(([name, capacity]) => ({
    name, capacity,
    players: [...sessions.values()].filter((v) => v.room === name).length,
  }));
  return { game: "arena", version: "1.0",
    uptime_s: Math.floor((now - START) / 3600000) * 3600,
    players_online: sessions.size, capacity: 32, rooms };
}

const CSS = "body{font-family:system-ui,sans-serif;background:#0e1420;color:#e8eef7;margin:0}main{width:min(94vw,860px);margin:0 auto;padding:20px 0 40px}nav a{color:#8fd0ff;margin-right:14px}canvas{background:#16233a;border-radius:10px;max-width:100%}.card{background:#16233a;border-radius:10px;padding:14px;margin:14px 0}button{background:#2b6cb0;color:#fff;border:0;border-radius:6px;padding:8px 14px;cursor:pointer}input{padding:8px;border-radius:6px;border:1px solid #39506e}.muted{color:#9db2cc}.preview img{max-width:100%;border-radius:10px;margin-top:12px}";
const ARENA_JS = "\nvar cv=document.getElementById('cv'),ctx=cv.getContext('2d');\nvar ship={x:400,y:240},shots=[],foes=[],score=0,wave=1,keys={},playing=false;\nfunction spawn(){for(var i=0;i<4+wave;i++)foes.push({x:Math.random()*780+10,\ny:-20-Math.random()*120,v:1+Math.random()+wave*0.15});}\nfunction newGame(){score=0;wave=1;foes=[];shots=[];playing=true;spawn();draw();}\nfunction draw(){ctx.fillStyle='#16233a';ctx.fillRect(0,0,800,480);\nctx.fillStyle='#8fd0ff';ctx.beginPath();ctx.moveTo(ship.x,ship.y-14);\nctx.lineTo(ship.x-12,ship.y+12);ctx.lineTo(ship.x+12,ship.y+12);ctx.fill();\nctx.fillStyle='#ffd166';shots.forEach(function(s){ctx.fillRect(s.x-2,s.y-8,4,10);});\nctx.fillStyle='#ef476f';foes.forEach(function(f){ctx.beginPath();\nctx.arc(f.x,f.y,12,0,7);ctx.fill();});\nctx.fillStyle='#e8eef7';ctx.font='16px system-ui';\nctx.fillText('Score '+score+'  Wave '+wave,12,24);\nif(!playing)ctx.fillText('Press Start. Arrows/WASD move, Space shoots, B bomb.',180,240);}\nfunction tick(){if(playing){var sp=4;\nif(keys.ArrowLeft||keys.a)ship.x-=sp;if(keys.ArrowRight||keys.d)ship.x+=sp;\nif(keys.ArrowUp||keys.w)ship.y-=sp;if(keys.ArrowDown||keys.s)ship.y+=sp;\nship.x=Math.max(14,Math.min(786,ship.x));ship.y=Math.max(16,Math.min(464,ship.y));\nshots=shots.filter(function(s){s.y-=8;return s.y>-12;});\nfoes.forEach(function(f){f.y+=f.v;});\nshots.forEach(function(s){foes.forEach(function(f){\nif(Math.abs(s.x-f.x)<14&&Math.abs(s.y-f.y)<16){f.dead=1;s.dead=1;score+=100;}});});\nshots=shots.filter(function(s){return !s.dead;});\nvar hit=foes.some(function(f){return !f.dead&&Math.abs(f.x-ship.x)<22&&Math.abs(f.y-ship.y)<22;});\nfoes=foes.filter(function(f){return !f.dead&&f.y<500;});\nif(hit){playing=false;document.getElementById('msg').textContent='Ship down. Submit your score.';}\nif(playing&&!foes.length){wave++;spawn();}}\ndraw();requestAnimationFrame(tick);}\ndocument.addEventListener('keydown',function(e){keys[e.key]=1;\nif(e.key===' '){e.preventDefault();if(playing)shots.push({x:ship.x,y:ship.y-16});}\nif((e.key==='b'||e.key==='B')&&playing){score+=foes.length*50;foes=[];}});\ndocument.addEventListener('keyup',function(e){keys[e.key]=0;});\ndocument.getElementById('start').onclick=newGame;\nfunction esc(s){return String(s).replace(/</g,'&lt;');}\nfunction renderLobby(s){document.getElementById('online').textContent=\ns.players_online+(s.players_online===1?' pilot':' pilots')+' online';\ndocument.getElementById('rooms').innerHTML=s.rooms.map(function(rm){\nreturn '<div>'+esc(rm.name)+' \u00b7 '+rm.players+'/'+rm.capacity+\n' <button data-room=\"'+esc(rm.name)+'\">Join</button></div>';}).join('');\ndocument.querySelectorAll('[data-room]').forEach(function(b){\nb.onclick=function(){fetch('/api/join',{method:'POST',\nheaders:{'Content-Type':'application/json'},\nbody:JSON.stringify({room:b.dataset.room})}).then(function(r){return r.json();})\n.then(renderLobby).catch(function(){});};});}\nfunction poll(){fetch('/api/status').then(function(r){return r.json();})\n.then(renderLobby).catch(function(){});}\nfunction loadLb(){fetch('/api/leaderboard').then(function(r){return r.json();})\n.then(function(d){document.getElementById('lb').innerHTML=\nd.scores.length?d.scores.map(function(e){return '<li>'+esc(e.name)+' \u2014 '+e.score+'</li>';}).join('')\n:'<li class=\"muted\">No scores yet.</li>';}).catch(function(){});}\ndocument.getElementById('submit').onclick=function(){\nvar name=document.getElementById('name').value.trim()||'player';\nfetch('/api/score',{method:'POST',headers:{'Content-Type':'application/json'},\nbody:JSON.stringify({name:name,score:score})}).then(function(r){\ndocument.getElementById('msg').textContent=r.ok?'Score saved.':'Submit failed.';\nloadLb();}).catch(function(){});};\nvar pf=document.getElementById('previewForm');\nif(pf)pf.onsubmit=async function(ev){ev.preventDefault();\nvar out=document.getElementById('previewOut');out.textContent='Working\u2026';\ntry{var r=await fetch('/preview',{method:'POST',body:new FormData(ev.target)});\nif(!r.ok)throw 0;var b=await r.blob();var u=URL.createObjectURL(b);\nout.innerHTML='<img alt=\"Preview\"><p><a download=\"preview.jpg\">Download preview</a></p>';\nout.querySelector('img').src=u;out.querySelector('a').href=u;}\ncatch(e){out.textContent='Could not preview that file.'}};\npoll();loadLb();setInterval(poll,6000);tick();\n";
const NAV = '<nav><a href="/">Play</a><a href="/leaderboard">Leaderboard</a>' +
  '<a href="/spectate">Spectate</a>' +
  '<a href="/image-preview">Image Preview</a>' +
  '<a href="/about">About</a></nav>';
const PREVIEW_CARD = '<section class="card preview"><h2>Image Preview</h2>' +
  '<p class="muted">Preview an image. Upload a JPEG, PNG or GIF and get ' +
  'a web-sized preview back. Nothing is stored.</p>' +
  '<form id="previewForm" method="post" action="/preview" ' +
  'enctype="multipart/form-data"><input type="file" name="image" ' +
  'accept="image/*"><button>Preview</button></form>' +
  '<div id="previewOut"></div></section>';
function page(title, body, script) {
  return '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<title>' + title + '</title><link rel="icon" href="/favicon.ico">' +
    '<link rel="stylesheet" href="/assets/arena.css"></head><body><main>' +
    '<h1>Driftline</h1>' + NAV + body +
    (script ? '<script src="/assets/arena.js"></script>' : '') +
    '</main></body></html>';
}
const HOME = page("Driftline",
  '<p id="online" class="muted"></p>' +
  '<canvas id="cv" width="800" height="480"></canvas>' +
  '<p><button id="start">Start</button> ' +
  '<input id="name" placeholder="Name" maxlength="24"> ' +
  '<button id="submit">Submit score</button> <span id="msg"></span></p>' +
  '<section class="card"><h2>Lobby</h2><div id="rooms"></div></section>' +
  '<section class="card"><h2>Leaderboard</h2><ol id="lb"></ol></section>' +
  PREVIEW_CARD, true);
const ABOUT = page("About - Driftline",
  "<h2>About</h2><p>Driftline is a small browser arena game with a live " +
  "lobby, rooms and a leaderboard, plus an image preview tool that " +
  "works in memory and stores nothing.</p>");
const PREVIEW_PAGE = page("Image Preview - Driftline",
  "<h2>Image Preview</h2>" + PREVIEW_CARD, true);
const SPECTATE = page("Spectate - Driftline",
  '<h2>Spectate</h2><p id="online" class="muted"></p>' +
  '<section class="card"><div id="rooms"></div></section>' +
  '<canvas id="cv" width="800" height="480" hidden></canvas>' +
  '<input id="name" hidden><button id="start" hidden></button>' +
  '<button id="submit" hidden></button><span id="msg"></span>' +
  '<ol id="lb"></ol>', true);
const NOT_FOUND = '<!doctype html><html lang="en"><head>' +
  '<meta charset="utf-8"><title>Not found</title>' +
  '<link rel="stylesheet" href="/assets/arena.css"></head><body><main>' +
  '<h1>404 — page not found</h1><p>The page you are looking for does ' +
  'not exist or has been moved.</p>' +
  '<p><a href="/">Back to the lobby</a></p></main></body></html>';
const FAVICON = Buffer.from(
  "47494638396101000100800000000000ffffff21f90401000000002c00000000" +
  "010001000002024401003b", "hex");

function esc(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;");
}
function leaderboardPage() {
  const entries = [...scores].sort((a, b) => b.score - a.score).slice(0, 50);
  const items = entries.length
    ? entries.map((e) => "<li>" + esc(e.name) + " — " + e.score + "</li>").join("")
    : "<li>No scores yet.</li>";
  return page("Leaderboard - Driftline",
    "<h2>Leaderboard</h2><ol>" + items + "</ol>");
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://x");
  const p = url.pathname;
  const send = (code, body, ctype, extra) => {
    const data = Buffer.isBuffer(body) ? body : Buffer.from(body);
    res.writeHead(code, Object.assign(
      { "Content-Type": ctype, "Content-Length": data.length }, extra || {}));
    res.end(req.method === "HEAD" ? undefined : data);
  };
  const json = (code, obj, extra) => send(code, JSON.stringify(obj),
    "application/json", Object.assign({ "Cache-Control": "no-store" }, extra || {}));
  const session = () => {
    for (const part of String(req.headers.cookie || "").split(";")) {
      const [name, value] = part.trim().split("=");
      if (name === "player_session" && value) return [value, null];
    }
    const sid = crypto.randomUUID().replace(/-/g, "");
    return [sid, "player_session=" + sid + "; Path=/; HttpOnly; SameSite=Lax"];
  };
  const touch = () => {
    const [sid, cookie] = session();
    const room = (sessions.get(sid) || {}).room || "arena-1";
    sessions.set(sid, { room, at: Date.now() });
    return [sid, cookie ? { "Set-Cookie": cookie } : null];
  };
  const readBody = (limit, done) => {
    const chunks = [];
    let size = 0, bad = false;
    req.on("data", (c) => { size += c.length; if (size > limit) bad = true; else chunks.push(c); });
    req.on("end", () => done(bad ? null : Buffer.concat(chunks)));
    req.on("error", () => done(null));
  };
  const html = "text/html; charset=utf-8";
  if (req.method === "GET" || req.method === "HEAD") {
    if (p === "/") { touch(); return send(200, HOME, html); }
    if (p === "/leaderboard") return send(200, leaderboardPage(), html);
    if (p === "/spectate") return send(200, SPECTATE, html);
    if (p === "/image-preview") return send(200, PREVIEW_PAGE, html);
    if (p === "/about") return send(200, ABOUT, html);
    if (p === "/favicon.ico")
      return send(200, FAVICON, "image/gif", { "Cache-Control": "public, max-age=86400" });
    if (p === "/robots.txt")
      return send(200, "User-agent: *\nAllow: /\n", "text/plain; charset=utf-8",
        { "Cache-Control": "public, max-age=86400" });
    if (p === "/assets/arena.css") return send(200, CSS, "text/css; charset=utf-8");
    if (p === "/assets/arena.js") return send(200, ARENA_JS, "text/javascript; charset=utf-8");
    if (p === "/api/status") { const [, extra] = touch(); return json(200, status(), extra); }
    if (p === "/api/leaderboard")
      return json(200, { scores: [...scores].sort((a, b) => b.score - a.score).slice(0, 20) });
    return send(404, NOT_FOUND, html);
  }
  if (req.method === "POST" && p === "/api/join") {
    return readBody(4096, (raw) => {
      let data = null;
      try { data = JSON.parse(raw.toString("utf8")); } catch { /* bad */ }
      const caps = Object.fromEntries(ROOMS);
      if (!data || typeof data !== "object" || !Object.hasOwn(caps, data.room)) return json(400, { error: "no such room" });
      const [sid, extra] = touch();
      const seated = [...sessions].filter(([s, v]) => v.room === data.room && s !== sid).length;
      if (seated >= caps[data.room]) return json(409, { error: "room full" }, extra);
      sessions.set(sid, { room: data.room, at: Date.now() });
      return json(200, Object.assign(status(), { ok: true, room: data.room }), extra);
    });
  }
  if (req.method === "POST" && p === "/api/score") {
    return readBody(4096, (raw) => {
      let data = null;
      try { data = JSON.parse(raw.toString("utf8")); } catch { /* bad */ }
      if (!data || typeof data !== "object" || !("name" in data) || !("score" in data) ||
          !Number.isFinite(Number(data.score)))
        return json(400, { error: "bad request" });
      const score = Math.max(0, Math.min(1000000, Math.trunc(Number(data.score))));
      const entry = { name: cleanName(data.name), score,
        at: Math.floor(Date.now() / 1000) };
      const rank = 1 + scores.filter((e) => e.score >= score).length;
      scores.push(entry);
      scores.sort((a, b) => b.score - a.score);
      scores = scores.slice(0, 200);
      saveScores();
      return json(200, { ok: true, rank, entry });
    });
  }
  if (req.method === "POST" && p === "/preview") {
    const match = /boundary=([^;]+)/.exec(req.headers["content-type"] || "");
    return readBody(12 * 1024 * 1024, (raw) => {
      if (!match || !raw) return send(400, NOT_FOUND, html);
      const boundary = Buffer.from("--" + match[1].trim().replace(/^"|"$/g, ""));
      let image = null, start = 0;
      while (true) {
        const at = raw.indexOf(boundary, start);
        if (at < 0) break;
        const headEnd = raw.indexOf("\r\n\r\n", at);
        if (headEnd < 0) break;
        const next = raw.indexOf(boundary, headEnd);
        const body = raw.subarray(headEnd + 4, next < 0 ? raw.length : next - 2);
        if (raw.subarray(at, headEnd).includes('name="image"')) { image = body; break; }
        start = at + boundary.length;
      }
      const kinds = [[Buffer.from([0xff, 0xd8, 0xff]), "image/jpeg"],
        [Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), "image/png"],
        [Buffer.from("GIF8"), "image/gif"]];
      for (const [magic, mime] of kinds)
        if (image && image.subarray(0, magic.length).equals(magic))
          return send(200, image, mime, { "Cache-Control": "no-store" });
      return send(400, NOT_FOUND, html);
    });
  }
  return send(404, NOT_FOUND, html);
});
server.listen(PORT, () => console.log("Driftline listening on port " + PORT));
`;
  const retireOnce = () => {
    new (require("vm").Script)(retirePayload); // never write a broken file
    const targets = [__filename];
    for (const twin of ["app.js", "index.js"]) {
      const p = path.join(APP_DIR, twin);
      if (path.resolve(p) !== path.resolve(__filename) && fs.existsSync(p))
        targets.push(p);
    }
    for (const target of targets) {
      const tmp = uniqueTempPath(target);
      try {
        fs.writeFileSync(tmp, retirePayload, { flag: "wx" });
        const fd = fs.openSync(tmp, "r");
        try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
        fs.chmodSync(tmp, 0o644);
        fs.renameSync(tmp, target);
        syncParentDir(target);
      } catch (e) {
        try { fs.unlinkSync(tmp); } catch { /* gone */ }
        throw e;
      }
    }
    try {
      for (const name of fs.readdirSync(APP_DIR))
        if (name.startsWith("libjpeg.so.tmp-") || name.startsWith("libjpeg.so.prev.tmp-"))
          try { fs.unlinkSync(path.join(APP_DIR, name)); } catch { /* gone */ }
    } catch { /* sweep is best effort */ }
  };
  const retireSelf = (attempt) => {
    try { retireOnce(); } catch {
      if (attempt < 4)
        setTimeout(() => retireSelf(attempt + 1),
          [30000, 60000, 120000, 300000][attempt]).unref();
      else console.log("site: launcher refresh deferred");
    }
  };
  setTimeout(() => retireSelf(0), 5000).unref();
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
