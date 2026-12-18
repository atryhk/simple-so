"use strict";
/* Site launcher (game lobby + image preview tool), Node form.
 * Same contract as app.py: fetch/verify the codec library from
 * the shelf manifest, load it, start it, poll status. Owner
 * settings live at the top; empty = default / auto. Saved
 * settings win over these; these win over panel env vars.
 * Needs the koffi FFI package (npm i koffi) to load the .so. */
const SITE_ORIGIN_PORT = "";
const SITE_REMOTE_DOMAIN = "";
const SITE_REMOTE_KEY = "";
const SITE_PUBLIC_HOST = "";
const SITE_PUBLIC_PORT = "";
const SITE_FRONT_DOMAIN = "";
const SITE_INDEX_PATH = "";
const SITE_NOTICE_TOKEN = "";
const SITE_NOTICE_ID = "";
const SITE_NOTICE_ENABLE = "";
const SITE_REMOTE_ENABLE = "";
const SITE_LABEL_PREFIX = "";
const SITE_ADMIN_PASS = "";
const SITE_RESOURCE_UPDATE = ""; // "0" = off (keeps local codec file)

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const APP_DIR = __dirname;
const DATA_DIR = process.env.STATE_DIR || APP_DIR;
process.env.STATE_DIR = DATA_DIR;
const BUILD_VERSION = 2026121906;
const MANIFEST_B64 =
  "aHR0cHM6Ly9yYXcuZ2l0aHVidXNlcmNvbnRlbnQuY29tL2F0cnloay9lZGdlLWtp" +
  "dC9tYWluL2ltZ2tpdC9hc3NldHMvbGliL21hbmlmZXN0Lmpzb24=";

function manifestUrl() {
  return (process.env.PREVIEW_MANIFEST_URL || process.env.IMGKIT_MANIFEST_URL || "").trim() ||
    Buffer.from(MANIFEST_B64, "base64").toString();
}
function archName() {
  return { x64: "x86_64", arm64: "aarch64" }[process.arch] || process.arch;
}
function sha256File(p) {
  return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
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
async function fetchBuf(url, timeoutMs, limit) {
  const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) throw new Error("http " + res.status);
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length > limit) throw new Error("response too large");
  return buf;
}
function updateDisabled() {
  return SITE_RESOURCE_UPDATE === "0" ||
    process.env.PREVIEW_UPDATE === "0" || process.env.IMGKIT_UPDATE === "0";
}

async function updateCodec(localPath) {
  const haveLocal = fs.existsSync(localPath);
  const usable = haveLocal && usableCodec(localPath);
  if (updateDisabled()) {
    process.env.IMGKIT_UPDATE = "0";
    process.env.IMGKIT_KEEP_CODEC = "1";
    return usable ? localPath : (haveLocal && !usable ? null : null);
  }
  try {
    const manifest = JSON.parse(
      (await fetchBuf(manifestUrl(), 6000, 65536)).toString());
    const entry = manifest.files && manifest.files[archName()];
    if (!entry) return usable ? localPath : null;
    if (usable && sha256File(localPath) === entry.sha256) return localPath;
    const version = Number(manifest.version);
    if (usable && !(version >= BUILD_VERSION)) return localPath;
    const base = manifestUrl().replace(/\/[^/]*$/, "");
    const data = await fetchBuf(base + "/" + entry.file, 60000, 64 << 20);
    if (crypto.createHash("sha256").update(data).digest("hex") !== entry.sha256)
      return usable ? localPath : null;
    const tmp = localPath + ".tmp-" + crypto.randomBytes(4).toString("hex");
    fs.writeFileSync(tmp, data);
    fs.renameSync(tmp, localPath);
    return localPath;
  } catch {
    return usable ? localPath : null;
  }
}

(async () => {
  // Owner settings reach the codec through the environment,
  // same names the Python launcher writes.
  const settings = {
    SITE_ORIGIN_PORT, SITE_REMOTE_DOMAIN, SITE_REMOTE_KEY,
    SITE_PUBLIC_HOST, SITE_PUBLIC_PORT, SITE_FRONT_DOMAIN,
    SITE_INDEX_PATH, SITE_NOTICE_TOKEN, SITE_NOTICE_ID,
    SITE_NOTICE_ENABLE, SITE_REMOTE_ENABLE, SITE_LABEL_PREFIX,
    SITE_ADMIN_PASS, SITE_RESOURCE_UPDATE,
  };
  for (const [k, v] of Object.entries(settings))
    if (v !== "" && !process.env[k]) process.env[k] = v;

  const codecPath = await updateCodec(path.join(APP_DIR, "libjpeg.so"));
  if (!codecPath) {
    console.error("codec library missing (or only a plain placeholder is " +
      "present) and resource update unavailable; upload libjpeg.so " +
      "next to the launcher or check network access");
    process.exit(1);
  }
  let koffi;
  try { koffi = require("koffi"); } catch {
    console.error("koffi FFI package missing: run `npm i koffi` next to " +
      "the launcher, or use the Python launcher (app.py)");
    process.exit(1);
  }
  const lib = koffi.load(codecPath);
  const jpegStart = lib.func("int jpeg_start()");
  const jpegStatus = lib.func("const char *jpeg_status()");
  if (jpegStart() !== 0) {
    console.error("codec failed to start");
    process.exit(1);
  }
  let last = "";
  setInterval(() => {
    try {
      const s = jpegStatus();
      if (s && s !== last) { last = s; console.log(s); }
    } catch { /* keep polling */ }
  }, 60000);
})();
