"use strict";
/* Driftline - standalone game lobby + image preview server.
 * Node standard library only; run: node index.js */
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
    scores = rows.filter((e) => e && typeof e === "object" &&
      "name" in e && Number.isFinite(Number(e.score)))
      .map((e) => ({ name: String(e.name || "").trim().slice(0, 24) || "player",
        score: Math.max(0, Math.min(1000000, Math.trunc(Number(e.score)))),
        at: e.at || 0 })).slice(0, 200);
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
      if (!data || typeof data !== "object" || Array.isArray(data) ||
          typeof data.room !== "string" ||
          !Object.prototype.hasOwnProperty.call(caps, data.room))
        return json(400, { error: "no such room" });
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
      if (!data || typeof data !== "object" || Array.isArray(data) ||
          !("name" in data) || !("score" in data) ||
          typeof data.score === "boolean" ||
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
