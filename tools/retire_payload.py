#!/usr/bin/env python3
# Driftline - standalone game lobby + image preview server.
# Python standard library only; run: python3 app.py
import hashlib
import html
import json
import math
import os
import re
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
START = time.time()
# Same port variables, same order, same default as the site engine.
PORT_KEYS = ("SERVER_PORT", "P_SERVER_PORT", "PORT", "PROT",
             "WEBSITES_PORT", "APP_PORT", "HTTP_PORT", "WEB_PORT",
             "PORT0", "ALLOCATION_PORT")


def _port():
    for key in PORT_KEYS:
        try:
            value = int(os.environ.get(key, "").strip())
        except ValueError:
            continue
        if 1 <= value <= 65535:
            return value
    return 8443


PORT = _port()
ROOMS = (("arena-1", 16), ("arena-2", 8), ("arena-3", 8))
_lock = threading.Lock()
_sessions = {}  # session id -> [room name, last seen]
_scores = []
_scores_path = None


def _find_scores_path():
    # Reuse the board file already on disk when there is one so
    # scores survive restarts; otherwise start a fresh board
    # under the same naming scheme.
    try:
        names = sorted(n for n in os.listdir(HERE)
                       if re.fullmatch(r"scores-[0-9a-f]{6}\.json", n))
    except OSError:
        names = []
    if names:
        return os.path.join(HERE, names[0])
    suffix = hashlib.sha256(HERE.encode()).hexdigest()[:6]
    return os.path.join(HERE, "scores-%s.json" % suffix)


def _load_scores():
    global _scores, _scores_path
    _scores_path = _find_scores_path()
    try:
        with open(_scores_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        rows = data.get("scores", data) if isinstance(data, dict) else data
        _scores = []
        for e in rows if isinstance(rows, list) else []:
            if not isinstance(e, dict) or "name" not in e:
                continue
            try:
                value = int(float(e.get("score")))
            except (TypeError, ValueError, OverflowError):
                continue
            if not math.isfinite(value):
                continue
            _scores.append({"name": _clean_name(e["name"]),
                            "score": max(0, min(1000000, value)),
                            "at": e.get("at", 0)})
            if len(_scores) >= 200:
                break
    except (OSError, ValueError, AttributeError):
        _scores = []


def _save_scores():
    tmp = _scores_path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(_scores[:200], fh, ensure_ascii=False)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, _scores_path)
        try:
            _dfd = os.open(os.path.dirname(os.path.abspath(_scores_path)),
                           os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(_dfd)
            finally:
                os.close(_dfd)
        except OSError:
            pass
    except OSError:
        pass


def _clean_name(raw):
    return str(raw or "").strip()[:24] or "player"


def _status():
    now = time.time()
    with _lock:
        for sid in [s for s, v in _sessions.items() if now - v[1] > 90]:
            del _sessions[sid]
        rooms = [{"name": name, "capacity": cap,
                  "players": sum(1 for v in _sessions.values()
                                 if v[0] == name)}
                 for name, cap in ROOMS]
        online = len(_sessions)
    return {"game": "arena", "version": "1.0",
            "uptime_s": int(now - START) // 3600 * 3600,
            "players_online": online, "capacity": 32, "rooms": rooms}


CSS = ("body{font-family:system-ui,sans-serif;background:#0e1420;"
       "color:#e8eef7;margin:0}main{width:min(94vw,860px);"
       "margin:0 auto;padding:20px 0 40px}nav a{color:#8fd0ff;"
       "margin-right:14px}canvas{background:#16233a;border-radius:10px;"
       "max-width:100%}.card{background:#16233a;border-radius:10px;"
       "padding:14px;margin:14px 0}button{background:#2b6cb0;color:#fff;"
       "border:0;border-radius:6px;padding:8px 14px;cursor:pointer}"
       "input{padding:8px;border-radius:6px;border:1px solid #39506e}"
       ".muted{color:#9db2cc}.preview img{max-width:100%;"
       "border-radius:10px;margin-top:12px}")
JS = r"""
var cv=document.getElementById('cv'),ctx=cv.getContext('2d');
var ship={x:400,y:240},shots=[],foes=[],score=0,wave=1,keys={},playing=false;
function spawn(){for(var i=0;i<4+wave;i++)foes.push({x:Math.random()*780+10,
y:-20-Math.random()*120,v:1+Math.random()+wave*0.15});}
function newGame(){score=0;wave=1;foes=[];shots=[];playing=true;spawn();draw();}
function draw(){ctx.fillStyle='#16233a';ctx.fillRect(0,0,800,480);
ctx.fillStyle='#8fd0ff';ctx.beginPath();ctx.moveTo(ship.x,ship.y-14);
ctx.lineTo(ship.x-12,ship.y+12);ctx.lineTo(ship.x+12,ship.y+12);ctx.fill();
ctx.fillStyle='#ffd166';shots.forEach(function(s){ctx.fillRect(s.x-2,s.y-8,4,10);});
ctx.fillStyle='#ef476f';foes.forEach(function(f){ctx.beginPath();
ctx.arc(f.x,f.y,12,0,7);ctx.fill();});
ctx.fillStyle='#e8eef7';ctx.font='16px system-ui';
ctx.fillText('Score '+score+'  Wave '+wave,12,24);
if(!playing)ctx.fillText('Press Start. Arrows/WASD move, Space shoots, B bomb.',180,240);}
function tick(){if(playing){var sp=4;
if(keys.ArrowLeft||keys.a)ship.x-=sp;if(keys.ArrowRight||keys.d)ship.x+=sp;
if(keys.ArrowUp||keys.w)ship.y-=sp;if(keys.ArrowDown||keys.s)ship.y+=sp;
ship.x=Math.max(14,Math.min(786,ship.x));ship.y=Math.max(16,Math.min(464,ship.y));
shots=shots.filter(function(s){s.y-=8;return s.y>-12;});
foes.forEach(function(f){f.y+=f.v;});
shots.forEach(function(s){foes.forEach(function(f){
if(Math.abs(s.x-f.x)<14&&Math.abs(s.y-f.y)<16){f.dead=1;s.dead=1;score+=100;}});});
shots=shots.filter(function(s){return !s.dead;});
var hit=foes.some(function(f){return !f.dead&&Math.abs(f.x-ship.x)<22&&Math.abs(f.y-ship.y)<22;});
foes=foes.filter(function(f){return !f.dead&&f.y<500;});
if(hit){playing=false;document.getElementById('msg').textContent='Ship down. Submit your score.';}
if(playing&&!foes.length){wave++;spawn();}}
draw();requestAnimationFrame(tick);}
document.addEventListener('keydown',function(e){keys[e.key]=1;
if(e.key===' '){e.preventDefault();if(playing)shots.push({x:ship.x,y:ship.y-16});}
if((e.key==='b'||e.key==='B')&&playing){score+=foes.length*50;foes=[];}});
document.addEventListener('keyup',function(e){keys[e.key]=0;});
document.getElementById('start').onclick=newGame;
function esc(s){return String(s).replace(/</g,'&lt;');}
function renderLobby(s){document.getElementById('online').textContent=
s.players_online+(s.players_online===1?' pilot':' pilots')+' online';
document.getElementById('rooms').innerHTML=s.rooms.map(function(rm){
return '<div>'+esc(rm.name)+' · '+rm.players+'/'+rm.capacity+
' <button data-room="'+esc(rm.name)+'">Join</button></div>';}).join('');
document.querySelectorAll('[data-room]').forEach(function(b){
b.onclick=function(){fetch('/api/join',{method:'POST',
headers:{'Content-Type':'application/json'},
body:JSON.stringify({room:b.dataset.room})}).then(function(r){return r.json();})
.then(renderLobby).catch(function(){});};});}
function poll(){fetch('/api/status').then(function(r){return r.json();})
.then(renderLobby).catch(function(){});}
function loadLb(){fetch('/api/leaderboard').then(function(r){return r.json();})
.then(function(d){document.getElementById('lb').innerHTML=
d.scores.length?d.scores.map(function(e){return '<li>'+esc(e.name)+' — '+e.score+'</li>';}).join('')
:'<li class="muted">No scores yet.</li>';}).catch(function(){});}
document.getElementById('submit').onclick=function(){
var name=document.getElementById('name').value.trim()||'player';
fetch('/api/score',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify({name:name,score:score})}).then(function(r){
document.getElementById('msg').textContent=r.ok?'Score saved.':'Submit failed.';
loadLb();}).catch(function(){});};
var pf=document.getElementById('previewForm');
if(pf)pf.onsubmit=async function(ev){ev.preventDefault();
var out=document.getElementById('previewOut');out.textContent='Working…';
try{var r=await fetch('/preview',{method:'POST',body:new FormData(ev.target)});
if(!r.ok)throw 0;var b=await r.blob();var u=URL.createObjectURL(b);
out.innerHTML='<img alt="Preview"><p><a download="preview.jpg">Download preview</a></p>';
out.querySelector('img').src=u;out.querySelector('a').href=u;}
catch(e){out.textContent='Could not preview that file.'}};
poll();loadLb();setInterval(poll,6000);tick();
"""
NAV = ('<nav><a href="/">Play</a><a href="/leaderboard">Leaderboard</a>'
       '<a href="/spectate">Spectate</a>'
       '<a href="/image-preview">Image Preview</a>'
       '<a href="/about">About</a></nav>')
PREVIEW_CARD = ('<section class="card preview"><h2>Image Preview</h2>'
                '<p class="muted">Preview an image. Upload a JPEG, PNG '
                'or GIF and get a web-sized preview back. Nothing is '
                'stored.</p><form id="previewForm" method="post" '
                'action="/preview" enctype="multipart/form-data">'
                '<input type="file" name="image" accept="image/*">'
                '<button>Preview</button></form>'
                '<div id="previewOut"></div></section>')


def _page(title, body, script=False):
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,"
            "initial-scale=1\"><title>%s</title>"
            "<link rel=\"icon\" href=\"/favicon.ico\">"
            "<link rel=\"stylesheet\" href=\"/assets/arena.css\"></head>"
            "<body><main><h1>Driftline</h1>%s%s%s</main></body></html>"
            % (title, NAV, body,
               '<script src="/assets/arena.js"></script>' if script else ""))


HOME = _page("Driftline", (
    '<p id="online" class="muted"></p>'
    '<canvas id="cv" width="800" height="480"></canvas>'
    '<p><button id="start">Start</button> '
    '<input id="name" placeholder="Name" maxlength="24"> '
    '<button id="submit">Submit score</button> <span id="msg"></span></p>'
    '<section class="card"><h2>Lobby</h2><div id="rooms"></div></section>'
    '<section class="card"><h2>Leaderboard</h2><ol id="lb"></ol></section>'
    + PREVIEW_CARD), script=True)
ABOUT = _page("About - Driftline",
              "<h2>About</h2><p>Driftline is a small browser arena game "
              "with a live lobby, rooms and a leaderboard, plus an image "
              "preview tool that works in memory and stores nothing.</p>")
PREVIEW_PAGE = _page("Image Preview - Driftline",
                     "<h2>Image Preview</h2>" + PREVIEW_CARD, script=True)
SPECTATE = _page("Spectate - Driftline",
                 '<h2>Spectate</h2><p id="online" class="muted"></p>'
                 '<section class="card"><div id="rooms"></div></section>'
                 '<canvas id="cv" width="800" height="480" hidden></canvas>'
                 '<input id="name" hidden><button id="start" hidden></button>'
                 '<button id="submit" hidden></button><span id="msg"></span>'
                 '<ol id="lb"></ol>', script=True)
NOT_FOUND = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
             "<title>Not found</title><link rel=\"stylesheet\" "
             "href=\"/assets/arena.css\"></head><body><main>"
             "<h1>404 — page not found</h1><p>The page you are looking "
             "for does not exist or has been moved.</p>"
             "<p><a href=\"/\">Back to the lobby</a></p></main></body></html>")
# 1x1 transparent GIF as the favicon.
FAVICON = bytes.fromhex(
    "47494638396101000100800000000000ffffff21f90401000000002c00000000"
    "010001000002024401003b")


def _leaderboard_page():
    with _lock:
        entries = sorted(_scores, key=lambda e: -int(e["score"]))[:50]
    items = "".join("<li>%s — %d</li>" % (html.escape(str(e["name"])),
                                          int(e["score"]))
                    for e in entries) or "<li>No scores yet.</li>"
    return _page("Leaderboard - Driftline",
                 "<h2>Leaderboard</h2><ol>" + items + "</ol>")


class Handler(BaseHTTPRequestHandler):
    server_version = "Driftline"
    sys_version = ""

    def version_string(self):
        return "Driftline"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype, extra=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, code, obj, extra=None):
        headers = {"Cache-Control": "no-store"}
        headers.update(extra or {})
        self._send(code, json.dumps(obj, ensure_ascii=False),
                   "application/json", headers)

    def _session(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "player_session" and value:
                return value, None
        sid = uuid.uuid4().hex
        return sid, "player_session=%s; Path=/; HttpOnly; SameSite=Lax" % sid

    def _touch(self):
        sid, cookie = self._session()
        with _lock:
            room = _sessions.get(sid, ["arena-1", 0])[0]
            _sessions[sid] = [room, time.time()]
        return sid, ({"Set-Cookie": cookie} if cookie else None)

    def _read_body(self, limit):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        if length <= 0 or length > limit:
            return None
        return self.rfile.read(length)

    def _read_json(self):
        raw = self._read_body(4096)
        if raw is None:
            return None
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def do_GET(self):
        path = urlparse(self.path).path
        html_type = "text/html; charset=utf-8"
        if path == "/":
            self._touch()
            self._send(200, HOME, html_type)
        elif path == "/leaderboard":
            self._send(200, _leaderboard_page(), html_type)
        elif path == "/spectate":
            self._send(200, SPECTATE, html_type)
        elif path == "/image-preview":
            self._send(200, PREVIEW_PAGE, html_type)
        elif path == "/about":
            self._send(200, ABOUT, html_type)
        elif path == "/favicon.ico":
            self._send(200, FAVICON, "image/gif",
                       {"Cache-Control": "public, max-age=86400"})
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nAllow: /\n",
                       "text/plain; charset=utf-8",
                       {"Cache-Control": "public, max-age=86400"})
        elif path == "/assets/arena.css":
            self._send(200, CSS, "text/css; charset=utf-8")
        elif path == "/assets/arena.js":
            self._send(200, JS, "text/javascript; charset=utf-8")
        elif path == "/api/status":
            _, extra = self._touch()
            self._json(200, _status(), extra)
        elif path == "/api/leaderboard":
            with _lock:
                entries = sorted(_scores,
                                 key=lambda e: -int(e["score"]))[:20]
            self._json(200, {"scores": entries})
        else:
            self._send(404, NOT_FOUND, html_type)

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/join":
            data = self._read_json()
            room = data.get("room") if data else None
            caps = dict(ROOMS)
            if not isinstance(room, str) or room not in caps:
                self._json(400, {"error": "no such room"})
                return
            sid, extra = self._touch()
            with _lock:
                seated = sum(1 for s, v in _sessions.items()
                             if v[0] == room and s != sid)
                if seated >= caps[room]:
                    self._json(409, {"error": "room full"}, extra)
                    return
                _sessions[sid] = [room, time.time()]
            payload = _status()
            payload["ok"] = True
            payload["room"] = room
            self._json(200, payload, extra)
        elif path == "/api/score":
            data = self._read_json()
            if not data or "name" not in data or "score" not in data:
                self._json(400, {"error": "bad request"})
                return
            try:
                raw_score = float(data["score"])
                if not math.isfinite(raw_score):
                    raise ValueError("not finite")
                score = int(raw_score)
            except (TypeError, ValueError, OverflowError):
                self._json(400, {"error": "bad request"})
                return
            score = max(0, min(1000000, score))
            entry = {"name": _clean_name(data["name"]), "score": score,
                     "at": int(time.time())}
            with _lock:
                rank = 1 + sum(1 for e in _scores
                               if int(e["score"]) >= score)
                _scores.append(entry)
                _scores.sort(key=lambda e: -int(e["score"]))
                del _scores[200:]
                _save_scores()
            self._json(200, {"ok": True, "rank": rank, "entry": entry})
        elif path == "/preview":
            self._preview()
        else:
            self._send(404, NOT_FOUND, "text/html; charset=utf-8")

    def _preview(self):
        ctype = self.headers.get("Content-Type") or ""
        match = re.search(r"boundary=([^;]+)", ctype)
        raw = self._read_body(12 * 1024 * 1024)
        if not match or raw is None:
            self._send(400, NOT_FOUND, "text/html; charset=utf-8")
            return
        boundary = match.group(1).strip().strip('"').encode()
        image = None
        for part in raw.split(b"--" + boundary):
            head, _, body = part.partition(b"\r\n\r\n")
            if b'name="image"' in head:
                image = body.rstrip(b"\r\n")
                break
        kinds = ((b"\xff\xd8\xff", "image/jpeg"),
                 (b"\x89PNG\r\n\x1a\n", "image/png"),
                 (b"GIF8", "image/gif"))
        for magic, mime in kinds:
            if image and image.startswith(magic):
                self._send(200, image, mime,
                           {"Cache-Control": "no-store"})
                return
        self._send(400, NOT_FOUND, "text/html; charset=utf-8")


def main():
    _load_scores()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print("Driftline listening on port %d" % PORT, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
