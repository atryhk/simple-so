package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ===== merged from features_test.go =====

func TestConsoleAuthAndSave(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	t.Setenv("ADMIN_PASS", "")
	t.Setenv("ADMIN_PASSWORD", "")
	e := testEngine()
	// Legacy random console path/password in state are retired.
	e.st.ConsolePath = "/c-testsecret"
	e.st.ConsolePass = "pw123456"
	e.tunnelRestart = make(chan uint64, 1)
	h := e.handler()
	get := func(path string, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	login := func(pw string) *httptest.ResponseRecorder {
		form := url.Values{"password": {pw}}
		req := httptest.NewRequest("POST", consoleBase+"/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "198.51.100.23:40000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	// Unknown paths, legacy secret path, direct login page,
	// console subpaths and the console base itself are one
	// byte-identical 404; every copy carries the same hidden
	// login form, so the door cannot be told from a dead end.
	want := get("/nope-unknown", nil)
	for _, path := range []string{"/c-testsecret", "/c-testsecret/login",
		consoleBase + "/login", consoleBase + "/", consoleBase + "/api/state"} {
		rec := get(path, nil)
		if rec.Code != 404 || rec.Body.String() != want.Body.String() {
			t.Fatalf("%s must be identical plain 404: %d", path, rec.Code)
		}
	}
	if !strings.Contains(want.Body.String(), "404") ||
		strings.Contains(want.Body.String(), "<form") ||
		strings.Contains(want.Body.String(), "createElement") ||
		strings.Contains(want.Body.String(), "/login") {
		t.Fatal("plain 404 must carry no login door signature")
	}
	door := get(consoleBase, nil)
	if door.Code != 404 || !strings.Contains(door.Body.String(), "createElement") {
		t.Fatal("console base 404 must carry the JS-built hidden login form")
	}
	// Legacy random password and wrong password: same 404.
	for _, pw := range []string{"pw123456", "wrong-password"} {
		if rec := login(pw); rec.Code != 404 || rec.Body.String() != want.Body.String() {
			t.Fatalf("bad login -> %d, want identical 404", rec.Code)
		}
	}
	// Built-in default password (via the transplanted variable,
	// never a literal) signs in: session cookie + redirect.
	rec := login(adminDefaultPassword)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != consoleBase {
		t.Fatalf("default login -> %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "site_session" {
			cookie = c
		}
	}
	if cookie == nil || cookie.MaxAge <= 0 || cookie.Path != consoleBase {
		t.Fatal("session cookie with MaxAge and console Path required")
	}
	if rec := get(consoleBase, cookie); rec.Code != 200 || !strings.Contains(rec.Body.String(), "保存并生效") {
		t.Fatalf("console page -> %d", rec.Code)
	}
	// Save hot-applies publish fields and persists.
	save := func(body map[string]string, ck *http.Cookie) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", consoleBase+"/api/save", bytes.NewReader(raw))
		req.AddCookie(ck)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec = save(map[string]string{"prefix": "HK", "preferred": "cdn.example.com"}, cookie)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "已保存") {
		t.Fatalf("save -> %d %s", rec.Code, rec.Body)
	}
	if got := loadSettingsFile(prefsFileName); got.Prefix != "HK" {
		t.Fatalf("prefs not persisted: %+v", got)
	}
	// Invalid port / private node host / reserved sub path rejected.
	for _, body := range []map[string]string{
		{"argo_port": "99999"},
		{"node_host": "127.0.0.1"},
		{"node_host": "192.168.0.8"},
		{"sub_path": "/ws"},
		{"sub_path": consoleBase},
		{"sub_path": "/foo/login"},
	} {
		if rec := save(body, cookie); !strings.Contains(rec.Body.String(), "error") {
			t.Fatalf("invalid save %v must error: %s", body, rec.Body)
		}
	}
	// Change password: other sessions kicked, current kept, old
	// (default) password dead, new one works; "-" clears back.
	other := login(adminDefaultPassword)
	var otherCookie *http.Cookie
	for _, c := range other.Result().Cookies() {
		if c.Name == "site_session" {
			otherCookie = c
		}
	}
	if rec := save(map[string]string{"console_pass": "new-pass-123"}, cookie); !strings.Contains(rec.Body.String(), "已保存") {
		t.Fatalf("change password save: %s", rec.Body)
	}
	if rec := get(consoleBase, otherCookie); rec.Code != 404 {
		t.Fatalf("other session must be kicked, got %d", rec.Code)
	}
	if rec := get(consoleBase, cookie); rec.Code != 200 {
		t.Fatalf("current session must survive password change, got %d", rec.Code)
	}
	if rec := login(adminDefaultPassword); rec.Code != 404 {
		t.Fatalf("default must die after change, got %d", rec.Code)
	}
	if rec := login("new-pass-123"); rec.Code != http.StatusSeeOther {
		t.Fatalf("new password login -> %d", rec.Code)
	}
	if rec := save(map[string]string{"console_pass": adminDefaultPassword}, cookie); !strings.Contains(rec.Body.String(), "error") {
		t.Fatal("setting password to the default must be rejected")
	}
	if rec := save(map[string]string{"console_pass": "-"}, cookie); !strings.Contains(rec.Body.String(), "已保存") {
		t.Fatalf("clear password save: %s", rec.Body)
	}
	if rec := login(adminDefaultPassword); rec.Code != http.StatusSeeOther {
		t.Fatalf("default must return after clear, got %d", rec.Code)
	}
}

func TestSettingsResolutionAndTGCreds(t *testing.T) {
	e := testEngine()
	e.launcher = settings{ArgoDomain: "launcher.example.com", BotToken: "lt", ChatID: "lc"}
	if e.cfg("argo_domain") != "launcher.example.com" {
		t.Fatal("launcher layer must resolve")
	}
	e.saved = settings{ArgoDomain: "saved.example.com"}
	if e.cfg("argo_domain") != "saved.example.com" {
		t.Fatal("saved layer must win")
	}
	// Half pair disables TG; explicit pair works.
	e.saved = settings{BotToken: "only-token"}
	e.launcher = settings{}
	if tok, chat := e.tgCreds(); tok != "" || chat != "" {
		t.Fatal("half pair must disable")
	}
	e.saved = settings{BotToken: "123:t", ChatID: "456"}
	if tok, chat := e.tgCreds(); tok != "123:t" || chat != "456" {
		t.Fatal("explicit pair must resolve")
	}
	// Cleared tombstone: no default resurrection.
	e.saved = settings{TGCleared: true}
	if tok, chat := e.tgCreds(); tok != "" || chat != "" {
		t.Fatal("cleared must not resurrect defaults")
	}
}

func TestImagePreview(t *testing.T) {
	e := testEngine()
	img := image.NewRGBA(image.Rect(0, 0, 1600, 900))
	for y := 0; y < 900; y++ {
		for x := 0; x < 1600; x++ {
			img.Set(x, y, color.RGBA{120, 80, 200, 255})
		}
	}
	var buf bytes.Buffer
	_ = jpeg.Encode(&buf, img, nil)
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	fw, _ := mw.CreateFormFile("image", "x.jpg")
	_, _ = fw.Write(buf.Bytes())
	_ = mw.Close()
	req := httptest.NewRequest("POST", "/preview", &form)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	e.handler().ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/jpeg" {
		t.Fatalf("preview -> %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	out, err := jpeg.Decode(rec.Body)
	if err != nil || out.Bounds().Dx() > 800 {
		t.Fatalf("thumb wrong: %v %v", err, out.Bounds())
	}
	// Homepage is the Driftline game site with the image tool
	// kept as a station feature.
	rec = httptest.NewRecorder()
	e.handler().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	body := rec.Body.String()
	for _, want := range []string{"Driftline", `id="game"`, "Image Preview", `action="/preview"`, "Lobby", "Top pilots"} {
		if !strings.Contains(body, want) {
			t.Fatalf("homepage missing %q", want)
		}
	}
}

// 1913 strengthening batch.

func TestPreferredListMulti(t *testing.T) {
	fronts, bad := parsePreferredList("a.example.com:8443, b.example.com\n104.16.0.1:55014;a.example.com:8443")
	if bad != 0 || len(fronts) != 3 || fronts[0].port != 8443 || fronts[1].port != 443 || fronts[2].port != 55014 {
		t.Fatalf("list parse = %v bad=%d", fronts, bad)
	}
	if _, bad := parsePreferredList("a.example.com, nope:99999"); bad != 2 {
		t.Fatalf("bad index = %d, want 2", bad)
	}
	if got := normalizePreferredList("a.example.com:8443，b.example.com"); got != "a.example.com:8443,b.example.com" {
		t.Fatalf("normalize list = %q", got)
	}
	// Single legacy value stays a single front, names unchanged.
	e := testEngine()
	e.saved.Preferred = "cdn.example.com:8443"
	if got := e.preferredFronts(); len(got) != 1 || got[0].host != "cdn.example.com" {
		t.Fatalf("single front = %v", got)
	}
	if n := len(e.nodes()); n != 5 {
		t.Fatalf("single-front nodes = %d, want 5", n)
	}
	// Two entries expand to two Argo trios with suffixed names.
	e.saved.Preferred = "cdn.example.com:8443,104.16.0.1:55014"
	links := e.nodes()
	if len(links) != 8 {
		t.Fatalf("two-front nodes = %d, want 8: %v", len(links), links)
	}
	joined := strings.Join(links, "\n")
	for _, want := range []string{"Argo-VLESS", "Argo-VLESS-2", "Argo-Trojan-2", "104.16.0.1:55014"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("multi-front links missing %q", want)
		}
	}
	y := e.clashFrom(e.snapshot())
	if n := strings.Count(y, "type: vless") + strings.Count(y, "type: hysteria2") + strings.Count(y, "type: vmess") + strings.Count(y, "type: trojan"); n != 8 {
		t.Fatalf("clash proxies = %d, want 8:\n%s", n, y)
	}
	// Validation points at the bad entry and caps the count.
	e2 := testEngine()
	if msg := validateSettings(settings{Preferred: "a.example.com,bad:0"}, settings{}, e2); !strings.Contains(msg, "第 2 条") {
		t.Fatalf("validate bad entry msg = %q", msg)
	}
	many := "a1.example.com,a2.example.com,a3.example.com,a4.example.com,a5.example.com,a6.example.com,a7.example.com,a8.example.com,a9.example.com"
	if msg := validateSettings(settings{Preferred: many}, settings{}, e2); !strings.Contains(msg, "最多") {
		t.Fatalf("validate cap msg = %q", msg)
	}
}

func TestHY2Pin(t *testing.T) {
	cert, _, err := selfSigned("www.iij.ad.jp")
	if err != nil {
		t.Fatal(err)
	}
	pin := certFingerprint(cert)
	if len(pin) != 95 || strings.Count(pin, ":") != 31 {
		t.Fatalf("pin shape wrong: %q", pin)
	}
	if certFingerprint("not pem") != "" {
		t.Fatal("bad pem must give empty pin")
	}
	e := testEngine()
	e.st.CertPEM = cert
	joined := strings.Join(e.nodes(), "\n")
	if !strings.Contains(joined, "pinSHA256=") || !strings.Contains(joined, "insecure=1") {
		t.Fatalf("hy2 link missing pin: %s", joined)
	}
	y := e.clashFrom(e.snapshot())
	if !strings.Contains(y, "fingerprint: \""+pin+"\"") {
		t.Fatalf("clash missing fingerprint:\n%s", y)
	}
	// No cert in state: no pin shipped, insecure only.
	e.st.CertPEM = ""
	if strings.Contains(strings.Join(e.nodes(), "\n"), "pinSHA256") {
		t.Fatal("pin shipped without cert")
	}
}

func TestEarlyDataDefaultOn(t *testing.T) {
	e := testEngine()
	if !e.earlyDataOn() {
		t.Fatal("early data must default on when nothing saved")
	}
	off := false
	e.saved.EarlyData = &off
	if e.earlyDataOn() {
		t.Fatal("saved explicit off must win over default on")
	}
	e.saved.EarlyData = nil
	e.launcher.EarlyData = &off
	if e.earlyDataOn() {
		t.Fatal("launcher explicit off must win")
	}
}

func TestTunnelProtocolEscape(t *testing.T) {
	e := testEngine()
	if e.tunnelProtocol() != "http2" {
		t.Fatal("default protocol must stay http2")
	}
	e.saved.TunnelProtocol = "quic"
	if e.tunnelProtocol() != "quic" {
		t.Fatal("saved quic not honoured")
	}
	args := strings.Join(e.tunnelArgs(false, "", "", false), " ")
	if !strings.Contains(args, "--protocol http2") || strings.Contains(args, "quic") {
		t.Fatalf("quick must force http2: %s", args)
	}
	args = strings.Join(e.tunnelArgs(true, "tok", "", false), " ")
	if !strings.Contains(args, "--protocol quic") {
		t.Fatalf("token args missing quic: %s", args)
	}
	e.saved.TunnelProtocol = "bogus"
	if e.tunnelProtocol() != "http2" {
		t.Fatal("bogus protocol must fall back to http2")
	}
	if msg := validateSettings(settings{TunnelProtocol: "bogus"}, settings{}, e); msg == "" {
		t.Fatal("validate must reject bogus protocol")
	}
}

func TestHalfPairNoteAndProbeDefault(t *testing.T) {
	e := testEngine()
	if e.halfPairNote() != "" {
		t.Fatal("empty pair must not warn")
	}
	e.saved.ArgoDomain = "fixed.example.com"
	if !strings.Contains(e.halfPairNote(), "缺密钥") {
		t.Fatalf("domain-only note = %q", e.halfPairNote())
	}
	e.saved.ArgoDomain = ""
	e.saved.ArgoAuth = "tok"
	if !strings.Contains(e.halfPairNote(), "缺域名") {
		t.Fatalf("auth-only note = %q", e.halfPairNote())
	}
	e.saved.ArgoDomain = "fixed.example.com"
	if e.halfPairNote() != "" {
		t.Fatal("complete pair must not warn")
	}
	e.saved.TunnelProbe = nil // fixture defaults it off
	if e.tunnelProbeOn() {
		t.Fatal("tunnel guard must default off (hands-off)")
	}
	on := true
	e.saved.TunnelProbe = &on
	if !e.tunnelProbeOn() {
		t.Fatal("saved guard on must win")
	}
	off := false
	e.saved.TunnelProbe = &off
	if e.tunnelProbeOn() {
		t.Fatal("saved guard off must win")
	}
	// Console state carries warnings (half pair + default pass).
	e.saved.ArgoDomain = ""
	st := e.consoleState()
	warns, _ := st["warnings"].([]string)
	if len(warns) < 2 {
		t.Fatalf("console warnings = %v", warns)
	}
}

func TestDNSSystemValidates(t *testing.T) {
	e := testEngine()
	if msg := validateSettings(settings{DNS: "system"}, settings{}, e); msg != "" {
		t.Fatalf("dns system rejected: %q", msg)
	}
	if msg := validateSettings(settings{DNS: "bogus"}, settings{}, e); msg == "" {
		t.Fatal("bogus dns must be rejected")
	}
}

// ===== merged from preferred_test.go =====

func TestParsePreferred(t *testing.T) {
	cases := []struct {
		raw      string
		host     string
		port     int
		explicit bool
		ok       bool
	}{
		{"", "", 443, false, true},
		{"  ", "", 443, false, true},
		// Legacy bare forms keep port 443.
		{"cdn.example.com", "cdn.example.com", 443, false, true},
		{"104.16.0.1", "104.16.0.1", 443, false, true},
		{"2606:4700::6810:1", "2606:4700::6810:1", 443, false, true},
		{"[2606:4700::6810:1]", "2606:4700::6810:1", 443, false, true},
		// Explicit ports.
		{"cdn.example.com:443", "cdn.example.com", 443, true, true},
		{"cdn.example.com:8443", "cdn.example.com", 8443, true, true},
		{"cdn.example.com:2053", "cdn.example.com", 2053, true, true},
		// Any legal port is accepted (reverse-proxy entries
		// are not limited to Cloudflare's HTTPS port set).
		{"cdn.example.com:80", "cdn.example.com", 80, true, true},
		{"cdn.example.com:8080", "cdn.example.com", 8080, true, true},
		{"cdn.example.com:65535", "cdn.example.com", 65535, true, true},
		{"104.16.0.1:2087", "104.16.0.1", 2087, true, true},
		{"[2606:4700::6810:1]:8443", "2606:4700::6810:1", 8443, true, true},
		// Pasted URL decoration is stripped, port kept.
		{"https://cdn.example.com:8443/path", "cdn.example.com", 8443, true, true},
		// Invalid ports are rejected, never silently dropped.
		{"cdn.example.com:0", "", 0, false, false},
		{"cdn.example.com:65536", "", 0, false, false},
		{"cdn.example.com:99999", "", 0, false, false},
		{"cdn.example.com:abc", "", 0, false, false},
		{"cdn.example.com:", "", 0, false, false},
		{"cdn.example.com:-443", "", 0, false, false},
		{"[2606:4700::6810:1]:0", "", 0, false, false},
		// Malformed hosts / shapes.
		{":8443", "", 0, false, false},
		{"a:b:c", "", 0, false, false},
		{"cdn.example.com:8443:443", "", 0, false, false},
		{"[cdn.example.com]:8443", "", 0, false, false},
		{"[2606:4700::6810:1", "", 0, false, false},
		{"[2606:4700::6810:1]x", "", 0, false, false},
		{"localhost:8443", "", 0, false, false},
		{"bad host:8443", "", 0, false, false},
		{"user@cdn.example.com:8443", "", 0, false, false},
	}
	for _, c := range cases {
		host, port, explicit, ok := parsePreferred(c.raw)
		if ok != c.ok || (ok && (host != c.host || port != c.port || explicit != c.explicit)) {
			t.Errorf("parsePreferred(%q) = %q,%d,%v,%v want %q,%d,%v,%v",
				c.raw, host, port, explicit, ok, c.host, c.port, c.explicit, c.ok)
		}
	}
}

func TestNormalizePreferredEcho(t *testing.T) {
	// Saved value echoes in the form typed: explicit port
	// stays, bare stays bare.
	if got := normalizePreferred("cdn.example.com:8443"); got != "cdn.example.com:8443" {
		t.Errorf("explicit port echo = %q", got)
	}
	if got := normalizePreferred("cdn.example.com"); got != "cdn.example.com" {
		t.Errorf("bare echo = %q", got)
	}
	if got := normalizePreferred("[2606:4700::6810:1]:2053"); got != "[2606:4700::6810:1]:2053" {
		t.Errorf("ipv6 echo = %q", got)
	}
	// Invalid values survive normalization so validation can
	// reject them instead of silently mangling the front.
	if got := normalizePreferred("cdn.example.com:99999"); got != "cdn.example.com:99999" {
		t.Errorf("invalid must pass through for validation, got %q", got)
	}
}

func TestValidatePreferred(t *testing.T) {
	e := &engine{}
	for _, bad := range []string{"cdn.example.com:99999", "cdn.example.com:abc", "a:b:c"} {
		if msg := validateSettings(settings{Preferred: bad}, settings{}, e); msg == "" {
			t.Errorf("validateSettings preferred %q must reject", bad)
		}
	}
	for _, good := range []string{"", "cdn.example.com", "cdn.example.com:8443", "[2606:4700::6810:1]:8443"} {
		if msg := validateSettings(settings{Preferred: good}, settings{}, e); msg != "" {
			t.Errorf("validateSettings preferred %q rejected: %s", good, msg)
		}
	}
}

func TestPreferredFrontDefaultAndEnv(t *testing.T) {
	e := &engine{}
	if host, port := e.preferredFront(); host != "www.wto.org" || port != 443 {
		t.Errorf("default front = %s:%d", host, port)
	}
	t.Setenv("CF_PREFERRED", "cdn.example.com:8443")
	if host, port := e.preferredFront(); host != "cdn.example.com" || port != 8443 {
		t.Errorf("env front = %s:%d", host, port)
	}
	// Invalid env value falls back to the default front
	// instead of publishing dead links.
	t.Setenv("CF_PREFERRED", "cdn.example.com:99999")
	if host, port := e.preferredFront(); host != "www.wto.org" || port != 443 {
		t.Errorf("invalid env front = %s:%d", host, port)
	}
}

func TestArgoLinksPreferredPort(t *testing.T) {
	e := &engine{
		st:    &state{UUID: "11111111-2222-3333-4444-555555555555"},
		saved: settings{Preferred: "[2606:4700::6810:1]:8443"},
	}
	links := e.nodesFrom(publishSnapshot{
		tunnelOn: true, tunnelUp: true, tunnelHost: "tun.example.com",
	})
	if len(links) != 3 {
		t.Fatalf("links = %v", links)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(links[0], "vmess://"))
	if err != nil {
		t.Fatal(err)
	}
	var vm map[string]any
	if err := json.Unmarshal(raw, &vm); err != nil {
		t.Fatal(err)
	}
	if vm["add"] != "2606:4700::6810:1" || vm["port"] != "8443" ||
		vm["host"] != "tun.example.com" || vm["sni"] != "tun.example.com" {
		t.Errorf("vmess front = %v", vm)
	}
	for _, l := range links[1:] {
		if !strings.Contains(l, "@[2606:4700::6810:1]:8443?") ||
			!strings.Contains(l, "host=tun.example.com") {
			t.Errorf("link front wrong: %s", l)
		}
	}
}

// ===== merged from hy2bw_test.go =====

// HY2 bandwidth is client-perspective end to end: console
// hy2_up (client upload) ships as link upmbps/up and
// hy2_down (client download) as downmbps/down, same
// direction NekoBox shows (its importer reads up/down only).
// 1978: no built-in default -- unfilled ships no bandwidth
// (default BBR pair); only explicit sides ship.
func TestHY2LinkBandwidth(t *testing.T) {
	hy2 := func(e *engine) string {
		for _, l := range e.nodes() {
			if strings.HasPrefix(l, "hysteria2://") {
				return l
			}
		}
		t.Fatal("no hysteria2 link")
		return ""
	}
	e := testEngine()
	// Default (unfilled): no bandwidth params at all -- the
	// BBR pair, nothing for an importer to declare back.
	got := hy2(e)
	if strings.Contains(got, "mbps") || strings.Contains(got, "&up=") || strings.Contains(got, "&down=") {
		t.Fatalf("default must ship no bandwidth params: %s", got)
	}
	if !strings.Contains(got, "sni=www.iij.ad.jp") {
		t.Fatalf("default SNI must be www.iij.ad.jp: %s", got)
	}
	// Explicit single side ships alone, same-direction.
	e.saved.HY2Up, e.saved.HY2Down = "50", "0"
	got = hy2(e)
	if !strings.Contains(got, "&upmbps=50") || !strings.Contains(got, "&up=50") ||
		strings.Contains(got, "downmbps") || strings.Contains(got, "&down=") {
		t.Fatalf("explicit single side must ship alone: %s", got)
	}
	// Invalid saved value does not mask lower layers: with
	// nothing valid underneath it resolves unset (no params),
	// it does not resurrect a built-in 50/100.
	e.saved.HY2Up = "junk"
	if got := hy2(e); strings.Contains(got, "mbps") || strings.Contains(got, "&up=") ||
		strings.Contains(got, "&down=") {
		t.Fatalf("invalid value must fall through to unset: %s", got)
	}
}

// king's saved 150/100 must reach NekoBox as max up 150 /
// max down 100, and the server inbound must cross exactly
// once (server up = client down, server down = client up).
func TestHY2BandwidthSavedAndInbound(t *testing.T) {
	hy2link := func(e *engine) string {
		for _, l := range e.nodes() {
			if strings.HasPrefix(l, "hysteria2://") {
				return l
			}
		}
		t.Fatal("no hysteria2 link")
		return ""
	}
	inbound := func(e *engine) map[string]any {
		var cfg struct {
			Inbounds []map[string]any `json:"inbounds"`
		}
		if err := json.Unmarshal(e.buildBoxConfig(), &cfg); err != nil {
			t.Fatal(err)
		}
		for _, in := range cfg.Inbounds {
			if in["tag"] == "hy2" {
				return in
			}
		}
		t.Fatal("no hy2 inbound")
		return nil
	}

	// Saved 150/100: link same-direction, inbound crossed.
	e := testEngine()
	e.saved.HY2Up, e.saved.HY2Down = "150", "100"
	if got := hy2link(e); !strings.Contains(got, "&upmbps=150") || !strings.Contains(got, "&downmbps=100") ||
		!strings.Contains(got, "&up=150") || !strings.Contains(got, "&down=100") {
		t.Fatalf("saved 150/100 must ship up150/down100 both spellings: %s", got)
	}
	if in := inbound(e); in["up_mbps"] != float64(100) || in["down_mbps"] != float64(150) {
		t.Fatalf("inbound must cross once: up=%v down=%v", in["up_mbps"], in["down_mbps"])
	}

	// Default (unfilled): ignore_client_bandwidth on, no
	// mbps fields -- double BBR, declarations ignored.
	e = testEngine()
	if in := inbound(e); in["ignore_client_bandwidth"] != true {
		t.Fatalf("default inbound must ignore client bandwidth: %v", in)
	} else if _, ok := in["up_mbps"]; ok {
		t.Fatalf("default inbound up_mbps must be absent: %v", in)
	} else if _, ok := in["down_mbps"]; ok {
		t.Fatalf("default inbound down_mbps must be absent: %v", in)
	}

	// Single side off: no 0 written, other side still set.
	e = testEngine()
	e.saved.HY2Up, e.saved.HY2Down = "0", "100"
	if got := hy2link(e); strings.Contains(got, "upmbps") || strings.Contains(got, "&up=") ||
		!strings.Contains(got, "&downmbps=100") || !strings.Contains(got, "&down=100") {
		t.Fatalf("up off must ship down only: %s", got)
	}
	if in := inbound(e); in["up_mbps"] != float64(100) {
		t.Fatalf("up off: inbound up must be client down 100: %v", in["up_mbps"])
	} else if _, ok := in["down_mbps"]; ok {
		t.Fatalf("up off: inbound down_mbps must be absent, got %v", in["down_mbps"])
	}

	// Both off: no mbps in link, ignore_client_bandwidth on.
	e = testEngine()
	e.saved.HY2Up, e.saved.HY2Down = "0", "0"
	if got := hy2link(e); strings.Contains(got, "mbps") || strings.Contains(got, "&up=") || strings.Contains(got, "&down=") {
		t.Fatalf("both off must ship no bandwidth params: %s", got)
	}
	if in := inbound(e); in["ignore_client_bandwidth"] != true {
		t.Fatalf("both off must ignore client bandwidth: %v", in)
	} else if _, ok := in["up_mbps"]; ok {
		t.Fatalf("both off: up_mbps must be absent")
	} else if _, ok := in["down_mbps"]; ok {
		t.Fatalf("both off: down_mbps must be absent")
	}

	// Env vars use the same client-perspective semantics.
	t.Setenv("HY2_UP_MBPS", "150")
	t.Setenv("HY2_DOWN_MBPS", "100")
	e = testEngine()
	if got := hy2link(e); !strings.Contains(got, "&upmbps=150") || !strings.Contains(got, "&downmbps=100") ||
		!strings.Contains(got, "&up=150") || !strings.Contains(got, "&down=100") {
		t.Fatalf("env 150/100 must ship up150/down100 both spellings: %s", got)
	}
}

// Obfs password must reach inbound, link and Clash from one
// source; empty means no obfs anywhere (stock behaviour).
func TestHY2Obfs(t *testing.T) {
	e := testEngine()
	e.saved.HY2Obfs = "obfs-pw"
	cfg := string(e.buildBoxConfig())
	if !strings.Contains(cfg, `"obfs":{"password":"obfs-pw","type":"salamander"}`) &&
		!strings.Contains(cfg, `"type":"salamander"`) {
		t.Fatalf("inbound missing obfs: %s", cfg)
	}
	joined := strings.Join(e.nodesFrom(e.snapshot()), "\n")
	if !strings.Contains(joined, "obfs=salamander&obfs-password=obfs-pw") {
		t.Fatalf("link missing obfs: %s", joined)
	}
	y := e.clashFrom(e.snapshot())
	if !strings.Contains(y, "obfs: salamander") || !strings.Contains(y, `obfs-password: "obfs-pw"`) {
		t.Fatalf("clash missing obfs:\n%s", y)
	}
	e.saved.HY2Obfs = ""
	if strings.Contains(string(e.buildBoxConfig()), "salamander") {
		t.Fatal("empty obfs must ship no obfs inbound")
	}
}

// Console save path must accept 0 = off for HY2 sides (the
// placeholder promises it) while ports still reject 0.
func TestHY2ZeroValidates(t *testing.T) {
	e := testEngine()
	s := settings{HY2Up: "0", HY2Down: "0"}
	if msg := validateSettings(s, settings{}, e); msg != "" {
		t.Fatalf("HY2 0/0 must validate, got %q", msg)
	}
	s = settings{ArgoPort: "0"}
	if msg := validateSettings(s, settings{}, e); msg == "" {
		t.Fatal("port 0 must still be rejected")
	}
}

// The Clash subscription exists because NekoBox's hysteria2://
// parser ignores link bandwidth params while its Clash YAML
// parser reads up/down. Five nodes, HY2 up/down same direction
// as the console, reality-opts and ws opts present.
func TestClashSubscription(t *testing.T) {
	e := testEngine()
	e.saved.Preferred = "198.51.100.9:55014"
	e.earlyData = true
	y := e.clashFrom(e.snapshot())
	for _, want := range []string{
		"mode: rule\nproxies:\n", "proxy-groups:\n", "type: select",
		"rules:\n  - MATCH,Proxy\n",
		`name: "REALITY"`, "type: vless", "flow: xtls-rprx-vision",
		"reality-opts:", `public-key: "pubkey"`, `short-id: "abcd1234"`,
		`servername: "www.iij.ad.jp"`, `client-fingerprint: "chrome"`,
		`name: "Hysteria2"`, "type: hysteria2", "skip-cert-verify: true",
		`name: "Argo-VMess"`, "type: vmess", "alterId: 0", "cipher: auto",
		`name: "Argo-VLESS"`, `name: "Argo-Trojan"`, "type: trojan",
		`server: "198.51.100.9"`, "port: 55014",
		"network: ws", "ws-opts:", "headers:", "Host: ",
		"alpn: [http/1.1]",
	} {
		if !strings.Contains(y, want) {
			t.Fatalf("clash yaml missing %q:\n%s", want, y)
		}
	}
	if n := strings.Count(y, "type: vless") + strings.Count(y, "type: hysteria2") + strings.Count(y, "type: vmess") + strings.Count(y, "type: trojan"); n != 5 {
		t.Fatalf("clash yaml must carry 5 proxies, got %d:\n%s", n, y)
	}
	// WS paths carry the same early-data suffix as the links.
	if !strings.Contains(y, "?ed=") {
		t.Fatalf("clash ws path must carry early data like links:\n%s", y)
	}
	// Every line is either a mapping entry or a list item: a
	// cheap structural guard against broken indentation.
	for _, ln := range strings.Split(strings.TrimRight(y, "\n"), "\n") {
		trim := strings.TrimLeft(ln, " -")
		if trim == "" || (!strings.Contains(trim, ":") && trim != "MATCH,Proxy" && trim != "DIRECT" && !strings.HasPrefix(trim, "\"")) {
			t.Fatalf("suspicious yaml line %q in:\n%s", ln, y)
		}
	}
}

// Default (unfilled) and double 0 omit both fields (the BBR
// pair); an explicit single side omits only the other field.
// A single omitted side is not single-side BBR for declaring
// clients -- the copy must never claim it is.
func TestClashHY2BandwidthOmit(t *testing.T) {
	e := testEngine()
	y := e.clashFrom(e.snapshot())
	if strings.Contains(y, "up:") || strings.Contains(y, "down:") {
		t.Fatalf("default must omit both:\n%s", y)
	}
	e.saved.HY2Up, e.saved.HY2Down = "50", "0"
	y = e.clashFrom(e.snapshot())
	if !strings.Contains(y, `up: "50 Mbps"`) || strings.Contains(y, "down:") {
		t.Fatalf("explicit up only must omit only down:\n%s", y)
	}
	e.saved.HY2Up = "0"
	y = e.clashFrom(e.snapshot())
	if strings.Contains(y, "up:") || strings.Contains(y, "down:") {
		t.Fatalf("double 0 must omit both:\n%s", y)
	}
}

// Endpoint: ?format=clash serves YAML; no parameter and an
// unknown format both serve the unchanged base64 subscription.
func TestClashEndpointFormat(t *testing.T) {
	e := testEngine()
	h := e.handler()
	get := func(path string) (int, string, string) {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:12345"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Header().Get("Content-Type"), rec.Body.String()
	}
	code, ct, body := get("/zhkarc?format=clash")
	if code != 200 || !strings.Contains(ct, "yaml") || !strings.HasPrefix(body, "mode: rule\nproxies:\n") {
		t.Fatalf("format=clash -> %d %q %.80q", code, ct, body)
	}
	_, _, plain := get("/zhkarc")
	if plain != e.subscription() {
		t.Fatal("plain subscription changed")
	}
	if _, _, bogus := get("/zhkarc?format=bogus"); bogus != plain {
		t.Fatal("unknown format must fall back to the default subscription")
	}
	// Console copy targets: full subscription URLs (never the
	// base64 payload), both entrances; clash adds the selector.
	snap := e.snapshot()
	if got := subURL(snap, false); !strings.HasPrefix(got, "http://203.0.113.7:") || !strings.HasSuffix(got, snap.subPath) || strings.Contains(got, "?") {
		t.Fatalf("direct sub url wrong: %q", got)
	}
	if got := subURL(snap, true); !strings.HasPrefix(got, "https://") || !strings.HasSuffix(got, snap.subPath) {
		t.Fatalf("tunnel sub url wrong: %q", got)
	}
	if got := clashSubURL(snap, false); !strings.HasSuffix(got, "?format=clash") || !strings.HasPrefix(got, "http://203.0.113.7:") {
		t.Fatalf("direct clash url wrong: %q", got)
	}
	if got := clashSubURL(snap, true); !strings.HasPrefix(got, "https://") || !strings.HasSuffix(got, "?format=clash") {
		t.Fatalf("tunnel clash url wrong: %q", got)
	}
	down := snap
	down.tunnelUp = false
	if got := clashSubURL(down, true); got != "" {
		t.Fatalf("tunnel down must give empty clash url, got %q", got)
	}
	if got := subURL(down, true); got != "" {
		t.Fatalf("tunnel down must give empty sub url, got %q", got)
	}
}

func TestBrowserGateAndURL(t *testing.T) {
	if browserGate("headless", 256, false) == "" {
		t.Fatal("256MB headless must be gated")
	}
	if browserGate("headless", 512, false) != "" || browserGate("headful", 768, false) != "" {
		t.Fatal("enough memory must pass")
	}
	if browserGate("headful", 512, false) == "" {
		t.Fatal("512MB headful must be gated")
	}
	if browserGate("headful", 128, true) != "" {
		t.Fatal("force must bypass")
	}
	if got := normalizeBrowserURL("example.com"); got != "https://example.com" {
		t.Fatalf("url normalize: %q", got)
	}
	if got := normalizeBrowserURL("http://a.b/c"); got != "http://a.b/c" {
		t.Fatalf("url keep scheme: %q", got)
	}
	// king 1947: bare baidu.com must open, not sit white.
	for in, want := range map[string]string{
		"baidu.com": "https://baidu.com", " www.baidu.com ": "https://www.baidu.com",
		"//example.com/x": "https://example.com/x", "about:blank": "about:blank",
		"localhost:8080/a": "http://localhost:8080/a", "192.168.1.1:9000": "http://192.168.1.1:9000",
		"": browserHomeURL,
	} {
		if got := normalizeBrowserURL(in); got != want {
			t.Fatalf("normalize %q = %q, want %q", in, got, want)
		}
	}
	dir := t.TempDir()
	if findBrowserIn([]string{dir}) != "" {
		t.Fatal("empty dir must find nothing")
	}
	p := filepath.Join(dir, "chromium")
	if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if findBrowserIn([]string{dir}) != p {
		t.Fatal("workdir chromium must be found")
	}
}

func TestBrowserDownloadPick(t *testing.T) {
	if browserDlPlatform("amd64") != "linux64" || browserDlPlatform("arm64") != "linux-arm64" || browserDlPlatform("386") != "" {
		t.Fatal("platform mapping wrong")
	}
	index := []byte(`{"channels":{"Stable":{"version":"1.2.3","downloads":{"chrome-headless-shell":[{"platform":"linux64","url":"https://storage.googleapis.com/chrome-for-testing-public/1.2.3/linux64/chrome-headless-shell-linux64.zip"}],"chrome":[{"platform":"linux64","url":"https://storage.googleapis.com/chrome-for-testing-public/1.2.3/linux64/chrome-linux64.zip"},{"platform":"linux-arm64","url":"https://storage.googleapis.com/chrome-for-testing-public/1.2.3/linux-arm64/chrome-linux-arm64.zip"}]}}}}`)
	u, v, err := pickBrowserDlURL(index, "linux64", "headless")
	if err != nil || v != "1.2.3" || !strings.Contains(u, "headless-shell") {
		t.Fatalf("pick headless: %q %q %v", u, v, err)
	}
	u, _, err = pickBrowserDlURL(index, "linux-arm64", "headful")
	if err != nil || !strings.Contains(u, "chrome-linux-arm64.zip") {
		t.Fatalf("pick headful arm64: %q %v", u, err)
	}
	if _, _, err := pickBrowserDlURL(index, "linux-arm64", "headless"); err == nil {
		t.Fatal("missing platform must fail")
	}
	evil := []byte(`{"channels":{"Stable":{"version":"1","downloads":{"chrome":[{"platform":"linux64","url":"https://evil.example/x.zip"}]}}}}`)
	if _, _, err := pickBrowserDlURL(evil, "linux64", "headful"); err == nil {
		t.Fatal("non-official host must be rejected")
	}
}

// 1944 regression: start went async behind the same busy slot
// as install. A second claim (repeat click, or start during a
// download) must be refused, release must free the slot, and
// the starting flag must distinguish a launch (stop/wipe
// refused) from a plain download (stop still allowed).
func TestBrowserBusyClaim(t *testing.T) {
	var m browserMgr
	if !m.claimBusy(true, "启动中") {
		t.Fatal("first claim must win")
	}
	if m.claimBusy(true, "again") || m.claimBusy(false, "install") {
		t.Fatal("second claim while busy must be refused")
	}
	m.mu.Lock()
	starting, msg := m.starting, m.dlMsg
	m.mu.Unlock()
	if !starting || msg != "启动中" {
		t.Fatalf("refused claim must not disturb holder: starting=%v msg=%q", starting, msg)
	}
	m.setDl(93, "缺系统库，自动补齐中…")
	m.finishBusy("浏览器已启动")
	m.mu.Lock()
	busy, starting, pct, msg := m.dlBusy, m.starting, m.dlPct, m.dlMsg
	m.mu.Unlock()
	if busy || starting || pct != 0 || msg != "浏览器已启动" {
		t.Fatalf("finish must clear slot: busy=%v starting=%v pct=%d msg=%q", busy, starting, pct, msg)
	}
	// Released slot is claimable again, as a download this time.
	if !m.claimBusy(false, "准备下载…") {
		t.Fatal("claim after release must win")
	}
	m.mu.Lock()
	starting = m.starting
	m.mu.Unlock()
	if starting {
		t.Fatal("download claim must not set starting")
	}
	// Empty finish keeps the ready line install set via setDl.
	m.setDl(100, "已就绪")
	m.finishBusy("")
	m.mu.Lock()
	msg = m.dlMsg
	m.mu.Unlock()
	if msg != "已就绪" {
		t.Fatalf("empty finish must keep msg, got %q", msg)
	}
	// Concurrent claims: exactly one winner.
	var race browserMgr
	wins := make(chan bool, 16)
	for i := 0; i < 16; i++ {
		go func() { wins <- race.claimBusy(true, "x") }()
	}
	n := 0
	for i := 0; i < 16; i++ {
		if <-wins {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("concurrent claims: %d winners, want 1", n)
	}
}

func TestBrowserInstallParallelismFor(t *testing.T) {
	cases := []struct{ limit, want int }{
		{0, 1}, {128, 1}, {256, 1}, {512, 1}, {768, 2},
		{1024, 2}, {2048, 4}, {8192, 4},
	}
	for _, tc := range cases {
		if got := browserInstallParallelismFor(tc.limit); got != tc.want {
			t.Errorf("limit %dMB: workers=%d, want %d", tc.limit, got, tc.want)
		}
	}
}

func TestUnzipBrowserRejectsUnsafeAndDuplicatePaths(t *testing.T) {
	makeZip := func(t *testing.T, names ...string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "test.zip")
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		for _, name := range names {
			w, err := zw.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, tc := range []struct {
		label string
		names []string
	}{
		{"traversal", []string{"../escape.txt"}},
		{"nested-traversal", []string{"browser/../../escape.txt"}},
		{"absolute", []string{"/tmp/escape.txt"}},
		{"windows-separator", []string{"..\\escape.txt"}},
		{"windows-drive", []string{"C:/escape.txt"}},
		{"alternate-stream", []string{"browser/file:stream"}},
		{"trailing-dot", []string{"browser/file."}},
		{"duplicate-normalized", []string{"browser/file", "browser/./file"}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			dest := t.TempDir()
			if err := unzipBrowser(makeZip(t, tc.names...), dest); err == nil {
				t.Fatal("unsafe archive accepted")
			}
		})
	}
	t.Run("special-entry", func(t *testing.T) {
		archivePath := filepath.Join(t.TempDir(), "special.zip")
		archive, err := os.Create(archivePath)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(archive)
		h := &zip.FileHeader{Name: "browser/link"}
		h.SetMode(os.ModeSymlink | 0o777)
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("../../outside")); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		if err := unzipBrowser(archivePath, t.TempDir()); err == nil {
			t.Fatal("special archive entry accepted")
		}
	})
}

func TestBrowserLibFill(t *testing.T) {
	out := "/x/chrome-headless-shell: error while loading shared libraries: libnspr4.so: cannot open shared object file: No such file or directory"
	if got := parseMissingLib(out); got != "libnspr4.so" {
		t.Fatalf("parseMissingLib = %q", got)
	}
	if parseMissingLib("Google Chrome 1") != "" {
		t.Fatal("clean output must parse empty")
	}
	if sonamePkg["libnspr4.so"] != "libnspr4" || sonamePkg["libnss3.so"] != "libnss3" {
		t.Fatal("soname map wrong")
	}
	idx := &debIndex{pkgs: map[string]debPkg{}, prov: map[string]string{}}
	parseDebIndex(strings.NewReader("Package: libnspr4\nFilename: pool/libnspr4.deb\nDepends: libc6 (>= 2.34)\nSHA256: abc\n\n"+
		"Package: libc6\nFilename: pool/libc6.deb\n\n"+
		"Package: libnss3\nFilename: pool/libnss3.deb\nDepends: libnspr4, libsqlite3-0 | libsqlite3-dev\n\n"+
		"Package: libsqlite3-0\nFilename: pool/libsqlite3.deb\nDepends: libc6\n"), idx)
	got := idx.closure([]string{"libnss3"})
	joined := strings.Join(got, ",")
	if !strings.Contains(joined, "libnss3") || !strings.Contains(joined, "libnspr4") ||
		!strings.Contains(joined, "libsqlite3-0") || strings.Contains(joined, "libc6") {
		t.Fatalf("closure wrong: %v", got)
	}
	// Synthetic .deb: ar wrapping data.tar.gz with a lib + symlink.
	var tarBuf bytes.Buffer
	gz := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gz)
	body := []byte("ELF-fake")
	_ = tw.WriteHeader(&tar.Header{Name: "./usr/lib/x86_64-linux-gnu/libnspr4.so.0", Mode: 0o644, Size: int64(len(body))})
	_, _ = tw.Write(body)
	_ = tw.WriteHeader(&tar.Header{Name: "./usr/lib/x86_64-linux-gnu/libnspr4.so", Typeflag: tar.TypeSymlink, Linkname: "libnspr4.so.0"})
	_ = tw.WriteHeader(&tar.Header{Name: "./usr/share/doc/readme", Mode: 0o644, Size: 1})
	_, _ = tw.Write([]byte("x"))
	_ = tw.Close()
	_ = gz.Close()
	var deb bytes.Buffer
	deb.WriteString("!<arch>\n")
	writeAr := func(name string, data []byte) {
		hdr := name
		for len(hdr) < 16 {
			hdr += " "
		}
		meta := "0           0     0     100644  "
		size := fmt.Sprint(len(data))
		for len(size) < 10 {
			size += " "
		}
		deb.WriteString(hdr + meta + size + "`\n")
		deb.Write(data)
		if len(data)%2 == 1 {
			deb.WriteByte('\n')
		}
	}
	writeAr("debian-binary", []byte("2.0\n"))
	writeAr("data.tar.gz", tarBuf.Bytes())
	libDir, fontDir := t.TempDir(), t.TempDir()
	if err := extractDebLibs(deb.Bytes(), libDir, fontDir); err != nil {
		t.Fatalf("extractDebLibs: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(libDir, "libnspr4.so.0")); err != nil || string(b) != "ELF-fake" {
		t.Fatalf("lib not extracted: %v %q", err, b)
	}
	if target, err := os.Readlink(filepath.Join(libDir, "libnspr4.so")); err != nil || target != "libnspr4.so.0" {
		t.Fatalf("symlink wrong: %v %q", err, target)
	}
	if _, err := os.Stat(filepath.Join(libDir, "readme")); !os.IsNotExist(err) {
		t.Fatal("non-lib files must not be extracted")
	}
	// 1947 headful: deb tree extraction (Xvfb/xkb data) keeps
	// paths, drops docs, refuses traversal; Xvfb xkbcomp path
	// relocation is same-length.
	var tar2 bytes.Buffer
	gz2 := gzip.NewWriter(&tar2)
	tw2 := tar.NewWriter(gz2)
	xv := []byte("bin:/usr/bin\x00:end")
	_ = tw2.WriteHeader(&tar.Header{Name: "./usr/bin/Xvfb", Mode: 0o755, Size: int64(len(xv))})
	_, _ = tw2.Write(xv)
	_ = tw2.WriteHeader(&tar.Header{Name: "./usr/share/X11/xkb/rules/evdev", Mode: 0o644, Size: 2})
	_, _ = tw2.Write([]byte("ok"))
	_ = tw2.WriteHeader(&tar.Header{Name: "./usr/share/doc/xvfb/readme", Mode: 0o644, Size: 1})
	_, _ = tw2.Write([]byte("x"))
	_ = tw2.Close()
	_ = gz2.Close()
	var deb2 bytes.Buffer
	deb2.WriteString("!<arch>\n")
	writeAr2 := func(name string, data []byte) {
		hdr := name
		for len(hdr) < 16 {
			hdr += " "
		}
		meta := "0           0     0     100644  "
		size := fmt.Sprint(len(data))
		for len(size) < 10 {
			size += " "
		}
		deb2.WriteString(hdr + meta + size + "`\n")
		deb2.Write(data)
		if len(data)%2 == 1 {
			deb2.WriteByte('\n')
		}
	}
	writeAr2("debian-binary", []byte("2.0\n"))
	writeAr2("data.tar.gz", tar2.Bytes())
	xroot := t.TempDir()
	if err := extractDebTree(deb2.Bytes(), xroot); err != nil {
		t.Fatalf("extractDebTree: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(xroot, "usr/share/X11/xkb/rules/evdev")); err != nil || string(b) != "ok" {
		t.Fatalf("xkb data not extracted: %v %q", err, b)
	}
	if _, err := os.Stat(filepath.Join(xroot, "usr/share/doc/xvfb/readme")); !os.IsNotExist(err) {
		t.Fatal("docs must be dropped")
	}
	patched, ok := patchXvfbBytes(xv)
	if !ok || len(patched) != len(xv) || !bytes.Contains(patched, []byte("./xkbdir\x00")) {
		t.Fatalf("patchXvfbBytes: ok=%v %q", ok, patched)
	}
	if _, ok := patchXvfbBytes([]byte("nope")); ok {
		t.Fatal("patch must report missing string")
	}
}

func uploadRequest(t *testing.T, files map[string]string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for name, content := range files {
		w, err := mw.CreateFormFile("file", name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/x", &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	return r
}

func TestConsoleUpload(t *testing.T) {
	dir := t.TempDir()
	// Normal upload + overwrite keeps content exact.
	n, total, err := consoleUpload(uploadRequest(t, map[string]string{"a.txt": "hello"}), dir)
	if err != nil || n != 1 || total != 5 {
		t.Fatalf("upload n=%d total=%d err=%v", n, total, err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "a.txt")); string(raw) != "hello" {
		t.Fatalf("content %q", raw)
	}
	// Traversal name is reduced to its base name inside dir.
	if _, _, err := consoleUpload(uploadRequest(t, map[string]string{"../../evil.txt": "x"}), dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "evil.txt")); err != nil {
		t.Fatal("evil.txt must land inside dir as base name")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "evil.txt")); !os.IsNotExist(err) {
		t.Fatal("upload escaped the target directory")
	}
	// Uploading over a symlink replaces the link, not target.
	outside := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(outside, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link.txt")); err != nil {
		t.Skip("symlink unsupported")
	}
	if _, _, err := consoleUpload(uploadRequest(t, map[string]string{"link.txt": "new"}), dir); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(outside); string(raw) != "keep" {
		t.Fatal("symlink target was overwritten")
	}
	if info, err := os.Lstat(filepath.Join(dir, "link.txt")); err != nil || info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("link.txt should now be a regular file")
	}
	// No leftover tmp files.
	entries, _ := os.ReadDir(dir)
	for _, en := range entries {
		if strings.HasPrefix(en.Name(), ".tmp-") {
			t.Fatalf("leftover tmp %s", en.Name())
		}
	}
}

// 1948 regression: status claimed running while shot said not
// started after the browser died mute. One running verdict,
// stderr tail kept, orphan profile match exact.
func TestBrowserRunningVerdict1948(t *testing.T) {
	var m browserMgr
	if m.runningLocked() {
		t.Fatal("no cdp must not be running")
	}
	c := &cdpClient{done: make(chan struct{})}
	m.cdp = c
	if !m.runningLocked() {
		t.Fatal("live cdp must be running")
	}
	close(c.done)
	if m.runningLocked() {
		t.Fatal("closed cdp must not be running")
	}
	tb := &tailBuffer{}
	_, _ = tb.Write([]byte("noise\nFATAL:gpu process crashed\n"))
	if tb.tail() != "FATAL:gpu process crashed" {
		t.Fatalf("tail=%q", tb.tail())
	}
	if !browserCmdlineMatch("chrome --user-data-dir=/home/container/cache-profile about:blank", "/home/container/cache-profile") {
		t.Fatal("orphan match")
	}
	if browserCmdlineMatch("chrome --user-data-dir=/other", "/home/container/cache-profile") {
		t.Fatal("orphan false match")
	}
}

// 1953: SIGABRT diagnosis must surface the FATAL/CHECK line
// and stack frames, not "[end of stack trace]"; filtered libs
// keep only what the system lacks, never mesa/GL.
func TestBrowserDiagAndFiltered1953(t *testing.T) {
	raw := "ERROR:dbus noise\n[1:2:FATAL:gpu_data_manager.cc(123)] Check failed: something.\n" +
		"#0 0x1234 base::debug::StackTrace\n#1 0x5678 content::GpuDataManager\n" +
		"#2 0x9abc main\n[end of stack trace]\n"
	d := browserDiag(raw)
	if !strings.Contains(d, "Check failed") || !strings.Contains(d, "#0") ||
		strings.Contains(d, "end of stack") {
		t.Fatalf("diag=%q", d)
	}
	if got := browserDiag("a\nlast line\n"); got != "last line" {
		t.Fatalf("fallback diag=%q", got)
	}
	sys := map[string]bool{"libglib-2.0.so.0": true, "libnss3.so": true}
	if filteredLibKeep("libglib-2.0.so.0", sys) {
		t.Fatal("system lib must not be shadowed")
	}
	if !filteredLibKeep("libnspr4.so", sys) {
		t.Fatal("missing lib must be kept")
	}
	for _, n := range []string{"crocus_dri.so", "libLLVM-13.so.1", "libGL.so.1", "libEGL.so.1"} {
		if filteredLibKeep(n, sys) {
			t.Fatalf("gpu lib %s must never stay", n)
		}
	}
}

// 1954: pids info shape + chrome.log cap.
func TestPidInfoAndCappedWriter1954(t *testing.T) {
	if p := pidInfo(); !strings.HasPrefix(p, "pids=") || !strings.Contains(p, "/") {
		t.Fatalf("pidInfo=%q", p)
	}
	var buf bytes.Buffer
	cw := &cappedWriter{w: &buf, left: 5}
	n, err := cw.Write([]byte("123456789"))
	if err != nil || n != 9 || buf.String() != "12345" {
		t.Fatalf("capped n=%d err=%v buf=%q", n, err, buf.String())
	}
}

// 1949: whole-server NIC counters parse per interface, lo
// excluded, totals are the sum (node traffic inside, labelled
// as such in the console rather than faked apart).
func TestParseProcNet1949(t *testing.T) {
	raw := "Inter-| Receive | Transmit\n face |bytes packets\n" +
		"    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n" +
		"  eth0: 5000 50 0 0 0 0 0 0 3000 30 0 0 0 0 0 0\n" +
		"  eth1: 2000 20 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n"
	rx, tx, ifaces := parseProcNet(raw)
	if rx != 7000 || tx != 4000 || len(ifaces) != 2 {
		t.Fatalf("rx=%d tx=%d ifaces=%v", rx, tx, ifaces)
	}
	if ifaces["eth0"] != [2]uint64{5000, 3000} {
		t.Fatalf("eth0=%v", ifaces["eth0"])
	}
	if browserHomeURL != "https://www.google.com/" {
		t.Fatalf("home=%q", browserHomeURL)
	}
}

// 1950: deb extraction keeps NSS .chk sidecars and CA .crt
// files (dropping .chk silently killed HTTPS: SSL handshake
// failed net_error -3), certs land in ../certs.
func TestExtractDebChkCert1950(t *testing.T) {
	var tarBuf bytes.Buffer
	gz := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gz)
	for name, body := range map[string]string{
		"./usr/lib/x86_64-linux-gnu/nss/libsoftokn3.so":  "so",
		"./usr/lib/x86_64-linux-gnu/nss/libsoftokn3.chk": "chk",
		"./usr/share/ca-certificates/mozilla/Root.crt":   "cert",
	} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = gz.Close()
	var deb bytes.Buffer
	deb.WriteString("!<arch>\n")
	writeAr := func(name string, data []byte) {
		hdr := name
		for len(hdr) < 16 {
			hdr += " "
		}
		size := fmt.Sprint(len(data))
		for len(size) < 10 {
			size += " "
		}
		deb.WriteString(hdr + "0           0     0     100644  " + size + "`\n")
		deb.Write(data)
		if len(data)%2 == 1 {
			deb.WriteByte('\n')
		}
	}
	writeAr("data.tar.gz", tarBuf.Bytes())
	base := t.TempDir()
	libDir := filepath.Join(base, "libs")
	fontDir := filepath.Join(base, "fonts")
	_ = os.MkdirAll(libDir, 0o755)
	_ = os.MkdirAll(fontDir, 0o755)
	if err := extractDebLibs(deb.Bytes(), libDir, fontDir); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(libDir, "libsoftokn3.chk")); err != nil || string(b) != "chk" {
		t.Fatalf("chk dropped: %v %q", err, b)
	}
	if b, err := os.ReadFile(filepath.Join(base, "certs", "Root.crt")); err != nil || string(b) != "cert" {
		t.Fatalf("crt dropped: %v %q", err, b)
	}
	joined := strings.Join(browserLibSeeds, ",")
	if !strings.Contains(joined, "ca-certificates") || !strings.Contains(joined, "p11-kit-modules") {
		t.Fatalf("cert seeds missing: %v", browserLibSeeds)
	}
}

// 1951: downloaded Xvfb died on panels without system
// /usr/share/X11/xkb because xkbcomp ignores -R for include
// lookup; the wrapper must pass -I<downloaded xkb>. Cert
// marker must not fake readiness without bundle+.chk.
func TestXkbcompWrapper1951(t *testing.T) {
	w := xkbcompWrapper("/home/container/cache-browser/xvfb-root/usr/bin/xkbcomp",
		"/home/container/cache-browser/xvfb-root/usr/share/X11/xkb")
	if !strings.HasPrefix(w, "#!/bin/sh\n") ||
		!strings.Contains(w, "-I'/home/container/cache-browser/xvfb-root/usr/share/X11/xkb'") ||
		!strings.Contains(w, `"$@"`) {
		t.Fatalf("wrapper wrong: %q", w)
	}
	if got := xkbcompWrapper("/a'b/xkbcomp", "/x"); !strings.Contains(got, `'/a'\''b/xkbcomp'`) {
		t.Fatalf("quote escape wrong: %q", got)
	}
	base := t.TempDir()
	certDir := filepath.Join(base, "certs")
	libDir := filepath.Join(base, "libs")
	_ = os.MkdirAll(certDir, 0o755)
	_ = os.MkdirAll(libDir, 0o755)
	if browserCertsReady(certDir, libDir) {
		t.Fatal("empty dirs claimed ready")
	}
	_ = os.WriteFile(filepath.Join(certDir, "ca-certificates.crt"),
		bytes.Repeat([]byte("x"), 10001), 0o644)
	if browserCertsReady(certDir, libDir) {
		t.Fatal("bundle without .chk claimed ready")
	}
	_ = os.WriteFile(filepath.Join(libDir, "libsoftokn3.chk"), []byte("chk"), 0o644)
	if browserCertsReady(certDir, libDir) {
		t.Fatal("bundle+.chk without freebl claimed ready (1955)")
	}
	for _, n := range []string{"libfreebl3.so", "libfreebl3.chk",
		"libfreeblpriv3.so", "libfreeblpriv3.chk"} {
		_ = os.WriteFile(filepath.Join(libDir, n), []byte("x"), 0o644)
	}
	if !browserCertsReady(certDir, libDir) {
		t.Fatal("bundle+.chk+freebl not ready")
	}
	// Self-loop freebl (pre-1955 flattening) must read unready
	// so the heal re-runs on already-filled installs.
	_ = os.Remove(filepath.Join(libDir, "libfreebl3.so"))
	_ = os.Symlink("libfreebl3.so", filepath.Join(libDir, "libfreebl3.so"))
	if browserCertsReady(certDir, libDir) {
		t.Fatal("self-loop freebl claimed ready")
	}
}

// 1955: libnss3.deb ships real libfreebl3.so/.chk in the arch
// dir plus nss/libfreebl3.so -> ../libfreebl3.so symlinks.
// Flattening by basename turned the symlink into a self-loop
// overwriting the real file; panels without system NSS then
// died in NSS init (FATAL nss_error=-8023, king 1954) while
// local runs were masked by the system copy.
func TestExtractDebFreeblSelfLoop1955(t *testing.T) {
	build := func(entries []tar.Header, bodies []string) []byte {
		var tarBuf bytes.Buffer
		gz := gzip.NewWriter(&tarBuf)
		tw := tar.NewWriter(gz)
		for i, h := range entries {
			hdr := h
			if hdr.Typeflag == tar.TypeReg {
				hdr.Size = int64(len(bodies[i]))
			}
			_ = tw.WriteHeader(&hdr)
			if hdr.Typeflag == tar.TypeReg {
				_, _ = tw.Write([]byte(bodies[i]))
			}
		}
		_ = tw.Close()
		_ = gz.Close()
		var deb bytes.Buffer
		deb.WriteString("!<arch>\n")
		data := tarBuf.Bytes()
		hdr := "data.tar.gz"
		for len(hdr) < 16 {
			hdr += " "
		}
		size := fmt.Sprint(len(data))
		for len(size) < 10 {
			size += " "
		}
		deb.WriteString(hdr + "0           0     0     100644  " + size + "`\n")
		deb.Write(data)
		if len(data)%2 == 1 {
			deb.WriteByte('\n')
		}
		return deb.Bytes()
	}
	arch := "./usr/lib/x86_64-linux-gnu/"
	nss := arch + "nss/"
	cases := [][]tar.Header{
		{ // real first, then nss symlink (jammy order)
			{Name: arch + "libfreebl3.so", Mode: 0o644, Typeflag: tar.TypeReg},
			{Name: arch + "libfreebl3.chk", Mode: 0o644, Typeflag: tar.TypeReg},
			{Name: nss + "libfreebl3.so", Typeflag: tar.TypeSymlink, Linkname: "../libfreebl3.so"},
			{Name: nss + "libfreebl3.chk", Typeflag: tar.TypeSymlink, Linkname: "../libfreebl3.chk"},
		},
		{ // symlink first, then real
			{Name: nss + "libfreebl3.so", Typeflag: tar.TypeSymlink, Linkname: "../libfreebl3.so"},
			{Name: arch + "libfreebl3.so", Mode: 0o644, Typeflag: tar.TypeReg},
			{Name: nss + "libfreebl3.chk", Typeflag: tar.TypeSymlink, Linkname: "../libfreebl3.chk"},
			{Name: arch + "libfreebl3.chk", Mode: 0o644, Typeflag: tar.TypeReg},
		},
	}
	for ci, entries := range cases {
		base := t.TempDir()
		libDir := filepath.Join(base, "libs")
		fontDir := filepath.Join(base, "fonts")
		_ = os.MkdirAll(libDir, 0o755)
		_ = os.MkdirAll(fontDir, 0o755)
		// Pre-seed a self-loop as a pre-1955 install would have.
		_ = os.Symlink("libfreebl3.so", filepath.Join(libDir, "libfreebl3.so"))
		bodies := []string{"real-so", "real-chk", "", ""}
		if ci == 1 {
			bodies = []string{"", "real-so", "", "real-chk"}
		}
		deb := build(entries, bodies)
		if err := extractDebLibs(deb, libDir, fontDir); err != nil {
			t.Fatalf("case %d: %v", ci, err)
		}
		for name, want := range map[string]string{
			"libfreebl3.so": "real-so", "libfreebl3.chk": "real-chk",
		} {
			b, err := os.ReadFile(filepath.Join(libDir, name))
			if err != nil || string(b) != want {
				t.Fatalf("case %d %s = %q, %v; want %q", ci, name, b, err, want)
			}
		}
	}
}

// 1956: screencast frames land in the cache + get acked;
// navigations update lastURL (persistence source).
func TestBrowserScreencast1956(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	cdp := &cdpClient{conn: client, pend: map[int]chan json.RawMessage{},
		done: make(chan struct{})}
	browserState.mu.Lock()
	old := browserState.cdp
	browserState.cdp = cdp
	browserState.frame, browserState.frameSeq, browserState.lastURL = "", 0, ""
	browserState.mu.Unlock()
	defer func() {
		browserState.mu.Lock()
		browserState.cdp = old
		browserState.frame, browserState.lastURL = "", ""
		browserState.mu.Unlock()
	}()
	ack := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4096)
		n, _ := server.Read(buf)
		ack <- buf[:n]
	}()
	h := browserOnEvent(cdp)
	h("Page.screencastFrame", json.RawMessage(`{"data":"abc","sessionId":7}`))
	h("Page.frameNavigated", json.RawMessage(
		`{"frame":{"url":"https://example.com/x"}}`))
	h("Page.frameNavigated", json.RawMessage(
		`{"frame":{"url":"https://sub.example/","parentId":"1"}}`))
	browserState.mu.Lock()
	frame, seq, url := browserState.frame, browserState.frameSeq, browserState.lastURL
	browserState.mu.Unlock()
	if frame != "abc" || seq != 1 || url != "https://example.com/x" {
		t.Fatalf("frame=%q seq=%d url=%q", frame, seq, url)
	}
	select {
	case raw := <-ack:
		// Client frames are masked; unmask before checking.
		if len(raw) > 6 {
			mask := raw[2:6]
			for i := 6; i < len(raw); i++ {
				raw[i] ^= mask[(i-6)%4]
			}
		}
		if !bytes.Contains(raw, []byte("screencastFrameAck")) {
			t.Fatalf("ack frame missing method: %q", raw)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no screencast ack written")
	}
}

// 1957: long-poll wakes on new frame, times out clean, and
// the console carries inset buttons + fullscreen.
func TestBrowserLongPoll1957(t *testing.T) {
	browserState.mu.Lock()
	oldFrame, oldSeq := browserState.frame, browserState.frameSeq
	browserState.frame, browserState.frameSeq = "a", 10
	browserState.mu.Unlock()
	defer func() {
		browserState.mu.Lock()
		browserState.frame, browserState.frameSeq = oldFrame, oldSeq
		browserState.mu.Unlock()
	}()
	if _, _, _, _, changed := waitFrame(10, 50*time.Millisecond); changed {
		t.Fatal("waitFrame reported change on timeout")
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		browserState.mu.Lock()
		browserState.setFrameLocked("b")
		browserState.mu.Unlock()
	}()
	start := time.Now()
	frame, seq, _, _, changed := waitFrame(10, 5*time.Second)
	if !changed || frame != "b" || seq != 11 {
		t.Fatalf("waitFrame frame=%q seq=%d changed=%v", frame, seq, changed)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("waitFrame did not wake promptly")
	}
	page := (&engine{}).consolePage()
	for _, want := range []string{"button:active", "button.pressed",
		"translateY(3px) scale(.975)", "0 4px 0 #c2c2b8",
		"inset 0 5px 12px", "pointerdown", "navigator.vibrate(6)",
		".frow:active", "bwFull()",
		"#bwWrap:fullscreen", "touchmove", "全屏"} {
		if !strings.Contains(page, want) {
			t.Fatalf("console page missing %q", want)
		}
	}
}

func TestEnvNearMissDiag(t *testing.T) {
	logMu.Lock()
	logRing = nil
	logMu.Unlock()
	envNearMissDiag([]string{"ARGO_PROT0COL", "ARGO_PROTOCOL", "PATH", "PTERODACTYL_X", "HY2_UP_MBP"})
	logMu.Lock()
	joined := strings.Join(logRing, "\n")
	logMu.Unlock()
	if !strings.Contains(joined, "ARGO_PROT0COL") || !strings.Contains(joined, "ARGO_PROTOCOL?") {
		t.Fatalf("near-miss not named: %q", joined)
	}
	if !strings.Contains(joined, "HY2_UP_MBP") {
		t.Fatalf("hy2 near-miss not named: %q", joined)
	}
	if strings.Contains(joined, "PTERODACTYL") || strings.Contains(joined, "unknown key PATH") {
		t.Fatalf("panel variables must not raise noise: %q", joined)
	}
	if !editDistanceLE2("ARGO_PROBE", "ARGO_PROBE") || editDistanceLE2("ARGO_PORT", "HY2_UP_MBPS") {
		t.Fatal("edit distance bounds wrong")
	}
}

// 1962: binary frame stream -- decoded JPEG cache, newest
// frame wakeup, console stream client + fps readout.
func TestBrowserStream1962(t *testing.T) {
	browserState.mu.Lock()
	oldFrame, oldJPEG, oldSeq := browserState.frame, browserState.frameJPEG, browserState.frameSeq
	browserState.frame, browserState.frameJPEG, browserState.frameSeq = "", nil, 20
	browserState.mu.Unlock()
	defer func() {
		browserState.mu.Lock()
		browserState.frame, browserState.frameJPEG, browserState.frameSeq = oldFrame, oldJPEG, oldSeq
		browserState.mu.Unlock()
	}()
	if _, _, changed := waitFrameJPEG(20, 50*time.Millisecond); changed {
		t.Fatal("waitFrameJPEG reported change on timeout")
	}
	raw := []byte{0xff, 0xd8, 0xff, 0xe0, 1, 2, 3}
	go func() {
		time.Sleep(30 * time.Millisecond)
		browserState.mu.Lock()
		browserState.setFrameLocked(base64.StdEncoding.EncodeToString(raw))
		browserState.mu.Unlock()
	}()
	jpeg, seq, changed := waitFrameJPEG(20, 5*time.Second)
	if !changed || seq != 21 || !bytes.Equal(jpeg, raw) {
		t.Fatalf("jpeg=%v seq=%d changed=%v", jpeg, seq, changed)
	}
	page := (&engine{}).consolePage()
	for _, want := range []string{"bwStream", "op:'stream'", "bwFps", "createObjectURL", "bwPollLoop"} {
		if !strings.Contains(page, want) {
			t.Fatalf("console page missing %q", want)
		}
	}
}

func TestExtractDebTreeEscape1963(t *testing.T) {
	mkDeb := func(entries []struct {
		name, link, body string
		typ              byte
	}) []byte {
		var tarBuf bytes.Buffer
		gz := gzip.NewWriter(&tarBuf)
		tw := tar.NewWriter(gz)
		for _, en := range entries {
			h := &tar.Header{Name: en.name, Mode: 0o644, Typeflag: en.typ, Linkname: en.link}
			if en.typ == tar.TypeReg {
				h.Size = int64(len(en.body))
			}
			_ = tw.WriteHeader(h)
			if en.body != "" {
				_, _ = tw.Write([]byte(en.body))
			}
		}
		_ = tw.Close()
		_ = gz.Close()
		var deb bytes.Buffer
		deb.WriteString("!<arch>\n")
		writeAr := func(name string, data []byte) {
			hdr := name
			for len(hdr) < 16 {
				hdr += " "
			}
			size := fmt.Sprint(len(data))
			for len(size) < 10 {
				size += " "
			}
			deb.WriteString(hdr + "0           0     0     100644  " + size + "`\n")
			deb.Write(data)
			if len(data)%2 == 1 {
				deb.WriteByte('\n')
			}
		}
		writeAr("data.tar.gz", tarBuf.Bytes())
		return deb.Bytes()
	}
	dest := t.TempDir()
	outside := t.TempDir()
	// Escaping relative symlink + write through it.
	deb := mkDeb([]struct {
		name, link, body string
		typ              byte
	}{
		{"./usr/bin/evil", "../../../" + filepath.Base(outside), "", tar.TypeSymlink},
		{"./usr/bin/evil/pwn", "", "x", tar.TypeReg},
	})
	_ = extractDebTree(deb, dest)
	if _, err := os.Stat(filepath.Join(outside, "pwn")); !os.IsNotExist(err) {
		t.Fatal("extractDebTree wrote outside dest via symlink")
	}
	// Pre-planted symlink in dest pointing outside.
	dest2 := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dest2, "usr", "bin"), 0o755)
	_ = os.Symlink(outside, filepath.Join(dest2, "usr", "bin", "pre"))
	deb2 := mkDeb([]struct {
		name, link, body string
		typ              byte
	}{{"./usr/bin/pre/pwn2", "", "x", tar.TypeReg}})
	if err := extractDebTree(deb2, dest2); err == nil {
		t.Fatal("pre-planted symlink escape accepted")
	}
	if _, err := os.Stat(filepath.Join(outside, "pwn2")); !os.IsNotExist(err) {
		t.Fatal("pre-planted symlink wrote outside")
	}
	// In-tree relative symlink still works.
	dest3 := t.TempDir()
	deb3 := mkDeb([]struct {
		name, link, body string
		typ              byte
	}{
		{"./usr/lib/libx.so.0", "", "ELF", tar.TypeReg},
		{"./usr/bin/x", "../lib/libx.so.0", "", tar.TypeSymlink},
	})
	if err := extractDebTree(deb3, dest3); err != nil {
		t.Fatalf("in-tree symlink deb: %v", err)
	}
	if target, err := os.Readlink(filepath.Join(dest3, "usr", "bin", "x")); err != nil || target != "../lib/libx.so.0" {
		t.Fatalf("in-tree symlink wrong: %v %q", err, target)
	}
}

func TestHTTPRequestBudgetResizesWithoutOversubscription(t *testing.T) {
	var nilBudget *httpRequestBudget
	nilBudget.setLimit(4) // must not panic
	if nilBudget.tryAcquire() {
		t.Fatal("nil request budget must fail closed")
	}
	b := &httpRequestBudget{}
	b.setLimit(2)
	if !b.tryAcquire() || !b.tryAcquire() || b.tryAcquire() {
		t.Fatal("initial request budget admission is incorrect")
	}
	b.setLimit(1)
	if b.tryAcquire() {
		t.Fatal("lowering the limit must block new requests while old permits drain")
	}
	b.release()
	if b.tryAcquire() {
		t.Fatal("one active request must still occupy the reduced one-slot budget")
	}
	b.release()
	if !b.tryAcquire() {
		t.Fatal("request should be admitted after in-flight count drains")
	}
	b.setLimit(3)
	if !b.tryAcquire() || !b.tryAcquire() || b.tryAcquire() {
		t.Fatal("raising the request budget did not take effect live")
	}
	if inUse, limit := b.snapshot(); inUse != 3 || limit != 3 {
		t.Fatalf("budget snapshot = %d/%d, want 3/3", inUse, limit)
	}
}

func TestRefreshHTTPBudgetFollowsSettingsLive(t *testing.T) {
	e := testEngine()
	e.memMu.Lock()
	e.memLimitMB = 512
	e.memMu.Unlock()
	e.saved.PerfMode = "eco"
	e.refreshHTTPBudget()
	if e.httpSem == nil {
		t.Fatal("refresh must create the HTTP budget")
	}
	if !e.httpSem.tryAcquire() {
		t.Fatal("initial permit not admitted")
	}
	inUse, oldLimit := e.httpSem.snapshot()
	if inUse != 1 || oldLimit != httpSemForMode("eco", 512) {
		t.Fatalf("initial budget = %d/%d", inUse, oldLimit)
	}
	e.memMu.Lock()
	e.memLimitMB = 1024
	e.memMu.Unlock()
	e.saved.PerfMode = "full"
	e.refreshHTTPBudget()
	inUse, newLimit := e.httpSem.snapshot()
	if inUse != 1 || newLimit != httpSemForMode("full", 1024) || newLimit <= oldLimit {
		t.Fatalf("live budget retune = %d/%d, old limit %d", inUse, newLimit, oldLimit)
	}
	e.httpSem.release()
}

func TestCopyTarEntryRequiresExactLength(t *testing.T) {
	var out bytes.Buffer
	if n, err := copyTarEntry(&out, strings.NewReader("abc"), 3, 3); err != nil || n != 3 || out.String() != "abc" {
		t.Fatalf("exact copy failed: n=%d err=%v body=%q", n, err, out.String())
	}
	out.Reset()
	if _, err := copyTarEntry(&out, strings.NewReader("abc"), 4, 8); err == nil {
		t.Fatal("truncated archive entry accepted")
	}
	if _, err := copyTarEntry(&out, strings.NewReader("abcd"), 4, 3); err == nil {
		t.Fatal("oversized archive entry limit ignored")
	}
}

func TestConsoleFileListCapsAndSortsLargeDirectory(t *testing.T) {
	dir := t.TempDir()
	for i := 599; i >= 0; i-- {
		name := fmt.Sprintf("item-%04d", i)
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := consoleFileList(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Items []struct {
			Name string `json:"name"`
		} `json:"items"`
		Truncated bool `json:"truncated"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Items) != 500 || !decoded.Truncated {
		t.Fatalf("directory page items=%d truncated=%v, want 500/true", len(decoded.Items), decoded.Truncated)
	}
	for i, item := range decoded.Items {
		want := fmt.Sprintf("item-%04d", i)
		if item.Name != want {
			t.Fatalf("item %d = %q, want %q", i, item.Name, want)
		}
	}
}

func TestWSDialVerifiesLoopbackAndHandshake(t *testing.T) {
	if _, err := wsDial("ws://example.com:9222/devtools/page/1"); err == nil {
		t.Fatal("non-loopback browser websocket host accepted")
	}

	t.Run("valid", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		serverErr := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				serverErr <- err
				return
			}
			defer conn.Close()
			rd := bufio.NewReader(conn)
			req, err := http.ReadRequest(rd)
			if err != nil {
				serverErr <- err
				return
			}
			key := req.Header.Get("Sec-WebSocket-Key")
			if key == "" {
				serverErr <- errors.New("missing websocket key")
				return
			}
			sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
			accept := base64.StdEncoding.EncodeToString(sum[:])
			_, err = fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
			serverErr <- err
			if err == nil {
				_, _ = io.Copy(io.Discard, rd)
			}
		}()
		c, err := wsDial("ws://" + ln.Addr().String() + "/devtools/page/1")
		if err != nil {
			t.Fatal(err)
		}
		if err := <-serverErr; err != nil {
			_ = c.conn.Close()
			t.Fatal(err)
		}
		_ = c.conn.Close()
		select {
		case <-c.done:
		case <-time.After(time.Second):
			t.Fatal("websocket reader did not stop after close")
		}
	})

	t.Run("bad-accept", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		serverErr := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				serverErr <- err
				return
			}
			defer conn.Close()
			_, err = http.ReadRequest(bufio.NewReader(conn))
			if err == nil {
				_, err = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: invalid\r\n\r\n")
			}
			serverErr <- err
		}()
		if c, err := wsDial("ws://" + ln.Addr().String() + "/devtools/page/1"); err == nil {
			_ = c.conn.Close()
			t.Fatal("invalid websocket accept value accepted")
		}
		if err := <-serverErr; err != nil {
			t.Fatal(err)
		}
	})
}

// ---------- 2026121969 audit batch (features) ----------

func TestDebIndexProvidesReplacement(t *testing.T) {
	idx := &debIndex{pkgs: map[string]debPkg{}, prov: map[string]string{}}
	var b strings.Builder
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&b, "Package: p%d\nVersion: 1\nFilename: pool/p%d.deb\nProvides: v%d\n\n", i, i, i)
	}
	start := time.Now()
	if err := parseDebIndex(strings.NewReader(b.String()), idx); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("parseDebIndex too slow: %v", time.Since(start))
	}
	// Replacement drops only its own old provides.
	_ = parseDebIndex(strings.NewReader(
		"Package: p7\nVersion: 2\nFilename: pool/p7b.deb\nProvides: v7new\n\n"), idx)
	if idx.prov["v7"] != "" || idx.prov["v7new"] != "p7" || idx.prov["v8"] != "p8" {
		t.Fatalf("provides wrong: v7=%q v7new=%q v8=%q", idx.prov["v7"], idx.prov["v7new"], idx.prov["v8"])
	}
}

func TestBrowserCmdlineExactBoundary(t *testing.T) {
	prof := "/srv/cache-profile"
	if !browserCmdlineMatch("chrome --user-data-dir="+prof+" --no-sandbox", prof) {
		t.Fatal("exact profile not matched")
	}
	for _, other := range []string{prof + ".bak", prof + "2", prof + "-old"} {
		if browserCmdlineMatch("chrome --user-data-dir="+other, prof) {
			t.Fatalf("sibling profile %q matched", other)
		}
	}
}

func TestNormalizeBrowserURLBoundary(t *testing.T) {
	cases := map[string]string{
		"localhost.evil.com":     "https://localhost.evil.com",
		"127.0.0.1.evil.com":     "https://127.0.0.1.evil.com",
		"localhost:8080/x":       "http://localhost:8080/x",
		"127.0.0.1:8080":         "http://127.0.0.1:8080",
		"192.168.1.5/admin":      "http://192.168.1.5/admin",
		"example.com":            "https://example.com",
	}
	for in, want := range cases {
		if got := normalizeBrowserURL(in); got != want {
			t.Fatalf("normalizeBrowserURL(%q)=%q want %q", in, got, want)
		}
	}
}

func TestCleanupSkipsProfileBak(t *testing.T) {
	dir := t.TempDir()
	bak := filepath.Join(dir, browserProfileDir+".bak")
	if err := os.MkdirAll(bak, 0o755); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(bak, "chrome.log")
	if err := os.WriteFile(old, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-30 * 24 * time.Hour)
	_ = os.Chtimes(old, past, past)
	cleanupOldFiles(dir, time.Now())
	if _, err := os.Stat(old); err != nil {
		t.Fatal("cache-profile.bak contents cleaned")
	}
}

func TestResolveConsoleDeleteSymlink(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	outside := filepath.Join(t.TempDir(), "target.txt")
	if err := os.WriteFile(outside, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"ext-link": outside, "broken-link": filepath.Join(dir, "nope"),
	} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		full, rel, err := resolveConsoleDeletePath(name)
		if err != nil || rel != name {
			t.Fatalf("delete resolve %s: %v %q", name, err, rel)
		}
		if err := os.Remove(full); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal("symlink target deleted")
	}
}

func TestConsoleJS1969Guards(t *testing.T) {
	e := testEngine()
	page := e.consolePage()
	for _, want := range []string{
		"AbortSignal.timeout(ms)", "encq(full)", "encq(j.parent)",
		"%27", "memSeq", "filesSeq", "localhost(?::",
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("console page missing %q", want)
		}
	}
	if strings.Contains(page, "return tSignal(ms)") {
		t.Fatal("tSignal still recursive")
	}
}

func TestTGChunkResumeAndGetUpdatesOffset(t *testing.T) {
	// getUpdates ack: second call carries offset=max+1.
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.String())
		if strings.Contains(r.URL.String(), "offset=") {
			_, _ = w.Write([]byte(`{"ok":true,"result":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":[{"update_id":41,"message":{"chat":{"id":777}}}]}`))
	}))
	defer srv.Close()
	t.Setenv("TG_API_BASE", srv.URL)
	// env name may differ; set via the constant's env too.
	e := testEngine()
	e.saved.BotToken = "123:testtoken"
	e.saved.ChatID = ""
	id, err := e.tgFetchChatID()
	if err != nil || id != "777" {
		t.Fatalf("tgFetchChatID=%q err=%v paths=%v", id, err, paths)
	}
	joined := strings.Join(paths, " ")
	if !strings.Contains(joined, "offset=42") {
		t.Fatalf("getUpdates not acked: %v", paths)
	}

	// Multi-chunk resume: chunk 2 fails once (500), retry
	// must not resend chunk 1.
	var sent []string
	failOnce := true
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		text := r.Form.Get("text")
		sent = append(sent, text)
		if strings.Contains(text, "SECOND") && failOnce {
			failOnce = false
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv2.Close()
	t.Setenv("TG_API_BASE", srv2.URL)
	e2 := testEngine()
	e2.saved.BotToken = "123:testtoken"
	e2.saved.ChatID = "777"
	long := "FIRST " + strings.Repeat("a", 3900) + "\nSECOND " + strings.Repeat("b", 100)
	if err := e2.tgSend(long); err == nil {
		t.Fatal("first tgSend should fail on chunk 2")
	}
	if err := e2.tgSend(long); err != nil {
		t.Fatalf("resume tgSend: %v", err)
	}
	first := 0
	for _, text := range sent {
		if strings.Contains(text, "FIRST") {
			first++
		}
	}
	if first != 1 {
		t.Fatalf("chunk 1 sent %d times, want 1 (sent=%d)", first, len(sent))
	}
}
