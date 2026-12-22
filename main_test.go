package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ===== merged from main_test.go =====

const (
	testUUID  = "11111111-2222-4333-8444-555555555555"
	testToken = "0123456789abcdef0123456789abcdef"
	testHost  = "alpha-beta-gamma.trycloudflare.com"
)

func testEngine() *engine {
	return &engine{
		st: &state{
			UUID: testUUID, PublicKey: "pubkey", ShortID: "abcd1234",
			SubToken: testToken,
		},
		port: 8443, nodeHost: "203.0.113.7",
		vmessPort: 18081,
		health:    "ok", coreHealthy: true, startedAt: time.Now(), quit: make(chan struct{}),
		tunnelHost: testHost, tunnelUp: true, tunnelVerified: true,
		// Fixture default: tunnel guard off (also the
		// production default) so registration publishes
		// synchronously; the strict verify gate is covered
		// by TestTunnelPublishRequiresVerify.
		saved: settings{TunnelProbe: func() *bool { f := false; return &f }()},
	}
}

func TestRedact(t *testing.T) {
	in := "node: vless://" + testUUID + "@203.0.113.7:8443?pbk=SECRET&sid=abcd " +
		"hysteria2://" + testUUID + "@x " +
		"https://" + testHost + "/zhkarc/" + testToken + " bare /zhkarc end k=abc123"
	out := redact(in)
	for _, bad := range []string{testUUID, "SECRET", testHost, testToken, "abc123", "zhkarc", ".trycloudflare.com", "vless", "hysteria"} {
		if strings.Contains(out, bad) {
			t.Fatalf("redact leaked %q in %q", bad, out)
		}
	}
}

func TestBareSubscriptionPath(t *testing.T) {
	e := testEngine()
	h := e.handler()
	get := func(path string, hdr map[string]string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:12345" // local caller (healthz gate)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// Bare path serves the subscription directly (5 nodes, tunnel
	// up); the legacy token form serves the identical body.
	code, body := get("/zhkarc", nil)
	if code != 200 {
		t.Fatalf("bare path -> %d", code)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(body))
	if err != nil || strings.Count(string(raw), "://") != 5 {
		t.Fatalf("subscription body not 5 nodes: %v %q", err, raw)
	}
	if code, legacy := get("/zhkarc/"+testToken, nil); code != 200 || legacy != body {
		t.Fatalf("legacy token path -> %d, body differs from bare path", code)
	}

	// Everything else is a byte-identical 404: trailing slash,
	// wrong token, old /sub forms, unknown paths, healthz via Argo.
	_, want404 := get("/definitely-not-here", nil)
	for _, path := range []string{
		"/zhkarc/", "/zhkarc/wrong-token-wrong-token",
		"/zhkarc/" + testToken + "/extra",
		"/sub", "/sub?k=" + testToken, "/admin", "/nodes",
		"/index.html", "/ws",
	} {
		code, body := get(path, nil)
		if code != 404 || body != want404 {
			t.Fatalf("%s -> %d %q, want identical 404 %q", path, code, body, want404)
		}
	}
	for _, hdr := range []map[string]string{nil, {"Cf-Ray": "x"}, {"Cf-Connecting-Ip": "203.0.113.9"}} {
		if code, body := get("/healthz", hdr); code != 404 || body != want404 {
			t.Fatalf("healthz on main port hdr=%v -> %d %q, want identical 404", hdr, code, body)
		}
	}
	// Disguise homepage at exact root: plain page, no secrets,
	// no hidden-path or node-shaped strings.
	code, body = get("/", nil)
	if code != 200 || !strings.Contains(body, "<title>") {
		t.Fatalf("homepage -> %d %q", code, body)
	}
	for _, bad := range []string{testUUID, testHost, testToken, "zhkarc", "zhkare", "vless", "vmess", "hysteria", "trycloudflare", "subscription"} {
		if strings.Contains(strings.ToLower(body), bad) {
			t.Fatalf("homepage leaked %q", bad)
		}
	}
	// Non-GET on root and on the bare path joins the unified 404.
	for _, path := range []string{"/", "/zhkarc"} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 404 || rec.Body.String() != want404 {
			t.Fatalf("POST %s -> %d %q, want identical 404", path, rec.Code, rec.Body.String())
		}
	}
	// Local healthz (watchdog, origin port) still works, no secrets.
	{
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		rec := httptest.NewRecorder()
		e.originHandler().ServeHTTP(rec, req)
		code, body = rec.Code, rec.Body.String()
	}
	if code != 200 || strings.Contains(body, testHost) || strings.Contains(body, testUUID) {
		t.Fatalf("local healthz -> %d %q", code, body)
	}
	var hz map[string]any
	if err := json.Unmarshal([]byte(body), &hz); err != nil || len(hz) != 2 ||
		hz["ok"] != true || hz["uptime_s"] == nil {
		t.Fatalf("healthz must carry only ok/uptime_s: %s", body)
	}
}

func TestStatusDesensitized(t *testing.T) {
	e := testEngine()
	e.tunnelErr = "dial https://" + testHost + " uuid " + testUUID
	gMu.Lock()
	g = e
	gMu.Unlock()
	defer func() {
		gMu.Lock()
		g = nil
		gMu.Unlock()
	}()
	raw := statusJSON()
	for _, bad := range []string{testUUID, testHost, testToken, "vless://", "vmess://", "hysteria2://", "zhkarc", "pubkey", "abcd1234"} {
		if strings.Contains(raw, bad) {
			t.Fatalf("Status leaked %q: %s", bad, raw)
		}
	}
	for _, want := range []string{`"count":5`, `"remote_up":true`, `"owner_file":"notes-`} {
		if !strings.Contains(raw, want) {
			t.Fatalf("Status missing %s: %s", want, raw)
		}
	}
}

func TestPublishNodesOwnerFileOnly(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	e := testEngine()
	logMu.Lock()
	logRing = nil
	logMu.Unlock()
	e.publishNodes()
	path := variantPath(t, dir, "notes", "dat")
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("nodes file: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("nodes file perm %o, want 600", fi.Mode().Perm())
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), testHost) || strings.Contains(string(raw), "zhkarc") {
		t.Fatalf("owner file must be encoded, found plaintext: %q", raw)
	}
	plain, err := decodeBlob(raw)
	// Subscription URL must point at the direct front door, never
	// the tunnel hostname (tunnel origin is the VMess inbound;
	// the subscription path does not exist there).
	if err != nil || !strings.Contains(string(plain), "http://203.0.113.7:8443/zhkarc\n") {
		t.Fatalf("decoded owner file missing direct subscription URL: %v %q", err, plain)
	}
	if !strings.Contains(string(plain), "console (tunnel): https://"+testHost+consoleBase) {
		t.Fatalf("owner file missing tunnel console URL")
	}
	if !strings.Contains(string(plain), "console (direct): http://203.0.113.7:8443"+consoleBase) {
		t.Fatalf("owner file missing direct console URL")
	}
	if strings.Contains(string(plain), "password") || strings.Contains(string(plain), adminDefaultPassword) {
		t.Fatalf("owner file must not carry any password")
	}
	for _, line := range logTail(10) {
		for _, bad := range []string{testUUID, testHost, testToken, "vless://", "zhkarc"} {
			if strings.Contains(line, bad) {
				t.Fatalf("log leaked %q: %s", bad, line)
			}
		}
	}
}

func TestSubTokenWeakEnvIgnored(t *testing.T) {
	e := testEngine()
	t.Setenv("SUB_TOKEN", "short")
	if e.subToken() != testToken {
		t.Fatalf("weak SUB_TOKEN env must be ignored")
	}
	t.Setenv("SUB_TOKEN", "pinned-token-0123456789abcdef")
	if e.subToken() != "pinned-token-0123456789abcdef" {
		t.Fatalf("valid SUB_TOKEN env must pin the segment")
	}
}

// --- tunnel layer (official cloudflared embedded) ---

func TestTunnelArgs(t *testing.T) {
	e := testEngine() // vmessPort 18081
	quick := strings.Join(e.tunnelArgs(false, "", "", false), " ")
	wantQuick := "cloudflared tunnel --edge-ip-version auto --no-autoupdate " +
		"--protocol http2 --loglevel info --url http://127.0.0.1:18081"
	if quick != wantQuick {
		t.Fatalf("quick args = %q, want %q", quick, wantQuick)
	}
	// Fixed token form carries no --url: origin ingress is the
	// dashboard's job (sbx-native template).
	fixed := strings.Join(e.tunnelArgs(true, "tok123", "", false), " ")
	wantFixed := "cloudflared tunnel --edge-ip-version auto --no-autoupdate " +
		"--protocol http2 run --token tok123"
	if fixed != wantFixed {
		t.Fatalf("fixed args = %q, want %q", fixed, wantFixed)
	}
	jsonForm := strings.Join(e.tunnelArgs(true, "", "/tmp/x/tunnel.yml", true), " ")
	wantJSON := "cloudflared tunnel --edge-ip-version auto --config /tmp/x/tunnel.yml run"
	if jsonForm != wantJSON {
		t.Fatalf("json args = %q, want %q", jsonForm, wantJSON)
	}
}

func TestJSONTunnelConfig(t *testing.T) {
	e := testEngine()
	cred := `{"AccountTag":"acct","TunnelSecret":"c2VjcmV0","TunnelID":"11111111-2222-4333-8444-555555555555"}`
	cfg, cleanup, err := e.writeJSONTunnelConfig(cred, "fixed.example.com")
	if err != nil {
		t.Fatalf("writeJSONTunnelConfig: %v", err)
	}
	defer cleanup()
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"protocol: http2", `hostname: "fixed.example.com"`,
		"service: http://127.0.0.1:18081", `tunnel: "11111111-2222-4333-8444-555555555555"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("tunnel.yml missing %q:\n%s", want, raw)
		}
	}
	if _, _, err := e.writeJSONTunnelConfig(`{"TunnelSecret":"x"}`, "fixed.example.com"); err == nil {
		t.Fatal("incomplete JSON credentials must be rejected")
	}
}

// Tunnel nodes: three protocols share one tunnel, field by field.
// Early data resolution defaults on (1913); the engine field
// here is the resolved value, and both sides switch together
// from it, never one side alone.
func TestTunnelNodeFields(t *testing.T) {
	e := testEngine() // tunnel up, host = testHost
	decode := func(link string) map[string]any {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(link, "vmess://"))
		if err != nil {
			t.Fatalf("decode vmess link: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("unmarshal vmess link: %v", err)
		}
		return m
	}
	links := e.nodes()
	if len(links) != 5 {
		t.Fatalf("nodes = %d, want 5 (2 direct + 3 tunnel)", len(links))
	}
	pref := decode(links[2])
	for name, m := range map[string]map[string]any{"vmess": pref} {
		for k, want := range map[string]any{
			"v": "2", "port": "443", "id": testUUID, "aid": "0",
			"scy": "auto", "net": "ws", "type": "none",
			"host": testHost, "sni": testHost, "tls": "tls",
			"path": "/ws", "alpn": "http/1.1", "fp": "chrome",
		} {
			if m[k] != want {
				t.Fatalf("%s node field %s = %v, want %v (full: %v)", name, k, m[k], want, m)
			}
		}
	}
	if pref["ps"] != "Argo-VMess" || pref["add"] == testHost || pref["add"] == "" {
		t.Fatalf("vmess node ps/add wrong: %v", pref)
	}
	if !strings.HasPrefix(links[3], "vless://") || !strings.Contains(links[3], "path=%2Fvless-ws") || strings.Contains(links[3], "flow=") {
		t.Fatalf("vless-ws link wrong: %s", links[3])
	}
	if !strings.HasPrefix(links[4], "trojan://") || !strings.Contains(links[4], "path=%2Ftrojan-ws") {
		t.Fatalf("trojan-ws link wrong: %s", links[4])
	}
	// Field off: inbound transport carries no early-data keys.
	tr := vmessTransport(e.earlyData, "/ws")
	if _, ok := tr["max_early_data"]; ok {
		t.Fatalf("default transport must not set max_early_data: %v", tr)
	}
	if _, ok := tr["early_data_header_name"]; ok {
		t.Fatalf("default transport must not set early_data_header_name: %v", tr)
	}
	// Opt-in: both sides switch together from the one field.
	e.earlyData = true
	if got := decode(e.nodes()[2])["path"]; got != "/ws?ed=2560" {
		t.Fatalf("EARLY_DATA=1 node path = %v, want /ws?ed=2560", got)
	}
	tr = vmessTransport(e.earlyData, "/ws")
	if tr["max_early_data"] != earlyDataMax || tr["early_data_header_name"] != "Sec-WebSocket-Protocol" {
		t.Fatalf("EARLY_DATA=1 transport not paired: %v", tr)
	}
}

// Leftover TUNNEL_* variables must not reach upstream flag
// parsing, and must come back afterwards for the next round.
// Double-filled but unusable credentials must never publish the
// configured fixed host: publication follows the live connector
// only. Fixed round unregistered -> 2 nodes; degraded quick round
// registered -> tunnel nodes carry the quick host, not the fixed.
func TestPublishOnlyLiveHost(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	e := testEngine()
	e.tunnelUp = false
	e.tunnelHost = ""
	e.tunnelDomain = "fixed.example.com" // configured, never registered
	if n := len(e.nodes()); n != 2 {
		t.Fatalf("unregistered fixed host published: nodes=%d, want 2", n)
	}
	// Next supervisor round degrades to quick: domain reset, then
	// banner + registration for the quick host.
	e.tunnelDomain = ""
	e.handleTunnelLogLine("INF |  https://" + testHost + "  |")
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0 location=SIN protocol=http2")
	links := e.nodes()
	if len(links) != 5 {
		t.Fatalf("nodes after quick registration = %d, want 5", len(links))
	}
	for _, link := range links[2:] {
		raw := link
		if strings.HasPrefix(link, "vmess://") {
			dec, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(link, "vmess://"))
			if err != nil {
				t.Fatal(err)
			}
			raw = string(dec)
		}
		if strings.Contains(raw, "fixed.example.com") {
			t.Fatalf("dead fixed host leaked into published node: %s", raw)
		}
		if !strings.Contains(raw, testHost) {
			t.Fatalf("published node must carry live quick host: %s", raw)
		}
	}
	// REALITY node keeps sid/pbk (regression lock, P1-4).
	if !strings.Contains(links[0], "sid=abcd1234") || !strings.Contains(links[0], "pbk=pubkey") {
		t.Fatalf("reality node missing sid/pbk: %s", links[0])
	}
}

func TestIsolateTunnelEnv(t *testing.T) {
	t.Setenv("TUNNEL_HOSTNAME", "leftover.example.com")
	t.Setenv("TUNNEL_TOKEN", "tok123")
	t.Setenv("KEEP_ME", "yes")
	restore := isolateTunnelEnv()
	if os.Getenv("TUNNEL_HOSTNAME") != "" || os.Getenv("TUNNEL_TOKEN") != "" {
		t.Fatal("TUNNEL_* must be unset during isolation")
	}
	if os.Getenv("KEEP_ME") != "yes" {
		t.Fatal("non-TUNNEL_ variables must survive isolation")
	}
	restore()
	// Whitelist era: TUNNEL_* never goes back into the libc
	// environment; our own reads serve from the snapshot.
	if os.Getenv("TUNNEL_HOSTNAME") != "" || os.Getenv("TUNNEL_TOKEN") != "" {
		t.Fatal("TUNNEL_* must stay out of environ after isolation")
	}
}

func TestClearingTunnelConfig(t *testing.T) {
	path, cleanup, err := testEngine().writeClearingTunnelConfig(false)
	if err != nil {
		t.Fatalf("writeClearingTunnelConfig: %v", err)
	}
	defer cleanup()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`tunnel: ""`, `credentials-file: ""`, "ingress: []", "protocol: http2"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("clearing config missing %q:\n%s", want, raw)
		}
	}
	// Clearing config rides along on quick/token args without
	// changing their shape otherwise.
	e := testEngine()
	quick := strings.Join(e.tunnelArgs(false, "", path, false), " ")
	if !strings.Contains(quick, "--config "+path) || !strings.Contains(quick, "--url http://127.0.0.1:18081") {
		t.Fatalf("quick args with clearing config wrong: %q", quick)
	}
	fixed := strings.Join(e.tunnelArgs(true, "tok123", path, false), " ")
	if !strings.Contains(fixed, "--config "+path) || !strings.HasSuffix(fixed, "run --token tok123") {
		t.Fatalf("fixed args with clearing config wrong: %q", fixed)
	}
}

func TestTunnelLogLineUpDown(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	e := testEngine()
	e.tunnelUp = false
	e.tunnelHost = ""
	e.tunnelDomain = ""

	// Quick hostname banner: captured but NOT published yet.
	e.handleTunnelLogLine("INF |  https://" + testHost + "  |")
	if e.tunnelDomain != testHost || e.tunnelHost != "" || e.tunnelUp {
		t.Fatalf("banner state wrong: domain=%q host=%q up=%v", e.tunnelDomain, e.tunnelHost, e.tunnelUp)
	}
	if n := len(e.nodes()); n != 2 {
		t.Fatalf("nodes before registration = %d, want 2", n)
	}
	// Registration confirmed: up, host published, third node live.
	if !e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0 location=SIN protocol=http2") {
		t.Fatal("registered line must report registered=true")
	}
	if !e.tunnelUp || e.tunnelHost != testHost {
		t.Fatalf("registered state wrong: up=%v host=%q", e.tunnelUp, e.tunnelHost)
	}
	if n := len(e.nodes()); n != 5 {
		t.Fatalf("nodes after registration = %d, want 5", n)
	}
	// Drop with guard off (default hands-off): published
	// trio stays while the official connector reconnects.
	e.handleTunnelLogLine("ERR Connection terminated connIndex=0 error=\"connection closed\"")
	if !e.tunnelUp {
		t.Fatal("guard off: tunnelUp must stay published on connection terminated")
	}
	if n := len(e.nodes()); n != 5 {
		t.Fatalf("guard off nodes after drop = %d, want 5", n)
	}
	// Same drop with guard on: strict withdraw.
	on := true
	e.saved.TunnelProbe = &on
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0 location=SIN protocol=http2")
	e.handleTunnelLogLine("ERR Connection terminated connIndex=0 error=\"connection closed\"")
	if e.tunnelUp {
		t.Fatal("guard on: tunnelUp must clear on connection terminated")
	}
	if n := len(e.nodes()); n != 2 {
		t.Fatalf("guard on nodes after drop = %d, want 2", n)
	}
	// 429 surfaces in tunnelErr for the supervisor long-backoff.
	e.handleTunnelLogLine("ERR Failed to request quick Tunnel error=\"429 Too Many Requests\"")
	if !strings.Contains(e.tunnelErr, "429") {
		t.Fatalf("429 cause not recorded: %q", e.tunnelErr)
	}
	// Log ring must stay secret-free through all of it.
	for _, line := range logTail(30) {
		if strings.Contains(line, testHost) || strings.Contains(line, testUUID) {
			t.Fatalf("log leaked secret: %s", line)
		}
	}
}

func TestLogsAndStatusNoProtocolWords(t *testing.T) {
	in := "REALITY HY2 VLESS VMess Argo Cloudflare cloudflared tunnel sing-box simple-so hysteria2 trycloudflare connector dashboard registered registration quick edge"
	out := strings.ToLower(redact(in))
	for _, bad := range []string{"reality", "hy2", "vless", "vmess", "argo", "cloudflare", "tunnel", "sing-box", "simple-so", "hysteria", "connector", "dashboard", "registered", "registration", "quick", "edge"} {
		if strings.Contains(out, bad) {
			t.Fatalf("redact leaked protocol word %q in %q", bad, out)
		}
	}
	e := testEngine()
	e.tunnelErr = "tunnel failed permanently: cloudflare 429"
	gMu.Lock()
	g = e
	gMu.Unlock()
	defer func() { gMu.Lock(); g = nil; gMu.Unlock() }()
	raw := strings.ToLower(statusJSON())
	for _, bad := range []string{"tunnel", "cloudflare", "vless", "vmess", "reality", "node_count"} {
		if strings.Contains(raw, bad) {
			t.Fatalf("Status leaked %q: %s", bad, raw)
		}
	}
	if !strings.Contains(raw, "429") {
		t.Fatalf("Status must keep error code for diagnosis: %s", raw)
	}
}

func TestStateEncodedMigration(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	t.Setenv("UUID", "")
	legacy := filepath.Join(dir, legacyStateName)
	_ = os.WriteFile(legacy, []byte(`{"uuid":"`+testUUID+`"}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, legacyNodesName), []byte("x"), 0o600)
	st, err := loadState("www.microsoft.com")
	if err != nil || st.UUID != testUUID {
		t.Fatalf("migration load: %v %+v", err, st)
	}
	raw, err := os.ReadFile(variantPath(t, dir, "cache", "dat"))
	if err != nil {
		t.Fatalf("encoded state missing: %v", err)
	}
	if strings.Contains(string(raw), testUUID) || strings.Contains(string(raw), "private_key") {
		t.Fatalf("state file plaintext leak: %q", raw)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatal("legacy state file must be removed after migration")
	}
	if _, err := os.Stat(filepath.Join(dir, legacyNodesName)); !os.IsNotExist(err) {
		t.Fatal("legacy nodes file must be removed after migration")
	}
	// Reload from encoded form keeps identity.
	st2, err := loadState("www.microsoft.com")
	if err != nil || st2.UUID != testUUID || st2.PrivateKey != st.PrivateKey {
		t.Fatalf("encoded reload changed identity: %v", err)
	}
}

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestDetectPort(t *testing.T) {
	cases := []struct {
		env  map[string]string
		want int
	}{
		{map[string]string{}, 8443},
		{map[string]string{"PORT": "9000"}, 9000},
		// Panel allocation outranks the generic PORT.
		{map[string]string{"SERVER_PORT": "2519", "PORT": "9000"}, 2519},
		{map[string]string{"P_SERVER_PORT": "2519"}, 2519},
		// Invalid values fall through to the next candidate.
		{map[string]string{"SERVER_PORT": "99999", "PORT": "9000"}, 9000},
		{map[string]string{"SERVER_PORT": "abc", "ALLOCATION_PORT": "7777"}, 7777},
		{map[string]string{"SERVER_PORT": "0"}, 8443},
	}
	for _, c := range cases {
		if got := detectPort(envOf(c.env)); got != c.want {
			t.Fatalf("detectPort(%v) = %d, want %d", c.env, got, c.want)
		}
	}
}

func TestDetectNodeHost(t *testing.T) {
	cases := []struct {
		env        map[string]string
		want       string
		source     string
		needEgress bool
	}{
		{map[string]string{}, "", "", true},
		{map[string]string{"NODE_HOST": "198.51.100.7"}, "198.51.100.7", "manual", false},
		// Manual override beats the allocation.
		{map[string]string{"NODE_HOST": "198.51.100.7", "SERVER_IP": "203.0.113.9"}, "198.51.100.7", "manual", false},
		// Public allocation IP / FQDN hostname: no lookup needed.
		{map[string]string{"SERVER_IP": "203.0.113.9"}, "203.0.113.9", "panel", false},
		{map[string]string{"SERVER_IP": "node1.example-host.xyz"}, "node1.example-host.xyz", "panel", false},
		{map[string]string{"SERVER_IP": "https://node1.example-host.xyz:2519/x"}, "node1.example-host.xyz", "panel", false},
		// Private/loopback candidates are skipped, never placeholders.
		{map[string]string{"SERVER_IP": "172.18.0.5"}, "", "", true},
		{map[string]string{"NODE_HOST": "127.0.0.1"}, "", "", true},
		{map[string]string{"NODE_HOST": "192.168.1.9", "SERVER_IP": "203.0.113.9"}, "203.0.113.9", "panel", false},
		// A later public candidate beats an earlier private one.
		{map[string]string{"SERVER_IP": "172.18.0.5", "PUBLIC_IP": "203.0.113.9"}, "203.0.113.9", "panel", false},
		// Single-label / internal hostnames are not publishable.
		{map[string]string{"SERVER_IP": "panelhost"}, "", "", true},
		{map[string]string{"SERVER_IP": "host.local"}, "", "", true},
		// Junk values are ignored, not published.
		{map[string]string{"NODE_HOST": "not a host!", "SERVER_IP": "0.0.0.0"}, "", "", true},
	}
	for _, c := range cases {
		host, source, need := detectNodeHost(envOf(c.env))
		if host != c.want || source != c.source || need != c.needEgress {
			t.Fatalf("detectNodeHost(%v) = %q,%q,%v want %q,%q,%v", c.env, host, source, need, c.want, c.source, c.needEgress)
		}
	}
}

func TestFetchEgressIP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.55\n"))
	}))
	defer srv.Close()
	if got := testEngine().fetchEgressIP(srv.Client(), []string{srv.URL}); got != "203.0.113.55" {
		t.Fatalf("fetchEgressIP = %q", got)
	}
	// Private / junk answers are rejected.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("192.168.1.1"))
	}))
	defer bad.Close()
	if got := testEngine().fetchEgressIP(bad.Client(), []string{bad.URL}); got != "" {
		t.Fatalf("fetchEgressIP(private) = %q, want empty", got)
	}
	if eps := egressEndpoints(envOf(map[string]string{"IP_LOOKUP_ENDPOINTS": "off"})); eps != nil {
		t.Fatalf("egress off = %v, want nil", eps)
	}
}

// ===== merged from round1_test.go =====

func resetLog(t *testing.T) {
	t.Helper()
	logMu.Lock()
	logRing = nil
	logSeenAt = map[string]time.Time{}
	logMu.Unlock()
}

func countLog(substr string) int {
	n := 0
	for _, line := range logTail(100) {
		if strings.Contains(line, substr) {
			n++
		}
	}
	return n
}

// Previous-generation secret files migrate forward with identity
// and settings intact, and the old names do not linger.
func TestLegacyFileMigration(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	st1, err := loadState("example.com")
	if err != nil {
		t.Fatal(err)
	}
	raw := mustRead(t, variantPath(t, dir, "cache", "dat"))
	dir2 := t.TempDir()
	t.Setenv("STATE_DIR", dir2)
	if err := os.WriteFile(filepath.Join(dir2, legacyStateFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	st2, err := loadState("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if st2.UUID != st1.UUID || st2.PrivateKey != st1.PrivateKey || st2.SubToken != st1.SubToken {
		t.Fatal("identity must survive the file rename")
	}
	if p := variantPath(t, dir2, "cache", "dat"); p == "" {
		t.Fatalf("current state file missing after migration: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir2, legacyStateFileName)); !os.IsNotExist(err) {
		t.Fatal("legacy state file must be removed after migration")
	}

	// Saved settings and launcher values migrate the same way.
	prefsRaw := encodeBlob([]byte(`{"j":"HK","k":"saved-pass"}`))
	if err := os.WriteFile(filepath.Join(dir2, legacyPrefsFileName), prefsRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadSettingsFile(prefsFileName); got.Prefix != "HK" || got.ConsolePass != "saved-pass" {
		t.Fatalf("prefs migration lost values: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir2, legacyPrefsFileName)); !os.IsNotExist(err) {
		t.Fatal("legacy prefs file must be removed after migration")
	}
	launcherRaw := encodeBlob([]byte(`{"j":"JP"}`))
	if err := os.WriteFile(filepath.Join(dir2, legacyLauncherName), launcherRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadSettingsFile(launcherFileName); got.Prefix != "JP" {
		t.Fatalf("launcher migration lost values: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir2, legacyLauncherName)); !os.IsNotExist(err) {
		t.Fatal("legacy launcher file must be removed after migration")
	}

	// Leaderboard: encoded legacy file becomes plain JSON.
	scoresRaw, _ := json.Marshal([]scoreEntry{{Name: "ace", Score: 42, At: 1}})
	if err := os.WriteFile(filepath.Join(dir2, legacyScoresFile), encodeBlob(scoresRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	e := testEngine()
	if top := e.gameState().topScores(5); len(top) != 1 || top[0].Name != "ace" {
		t.Fatalf("legacy scores not read: %+v", top)
	}
	plain := mustRead(t, variantPath(t, dir2, "scores", "json"))
	if !strings.Contains(string(plain), "ace") {
		t.Fatal("migrated scores must be plain JSON")
	}
	if _, err := os.Stat(filepath.Join(dir2, legacyScoresFile)); !os.IsNotExist(err) {
		t.Fatal("legacy scores file must be removed after migration")
	}
}

// The ready line fires once, only when everything enabled is up.
func TestReadyLogGate(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	resetLog(t)
	e := testEngine()
	e.tunnelUp = false
	e.tunnelHost = ""
	e.publishNodes() // direct ready, remote not: silence
	if n := countLog(": ready"); n != 0 {
		t.Fatalf("ready announced before remote registration (%d lines)", n)
	}
	e.tunnelUp = true
	e.tunnelHost = testHost
	e.publishNodes()
	e.publishNodes()
	if n := countLog(": ready"); n != 1 {
		t.Fatalf("ready lines = %d, want exactly 1", n)
	}
	if _, err := os.Stat(filepath.Join(dir, legacyNodesFileName)); !os.IsNotExist(err) {
		t.Fatal("legacy owner file must not be written")
	}
}

// Alternating repeat lines are throttled too, not just
// consecutive duplicates.
func TestLogDedupAlternating(t *testing.T) {
	resetLog(t)
	logf("site: remote connection unavailable, retrying")
	logf("site: service degraded")
	logf("site: remote connection unavailable, retrying")
	logf("site: service degraded")
	if got := len(logTail(10)); got != 2 {
		t.Fatalf("log lines = %d, want 2 after dedup: %v", got, logTail(10))
	}
}

func TestFaviconAndRobots(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	h := testEngine().handler()
	req := httptest.NewRequest(http.MethodGet, "/favicon.ico", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.Bytes()
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/x-icon" ||
		len(body) < 22 || body[2] != 1 || body[4] != 1 {
		t.Fatalf("favicon -> %d %q %d bytes", rec.Code, rec.Header().Get("Content-Type"), len(body))
	}
	req = httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "User-agent: *") ||
		strings.Contains(rec.Body.String(), "zhk") {
		t.Fatalf("robots -> %d %q", rec.Code, rec.Body.String())
	}
}

// HTTP/1.1 without Host gets the site-styled 400 and a close;
// with Host the request head is replayed untouched.
func TestMissingHostStyled400(t *testing.T) {
	client, server := net.Pipe()
	peek := &hostPeekConn{Conn: server}
	respCh := make(chan []byte, 1)
	go func() {
		_, _ = io.WriteString(client, "GET / HTTP/1.1\r\nAccept: */*\r\n\r\n")
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, _ := io.ReadAll(client)
		respCh <- resp
	}()
	buf := make([]byte, 64)
	if _, err := peek.Read(buf); err != io.EOF {
		t.Fatalf("peek read err = %v, want EOF after styled 400", err)
	}
	_ = server.Close()
	resp := <-respCh
	if !strings.Contains(string(resp), "400 Bad Request") ||
		!strings.Contains(string(resp), "Date: ") ||
		!strings.Contains(string(resp), "Connection: close") {
		t.Fatalf("missing-host response not site styled: %q", resp)
	}
	_ = client.Close()
	_ = server.Close()

	client, server = net.Pipe()
	peek = &hostPeekConn{Conn: server}
	want := "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
	go func() { _, _ = io.WriteString(client, want) }()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(peek, got); err != nil || string(got) != want {
		t.Fatalf("host-present replay = %q err %v", got, err)
	}
	_ = client.Close()
	_ = server.Close()
}

// ===== merged from round2_test.go =====

// Build number is one value in three places: version.txt (the
// source build.sh stamps into the engine and CI writes into the
// manifest), the engine default, and the launcher copy the
// downgrade guard compares against.
func TestBuildVersionInSync(t *testing.T) {
	raw, err := os.ReadFile("version.txt")
	if err != nil {
		t.Fatal(err)
	}
	v := strings.TrimSpace(string(raw))
	if v == "" || strings.Trim(v, "0123456789") != "" {
		t.Fatalf("version.txt must be digits only, got %q", v)
	}
	if buildVersion != v {
		t.Fatalf("engine buildVersion %q != version.txt %q", buildVersion, v)
	}
	app, err := os.ReadFile("launcher/app.py")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(app), "_BUILD_VERSION = "+v) {
		t.Fatalf("app.py _BUILD_VERSION must equal version.txt %q", v)
	}
}

// healthz ok means serving, same as the public face: a degraded
// remote link must not flip it, and the uptime field name matches
// /api/status (uptime_s everywhere).
func TestHealthzOKSemantics(t *testing.T) {
	e := testEngine()
	e.health = "degraded"
	e.startedAt = time.Now().Add(-time.Minute)
	req := httptest.NewRequest("GET", "/healthz", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	e.originHandler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("healthz -> %d", rec.Code)
	}
	var hz map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &hz); err != nil {
		t.Fatal(err)
	}
	if len(hz) != 2 || hz["ok"] != true {
		t.Fatalf("healthz must be {ok:true, uptime_s:N}: %s", rec.Body)
	}
	if up, ok := hz["uptime_s"].(float64); !ok || up < 55 || up > 65 {
		t.Fatalf("healthz uptime_s wrong: %s", rec.Body)
	}
}

// Join answers the lobby state only; admission bookkeeping
// (counted) is not part of the public response.
func TestJoinResponseHasNoCounted(t *testing.T) {
	e := testEngine()
	rec := gameReq(e.handler(), "POST", "/api/join", `{"room":"arena-1"}`, nil, "198.51.100.9:1")
	if rec.Code != 200 {
		t.Fatalf("join -> %d %s", rec.Code, rec.Body)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if _, leaked := payload["counted"]; leaked {
		t.Fatalf("join response leaks counted: %s", rec.Body)
	}
	if payload["ok"] != true || payload["room"] != "arena-1" {
		t.Fatalf("join payload wrong: %s", rec.Body)
	}
}

// OPTIONS * (asterisk-form) gets the site's own 404 face, with or
// without a Host header, never a stock 400/200.
func TestOptionsAsteriskSameFace404(t *testing.T) {
	e := testEngine()
	h := e.handler()
	want := gameReq(h, "GET", "/definitely-not-here", "", nil, "").Body.String()
	req := httptest.NewRequest("OPTIONS", "http://example.com/", nil)
	req.RequestURI = "*"
	req.URL.Path = "*"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 404 || rec.Body.String() != want {
		t.Fatalf("OPTIONS * -> %d %q, want identical 404", rec.Code, rec.Body)
	}
	if missingHost([]byte("OPTIONS * HTTP/1.1\r\n\r\n")) {
		t.Fatal("OPTIONS * without Host must reach the handler, not the 400 page")
	}
	rw, ok := rewriteAsterisk([]byte("OPTIONS * HTTP/1.1\r\n\r\n"))
	if !ok || !strings.HasPrefix(string(rw), "OPTIONS / HTTP/1.1\r\nHost: localhost\r\n") {
		t.Fatalf("OPTIONS * no-Host rewrite wrong: %q", rw)
	}
	rw, ok = rewriteAsterisk([]byte("OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	if !ok || string(rw) != "OPTIONS / HTTP/1.1\r\nHost: example.com\r\n\r\n" {
		t.Fatalf("OPTIONS * with-Host rewrite wrong: %q", rw)
	}
	rw, ok = rewriteAsterisk([]byte("OPTIONS * HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\na\nb"))
	if !ok || !strings.HasSuffix(string(rw), "\r\n\r\na\nb") {
		t.Fatalf("rewrite must preserve body verbatim: %q", rw)
	}
	if _, ok := rewriteAsterisk([]byte("GET / HTTP/1.1\r\n\r\n")); ok {
		t.Fatal("plain GET is not asterisk-form")
	}
	if !missingHost([]byte("GET / HTTP/1.1\r\n\r\n")) {
		t.Fatal("plain missing-Host request must still be caught")
	}
}

// Assets carry an ETag and honour If-None-Match with a bare 304.
func TestAssetETag(t *testing.T) {
	e := testEngine()
	h := e.handler()
	rec := gameReq(h, "GET", "/assets/arena.css", "", nil, "")
	if rec.Code != 200 {
		t.Fatalf("asset -> %d", rec.Code)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" || !strings.HasPrefix(etag, `"`) {
		t.Fatalf("asset ETag missing/malformed: %q", etag)
	}
	if rec.Header().Get("Content-Length") == "" {
		t.Fatal("asset must carry Content-Length")
	}
	for _, inm := range []string{etag, "W/" + etag, `"other", ` + etag, "*"} {
		req := httptest.NewRequest("GET", "/assets/arena.css", nil)
		req.Header.Set("If-None-Match", inm)
		r2 := httptest.NewRecorder()
		h.ServeHTTP(r2, req)
		if r2.Code != http.StatusNotModified || r2.Body.Len() != 0 {
			t.Fatalf("If-None-Match %s -> %d body %dB, want bare 304", inm, r2.Code, r2.Body.Len())
		}
		if r2.Header().Get("ETag") != etag {
			t.Fatal("304 must repeat the ETag")
		}
	}
	req := httptest.NewRequest("GET", "/assets/arena.css", nil)
	req.Header.Set("If-None-Match", `"stale"`)
	r3 := httptest.NewRecorder()
	h.ServeHTTP(r3, req)
	if r3.Code != 200 || r3.Body.Len() == 0 {
		t.Fatalf("stale ETag -> %d, want full 200", r3.Code)
	}
}

// ===== merged from round3_test.go =====

// Round 3: /healthz must not be a differential oracle. On the
// main port it is the plain 404 for every method, caller and
// tunnel-header combination, byte-identical to an unknown path.
// Only a direct loopback GET/HEAD on the origin port (watchdog)
// gets the health reply; every other origin arrival (tunnel
// headers, non-loopback, other methods) joins the same 404.
func TestHealthzNoDifferential(t *testing.T) {
	e := testEngine()
	front, origin := e.handler(), e.originHandler()

	serve := func(h http.Handler, method, path, remote string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.RemoteAddr = remote
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	same404 := func(rec, want *httptest.ResponseRecorder, what string) {
		t.Helper()
		if rec.Code != 404 || rec.Body.String() != want.Body.String() ||
			rec.Header().Get("Content-Type") != want.Header().Get("Content-Type") ||
			rec.Header().Get("X-Content-Type-Options") != want.Header().Get("X-Content-Type-Options") {
			t.Fatalf("%s -> %d %q, want byte-identical 404 %q",
				what, rec.Code, rec.Body.String(), want.Body.String())
		}
	}

	cfSets := []map[string]string{
		nil,
		{"Cf-Ray": "abc123"},
		{"Cf-Connecting-Ip": "203.0.113.9"},
		{"Cf-Ray": "abc123", "Cf-Connecting-Ip": "203.0.113.9", "Cf-Visitor": `{"scheme":"https"}`},
	}
	methods := []string{"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"}
	remotes := []string{"127.0.0.1:12345", "[::1]:12345", "198.51.100.9:12345"}

	// Main port: always the unknown-path 404, headers or not.
	for _, m := range methods {
		want := serve(front, m, "/definitely-not-here", remotes[0], nil)
		for _, remote := range remotes {
			for _, hdr := range cfSets {
				same404(serve(front, m, "/healthz", remote, hdr), want,
					"front "+m+" /healthz from "+remote)
			}
		}
	}
	// Origin: tunnel arrivals, non-loopback callers and non-GET/HEAD
	// methods are the same 404.
	for _, m := range methods {
		want := serve(origin, m, "/definitely-not-here", remotes[0], nil)
		for _, hdr := range cfSets[1:] {
			same404(serve(origin, m, "/healthz", remotes[0], hdr), want,
				"origin "+m+" /healthz via tunnel")
		}
		same404(serve(origin, m, "/healthz", "198.51.100.9:12345", nil), want,
			"origin "+m+" /healthz non-loopback")
		if m != "GET" && m != "HEAD" {
			same404(serve(origin, m, "/healthz", remotes[0], nil), want,
				"origin "+m+" /healthz loopback")
		}
	}
	// Origin loopback GET/HEAD: the watchdog reply, nothing else.
	for _, remote := range remotes[:2] {
		rec := serve(origin, "GET", "/healthz", remote, nil)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok":true`) {
			t.Fatalf("origin GET /healthz from %s -> %d %q", remote, rec.Code, rec.Body.String())
		}
		head := serve(origin, "HEAD", "/healthz", remote, nil)
		if head.Code != 200 ||
			head.Header().Get("Content-Length") != rec.Header().Get("Content-Length") ||
			head.Header().Get("Content-Type") != rec.Header().Get("Content-Type") {
			t.Fatalf("origin HEAD /healthz from %s -> %d CL=%q, want GET parity",
				remote, head.Code, head.Header().Get("Content-Length"))
		}
	}
}

// Round 3: a 1x1 image previews in every advertised format. The
// classic 1x1 transparent GIF used to die as "unsupported image"
// because no GIF decoder was registered.
func TestPreviewOneByOne(t *testing.T) {
	e := testEngine()
	img := image.NewRGBA(image.Rect(0, 0, 1, 1))
	img.Set(0, 0, color.RGBA{200, 40, 60, 255})
	encoders := map[string]func(*bytes.Buffer) error{
		"jpeg": func(b *bytes.Buffer) error { return jpeg.Encode(b, img, nil) },
		"png":  func(b *bytes.Buffer) error { return png.Encode(b, img) },
		"gif":  func(b *bytes.Buffer) error { return gif.Encode(b, img, nil) },
	}
	for name, encode := range encoders {
		var raw bytes.Buffer
		if err := encode(&raw); err != nil {
			t.Fatalf("%s encode: %v", name, err)
		}
		var form bytes.Buffer
		mw := multipart.NewWriter(&form)
		fw, _ := mw.CreateFormFile("image", "pixel."+name)
		_, _ = fw.Write(raw.Bytes())
		_ = mw.Close()
		req := httptest.NewRequest("POST", "/preview", &form)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		rec := httptest.NewRecorder()
		e.handler().ServeHTTP(rec, req)
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/jpeg" {
			t.Fatalf("1x1 %s preview -> %d %q", name, rec.Code, rec.Body.String())
		}
		out, err := jpeg.Decode(rec.Body)
		if err != nil || out.Bounds().Dx() != 1 || out.Bounds().Dy() != 1 {
			t.Fatalf("1x1 %s thumb wrong: %v %v", name, err, out.Bounds())
		}
	}
}

// ===== merged from round5_helpers_test.go =====

// variantPath locates the single base-<6hex>.ext file in dir.
func variantPath(t *testing.T, dir, base, ext string) string {
	t.Helper()
	matches, _ := filepath.Glob(filepath.Join(dir, base+"-*."+ext))
	var out []string
	for _, m := range matches {
		if !strings.Contains(m, ".bad-") {
			out = append(out, m)
		}
	}
	if len(out) != 1 {
		t.Fatalf("want exactly one %s-*.%s in %s, got %v", base, ext, dir, out)
	}
	return out[0]
}

// badVariantFiles lists .bad backups of variant files in dir.
func badVariantFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	var out []string
	for _, en := range entries {
		if strings.Contains(en.Name(), ".bad-") {
			out = append(out, filepath.Join(dir, en.Name()))
		}
	}
	return out
}

// ===== merged from round5a_test.go =====

// Round 5A (cat-and-mouse): per-deployment surface variants for
// the error pages, front-door 400, on-disk file names, log
// prefix and egress probing. Same deployment: byte-stable, no
// differential. Different deployments: no shared face.

func round5aEngine(salt string) *engine {
	e := testEngine()
	e.st.VariantSalt = salt
	return e
}

// restoreSiteLogPrefix puts the global log prefix back to the
// neutral default so other tests see a stable prefix.
func restoreSiteLogPrefix(t *testing.T) {
	t.Helper()
	logPrefixMu.Lock()
	logPrefix = "site"
	logPrefixMu.Unlock()
}

func TestRound5A404VariantPerDeployment(t *testing.T) {
	pages := map[string]bool{}
	for i := 0; i < 12; i++ {
		e := round5aEngine(fmt.Sprintf("salt-%d-0123456789abcdef0123", i))
		page := e.notFoundPage(true)
		// Same deployment: identical bytes every render.
		if page != e.notFoundPage(true) {
			t.Fatal("404 page not stable within a deployment")
		}
		// No static form element: the login form is script-built.
		if strings.Contains(page, "<form") {
			t.Fatalf("404 page carries a static form element: %.200q", page)
		}
		for _, want := range []string{
			`createElement("form")`, `createElement("input")`,
			`.name="password"`, `.type="password"`, `+"/login"`,
			"getElementById",
		} {
			if !strings.Contains(page, want) {
				t.Fatalf("404 page missing login script piece %q", want)
			}
		}
		if strings.Contains(strings.ToLower(page), "driftline") {
			t.Fatal("404 page carries the brand name")
		}
		pages[page] = true
	}
	if len(pages) < 4 {
		t.Fatalf("404 pages barely vary across deployments: %d distinct of 12", len(pages))
	}
	// Handler level: every dead end in one deployment is the
	// same bytes, and the door is one of them.
	e := round5aEngine("handler-salt-0123456789abcdef")
	h := e.handler()
	get := func(path string) string {
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = "198.51.100.1:1000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 404 {
			t.Fatalf("GET %s -> %d, want 404", path, rec.Code)
		}
		return rec.Body.String()
	}
	want := get("/definitely-not-here")
	if want != e.notFoundPage(false) {
		t.Fatal("handler 404 differs from plain 404 page")
	}
	if strings.Contains(want, "password") {
		t.Fatal("plain 404 carries the login door")
	}
	for _, path := range []string{"/also-not-here", e.wsPath(0)} {
		if got := get(path); got != want {
			t.Fatalf("GET %s body differs from plain 404", path)
		}
	}
	if got := get(consoleBase); got != e.notFoundPage(true) {
		t.Fatal("console-base 404 is not the door page")
	}
}

func TestRound5A400DateAndVariant(t *testing.T) {
	pages := map[string]bool{}
	for i := 0; i < 12; i++ {
		e := round5aEngine(fmt.Sprintf("salt-%d-0123456789abcdef0123", i))
		resp := e.badRequestResponse()
		head, body, ok := strings.Cut(resp, "\r\n\r\n")
		if !ok {
			t.Fatalf("400 response has no header terminator: %q", resp)
		}
		lines := strings.Split(head, "\r\n")
		if lines[0] != "HTTP/1.1 400 Bad Request" {
			t.Fatalf("400 status line %q", lines[0])
		}
		hdr := map[string]string{}
		for _, line := range lines[1:] {
			k, v, _ := strings.Cut(line, ": ")
			hdr[k] = v
		}
		// Date present and parseable, like an ordinary server.
		if _, err := http.ParseTime(hdr["Date"]); err != nil {
			t.Fatalf("400 Date header %q unparseable: %v", hdr["Date"], err)
		}
		if hdr["Cache-Control"] != "no-store" ||
			hdr["Content-Type"] != "text/html; charset=utf-8" ||
			hdr["X-Content-Type-Options"] != "nosniff" ||
			hdr["Connection"] != "close" {
			t.Fatalf("400 header set drifted: %v", hdr)
		}
		// 2026121917: the raw 400 wears the site 404's header
		// face, order included, so the two error paths cannot
		// be told apart as different implementations.
		wantOrder := []string{"Cache-Control", "Content-Length",
			"Content-Type", "X-Content-Type-Options", "Date",
			"Connection"}
		if len(lines)-1 != len(wantOrder) {
			t.Fatalf("400 header count %d, want %d: %v", len(lines)-1, len(wantOrder), lines)
		}
		for i, name := range wantOrder {
			if got, _, _ := strings.Cut(lines[i+1], ":"); got != name {
				t.Fatalf("400 header %d = %q, want %q (404 face order): %v", i, got, name, lines)
			}
		}
		if n, err := strconv.Atoi(hdr["Content-Length"]); err != nil || n != len(body) {
			t.Fatalf("400 Content-Length %q vs body %d bytes", hdr["Content-Length"], len(body))
		}
		if strings.Contains(strings.ToLower(body), "driftline") {
			t.Fatal("400 page carries the brand name")
		}
		pages[body] = true
	}
	if len(pages) < 4 {
		t.Fatalf("400 pages barely vary across deployments: %d distinct of 12", len(pages))
	}

	// Wire level: garbage at the front door gets the dated 400.
	t.Setenv("STATE_DIR", t.TempDir())
	e := round5aEngine("front-salt-0123456789abcdef00")
	e.port = freePort()
	if err := e.startFront(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		e.mu.Lock()
		fln := e.frontLn
		e.mu.Unlock()
		if fln != nil {
			_ = fln.Close()
		}
	}()
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(e.port)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := io.WriteString(c, "\x00\x01\x02garbage\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	raw, _ := io.ReadAll(c)
	resp := string(raw)
	if !strings.Contains(resp, "400 Bad Request") || !strings.Contains(resp, "\r\nDate: ") {
		t.Fatalf("front-door garbage response lacks dated 400: %.300q", resp)
	}
	if !strings.Contains(resp, e.badRequestPage()) {
		t.Fatalf("front-door 400 body is not this deployment's variant: %.300q", resp)
	}
}

func TestRound5AStateSuffixMigration(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	t.Setenv("UUID", "")
	defer restoreSiteLogPrefix(t)
	// Identity under the previous fixed name, salt already minted.
	st := &state{
		UUID: testUUID, ShortID: "abcd1234",
		SubToken:    testToken,
		WSPaths:     [3]string{"/ws-aaaa1111", "/ws-bbbb2222", "/ws-cccc3333"},
		VariantSalt: "0123456789abcdef0123456789abcdef",
	}
	fillValidIdentity(t, st)
	raw, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(dir, stateFileName), encodeBlob(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadState("www.microsoft.com")
	if err != nil || got.UUID != testUUID || got.PrivateKey != st.PrivateKey {
		t.Fatalf("migration load = %+v, %v", got, err)
	}
	want := variantFilePath("cache", "dat", (&engine{st: got}).fileSuffixFor("cache"))
	if _, err := os.Stat(want); err != nil {
		t.Fatalf("suffixed state file missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, stateFileName)); !os.IsNotExist(err) {
		t.Fatal("previous fixed-name state file left behind")
	}
	// Reload: same file, identity stable, zero churn.
	before, _ := os.ReadFile(want)
	got2, err := loadState("www.microsoft.com")
	if err != nil || got2.UUID != testUUID || got2.VariantSalt != got.VariantSalt {
		t.Fatalf("reload changed identity: %+v, %v", got2, err)
	}
	after, _ := os.ReadFile(want)
	if string(before) != string(after) {
		t.Fatal("healthy reload churned the state file")
	}
	// Fresh install lands directly on a suffixed name.
	dir2 := t.TempDir()
	t.Setenv("STATE_DIR", dir2)
	fresh, err := loadState("www.microsoft.com")
	if err != nil || fresh.UUID == "" {
		t.Fatalf("fresh load = %+v, %v", fresh, err)
	}
	files := listVariantFiles("cache", "dat")
	if len(files) != 1 || filepath.Base(files[0]) != filepath.Base(fresh.stateFilePath()) {
		t.Fatalf("fresh state files = %v", files)
	}
	if _, err := os.Stat(filepath.Join(dir2, stateFileName)); !os.IsNotExist(err) {
		t.Fatal("fresh install wrote the previous fixed name")
	}
}

func TestRound5ADamagedVariantStatePreserved(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	t.Setenv("UUID", "")
	defer restoreSiteLogPrefix(t)
	damaged := filepath.Join(dir, "cache-abcdef.dat")
	if err := os.WriteFile(damaged, []byte("not a blob at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadState("www.microsoft.com")
	if err != nil || got.UUID == "" {
		t.Fatalf("load after damage = %+v, %v", got, err)
	}
	entries, _ := os.ReadDir(dir)
	var bad, live int
	for _, en := range entries {
		if strings.HasPrefix(en.Name(), "cache-abcdef.dat.bad-") {
			bad++
		}
		if strings.HasPrefix(en.Name(), "cache-") && strings.HasSuffix(en.Name(), ".dat") {
			live++
		}
	}
	if bad != 1 {
		t.Fatalf("damaged variant file not preserved as .bad: %v", entries)
	}
	if live != 1 {
		t.Fatalf("expected exactly one live suffixed state file, got %d", live)
	}
}

func TestRound5ANotesSuffixAndCleanup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	e := round5aEngine("notes-salt-0123456789abcdef000")
	// Stale previous-generation notes must not linger.
	if err := os.WriteFile(filepath.Join(dir, nodesFileName), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes-000000.dat"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.publishNodes()
	if _, err := os.Stat(e.notesPath()); err != nil {
		t.Fatalf("suffixed notes file missing: %v", err)
	}
	if !strings.HasPrefix(e.notesFileName(), "notes-") || !strings.HasSuffix(e.notesFileName(), ".dat") {
		t.Fatalf("notes file name %q not suffixed", e.notesFileName())
	}
	for _, stale := range []string{nodesFileName, "notes-000000.dat"} {
		if _, err := os.Stat(filepath.Join(dir, stale)); !os.IsNotExist(err) {
			t.Fatalf("stale notes file %s left behind", stale)
		}
	}
}

func TestRound5ALogPrefixVariant(t *testing.T) {
	defer restoreSiteLogPrefix(t)
	// Prefix is seeded like the launcher's (dir + library size),
	// so it is stable across salts and both components agree.
	setLogVariant("any-salt")
	prefix := currentLogPrefix()
	pool := map[string]bool{"site": true, "web": true, "home": true, "portal": true, "www": true, "host": true}
	if !pool[prefix] {
		t.Fatalf("log prefix %q not in pool", prefix)
	}
	setLogVariant("other-salt")
	if currentLogPrefix() != prefix {
		t.Fatal("log prefix changed with salt; launcher would disagree")
	}
	uniq := fmt.Sprintf("round5a-%d", time.Now().UnixNano())
	logf("site: %s", uniq)
	if !logRingHas(prefix + ": " + uniq) {
		t.Fatalf("log line missing variant prefix %q", prefix)
	}
	t.Setenv("SIMPLE_DEBUG", "1")
	uniq2 := fmt.Sprintf("round5a-debug-%d", time.Now().UnixNano())
	debugf("%s", uniq2)
	if !logRingHas("debug: " + uniq2) {
		t.Fatal("debug line lost its prefix")
	}
}

func TestRound5AManualHostSkipsEgress(t *testing.T) {
	// A confirmed manual (or panel) host means no egress lookup
	// is launched at startup: needEgress stays false.
	for _, env := range []map[string]string{
		{"NODE_HOST": "198.51.100.7"},
		{"SERVER_IP": "203.0.113.9"},
	} {
		if _, _, need := detectNodeHost(envOf(env)); need {
			t.Fatalf("detectNodeHost(%v) needEgress=true with confirmed host", env)
		}
	}
	if _, _, need := detectNodeHost(envOf(map[string]string{})); !need {
		t.Fatal("detectNodeHost(empty) needEgress=false, want true")
	}
	// And a probe that finds a manual host already in place
	// stops without touching it, even with endpoints configured.
	t.Setenv("STATE_DIR", t.TempDir())
	t.Setenv("IP_LOOKUP_ENDPOINTS", "https://example.invalid/ip")
	e := round5aEngine("manual-salt-0123456789abcdef0")
	e.nodeHost, e.hostSource = "198.51.100.7", "manual"
	e.resolveEgress(0)
	if e.nodeHost != "198.51.100.7" || e.hostSource != "manual" {
		t.Fatalf("manual host overwritten: %q %q", e.nodeHost, e.hostSource)
	}
}

func TestRound5AEgressCacheOrderAndUA(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	oldUnit, oldRecheck := egressDelayUnit, egressRecheck
	egressDelayUnit, egressRecheck = 0, 0
	defer func() { egressDelayUnit, egressRecheck = oldUnit, oldRecheck }()

	// Endpoint order is a per-deployment permutation.
	eps := []string{"https://a.example", "https://b.example", "https://c.example", "https://d.example"}
	orders := map[string]bool{}
	for i := 0; i < 12; i++ {
		e := round5aEngine(fmt.Sprintf("salt-%d-0123456789abcdef0123", i))
		got := e.egressOrder(eps)
		if len(got) != len(eps) {
			t.Fatalf("egressOrder dropped endpoints: %v", got)
		}
		seen := map[string]bool{}
		for _, ep := range got {
			seen[ep] = true
		}
		if len(seen) != len(eps) {
			t.Fatalf("egressOrder not a permutation: %v", got)
		}
		orders[strings.Join(got, ",")] = true
		// Startup jitter stays inside 0-4 units (ready fast).
		if d := e.variantInt("egress-delay", 5); d < 0 || d > 4 {
			t.Fatalf("egress delay pick %d out of range", d)
		}
	}
	if len(orders) < 3 {
		t.Fatalf("egress endpoint order barely varies: %d distinct of 12", len(orders))
	}

	// Fresh cache is adopted, then the background recheck lands
	// and refreshes the persisted cache; the probe presents the
	// neutral outbound UA, never a browser costume.
	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		_, _ = w.Write([]byte("203.0.113.99\n"))
	}))
	defer srv.Close()
	t.Setenv("IP_LOOKUP_ENDPOINTS", srv.URL)
	e := round5aEngine("egress-salt-0123456789abcdef00")
	e.nodeHost, e.hostSource, e.tunnelUp = "", "", false
	off := false
	e.saved.TunnelEnable = &off
	e.st.EgressCache, e.st.EgressAt = "203.0.113.10", time.Now().Unix()
	if ip, fresh := e.cachedEgress(); !fresh || ip != "203.0.113.10" {
		t.Fatalf("cachedEgress = %q, %v", ip, fresh)
	}
	e.resolveEgress(0)
	if e.nodeHost != "203.0.113.99" || e.hostSource != "egress" {
		t.Fatalf("egress recheck did not land: %q %q", e.nodeHost, e.hostSource)
	}
	if gotUA != e.outboundUA() || strings.Contains(gotUA, "Mozilla") {
		t.Fatalf("egress probe UA = %q, want %q", gotUA, e.outboundUA())
	}
	if e.st.EgressCache != "203.0.113.99" || e.st.EgressAt == 0 {
		t.Fatalf("egress cache not refreshed in state: %+v", e.st)
	}
	raw, err := os.ReadFile(e.st.stateFilePath())
	if err != nil {
		t.Fatalf("persisted state missing: %v", err)
	}
	plain, err := decodeBlob(raw)
	if err != nil {
		t.Fatal(err)
	}
	var back state
	if err := json.Unmarshal(plain, &back); err != nil || back.EgressCache != "203.0.113.99" {
		t.Fatalf("persisted egress cache = %+v, %v", back, err)
	}
	// A stale cache is not reused.
	e.st.EgressAt = time.Now().Add(-25 * time.Hour).Unix()
	if _, fresh := e.cachedEgress(); fresh {
		t.Fatal("stale egress cache reported fresh")
	}
}

// ===== merged from round5b_test.go =====

// Round 5 (mouse, group B): per-deployment surface variants for
// the game site -- neutral status fields, room display names,
// localStorage prefix injection, face-separated asset tags,
// hash-seeded favicon, legacy-cookie gating, suffixed scores
// file.

func saltedEngine(salt string) *engine {
	e := testEngine()
	e.st.VariantSalt = salt
	return e
}

func TestRound5BStatusNeutralAndRoomNames(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	games := map[string]bool{}
	versions := map[string]bool{}
	schemes := map[string]bool{}
	for i := 0; i < 24; i++ {
		e := saltedEngine(fmt.Sprintf("round5b-salt-%d", i))
		payload := e.statusPayload()
		game, _ := payload["game"].(string)
		if game == "" || strings.Contains(strings.ToLower(game), "drift") {
			t.Fatalf("status game field = %q, want neutral variant", game)
		}
		games[game] = true
		version, _ := payload["version"].(string)
		if len(version) != 3 || !strings.HasPrefix(version, "1.") {
			t.Fatalf("status version = %q, want 1.x pool value", version)
		}
		versions[version] = true
		rooms, _ := payload["rooms"].([]roomJSON)
		if len(rooms) != 3 {
			t.Fatalf("rooms = %+v", rooms)
		}
		wantIDs := []string{"arena-1", "arena-2", "arena-3"}
		wantCaps := []int{16, 8, 8}
		seen := map[string]bool{}
		var names []string
		for j, rm := range rooms {
			if rm.ID != wantIDs[j] || rm.Capacity != wantCaps[j] {
				t.Fatalf("room %d = %+v, want id %s cap %d", j, rm, wantIDs[j], wantCaps[j])
			}
			if rm.Name == "" || rm.Name == rm.ID || seen[rm.Name] {
				t.Fatalf("room display name = %q (id %q)", rm.Name, rm.ID)
			}
			seen[rm.Name] = true
			names = append(names, rm.Name)
		}
		schemes[strings.Join(names, "/")] = true
	}
	if len(schemes) < 3 || len(games) < 2 || len(versions) < 2 {
		t.Fatalf("variants too uniform: schemes=%d games=%d versions=%d",
			len(schemes), len(games), len(versions))
	}
	// Raw JSON: no branded game value, no internal id as name.
	e := saltedEngine("round5b-status")
	rec := gameReq(e.handler(), "GET", "/api/status", "", nil, "")
	body := rec.Body.String()
	if strings.Contains(body, `"game":"driftline"`) ||
		strings.Contains(body, `"name":"arena-`) ||
		!strings.Contains(body, `"id":"arena-1"`) {
		t.Fatalf("status body leaks branded/internal names: %s", body)
	}
	// Join protocol compatibility: internal id still joins, and
	// the display name is what status shows.
	rec = gameReq(e.handler(), "POST", "/api/join", `{"room":"arena-2"}`, nil, "198.51.100.9:1")
	if rec.Code != 200 {
		t.Fatalf("join by id -> %d %s", rec.Code, rec.Body)
	}
	var joined map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &joined); err != nil || joined["room"] != "arena-2" {
		t.Fatalf("join payload = %v %v", joined, err)
	}
	st := statusOf(t, e.handler(), gameCookieOf(rec))
	rooms := st["rooms"].([]any)
	second := rooms[1].(map[string]any)
	if second["id"] != "arena-2" || second["players"] != float64(1) ||
		second["name"] == "arena-2" {
		t.Fatalf("status room after join = %v", second)
	}
	// Frontend joins by id and displays name.
	if !strings.Contains(arenaJS, "joinRoom(rm.id||rm.name)") ||
		!strings.Contains(arenaJS, "label.textContent=rm.name") {
		t.Fatal("renderLobby must join by rm.id and display rm.name")
	}
}

func TestRound5BLocalStoragePrefixInjected(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	if strings.Contains(arenaJS, "driftline-") {
		t.Fatal("arenaJS still carries branded localStorage keys")
	}
	prefixes := map[string]bool{}
	for i := 0; i < 16; i++ {
		e := saltedEngine(fmt.Sprintf("round5b-ls-%d", i))
		prefixes[e.lsPrefix()] = true
		if strings.Contains(e.lsPrefix(), "drift") {
			t.Fatalf("ls prefix = %q", e.lsPrefix())
		}
	}
	if len(prefixes) < 8 {
		t.Fatalf("ls prefixes too uniform: %d/16", len(prefixes))
	}
	e := saltedEngine("round5b-ls-serve")
	rec := httptest.NewRecorder()
	e.serveAsset(rec, httptest.NewRequest("GET", "/assets/arena.js", nil),
		"text/javascript; charset=utf-8", arenaJS)
	body := rec.Body.String()
	if strings.Contains(body, "__LS_PREFIX__") ||
		!strings.Contains(body, `var LSP="`+e.lsPrefix()+`"`) {
		t.Fatal("served arena.js must carry the injected ls prefix")
	}
	// Legacy keys are read once and migrated, assembled at
	// runtime rather than shipped as branded literals.
	if !strings.Contains(body, `LSO="drift"+"line-"`) ||
		!strings.Contains(body, "localStorage.getItem(LSO+k)") ||
		!strings.Contains(body, "localStorage.setItem(LSP+k,v)") {
		t.Fatal("served arena.js missing legacy-key migration")
	}
	for _, key := range []string{"best", "name", "style", "ship"} {
		if !strings.Contains(body, `lsGet("`+key+`")`) ||
			!strings.Contains(body, `lsSet("`+key+`"`) {
			t.Fatalf("localStorage key %q not routed through helpers", key)
		}
	}
	// ETag is over the rendered (prefix-injected) body.
	if got, want := rec.Header().Get("ETag"), `"`+e.assetTag(arenaJS)+`"`; got != want {
		t.Fatalf("arena.js ETag = %s, want %s", got, want)
	}
}

func TestRound5BAssetTagFaceAndIdentityFree(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	e := saltedEngine("round5b-etag")
	direct := e.assetTagFace("direct", arenaCSS)
	origin := e.assetTagFace("origin", arenaCSS)
	if direct == origin {
		t.Fatal("asset tags identical across faces")
	}
	if e.assetTag(arenaCSS) != direct {
		t.Fatal("assetTag must be the direct-face tag")
	}
	// Identity secrets no longer feed the tag.
	e2 := saltedEngine("round5b-etag")
	e2.st.UUID = "99999999-8888-4777-8666-555555555555"
	e2.st.SubToken = "ffffffffffffffffffffffffffffffff"
	if e2.assetTag(arenaCSS) != direct || string(e2.faviconICO()) != string(e.faviconICO()) {
		t.Fatal("asset tag / favicon still derive from identity secrets")
	}
	// The variant salt does.
	if saltedEngine("round5b-etag-other").assetTag(arenaCSS) == direct {
		t.Fatal("asset tag ignores the variant salt")
	}
	// Served ETags and page ?v= follow the request face.
	etagOf := func(originFace bool, serve func(http.ResponseWriter, *http.Request)) string {
		req := httptest.NewRequest("GET", "/", nil)
		if originFace {
			req = withFace(req, true)
		}
		rec := httptest.NewRecorder()
		serve(rec, req)
		return rec.Header().Get("ETag")
	}
	serveCSS := func(w http.ResponseWriter, r *http.Request) {
		e.serveAsset(w, r, "text/css; charset=utf-8", arenaCSS)
	}
	if etagOf(false, serveCSS) == etagOf(true, serveCSS) {
		t.Fatal("served asset ETag identical across faces")
	}
	if etagOf(false, e.serveFavicon) == etagOf(true, e.serveFavicon) {
		t.Fatal("favicon ETag identical across faces")
	}
	if !strings.Contains(e.gameHead("direct", "t"), "/assets/arena.css?v="+direct) ||
		!strings.Contains(e.gameHead("origin", "t"), "/assets/arena.css?v="+origin) {
		t.Fatal("gameHead ?v= must follow the face")
	}
	// Home markup on the direct face matches assetTag, and the
	// theme-color comes from the variant pool.
	home := gameReq(e.handler(), "GET", "/", "", nil, "198.51.100.1:1").Body.String()
	if !strings.Contains(home, "/assets/arena.js?v="+e.assetTag(arenaJS)) ||
		!strings.Contains(home, "/assets/arena.css?v="+e.assetTag(arenaCSS)) ||
		!strings.Contains(home, `<meta name="theme-color" content="`+e.themeColor()+`">`) {
		t.Fatal("home shell asset tags / theme-color mismatch")
	}
}

func TestRound5BFaviconPerDeployment(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 16; i++ {
		ico := saltedEngine(fmt.Sprintf("round5b-favicon-%d", i)).faviconICO()
		if len(ico) < 22 || ico[0] != 0 || ico[1] != 0 || ico[2] != 1 || ico[3] != 0 {
			t.Fatalf("favicon not an ICO: %d bytes", len(ico))
		}
		seen[string(ico)] = true
	}
	if len(seen) < 10 {
		t.Fatalf("favicon variants = %d/16, want >= 10", len(seen))
	}
	// Stable within a deployment.
	e := saltedEngine("round5b-favicon-stable")
	if string(e.faviconICO()) != string(e.faviconICO()) {
		t.Fatal("favicon not stable within a deployment")
	}
}

func TestRound5BLegacyCookieGating(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	e := saltedEngine("round5b-cookie")
	h := e.handler()
	stranger := "0123456789abcdef0123456789abcdef"
	legacy := &http.Cookie{Name: legacyGameCookie, Value: stranger}

	// Unknown legacy id on the homepage: fresh id minted, the
	// presented id is never echoed.
	rec := gameReq(h, "GET", "/", "", legacy, "198.51.100.1:1")
	if c := gameCookieOf(rec); c == nil || c.Value == stranger || !validGameCookie(c.Value) {
		t.Fatalf("stranger legacy cookie echoed or not reissued: %+v", c)
	}
	// Unknown legacy id on status: no migration cookie at all.
	rec = gameReq(h, "GET", "/api/status", "", legacy, "")
	if c := gameCookieOf(rec); c != nil {
		t.Fatalf("status echoed stranger legacy cookie: %+v", c)
	}
	// Unknown legacy id joining: admitted under a fresh id.
	rec = gameReq(h, "POST", "/api/join", `{"room":"arena-1"}`, legacy, "198.51.100.2:1")
	if rec.Code != 200 {
		t.Fatalf("stranger legacy join -> %d", rec.Code)
	}
	if c := gameCookieOf(rec); c == nil || c.Value == stranger {
		t.Fatalf("join echoed stranger legacy cookie: %+v", c)
	}

	// A real live session under the legacy name migrates with
	// the same id and keeps its seat.
	real := "fedcba9876543210fedcba9876543210"
	if counted, full := e.gameState().admit(real, "198.51.100.3", 1, time.Now()); !counted || full {
		t.Fatalf("admit real session counted=%v full=%v", counted, full)
	}
	realLegacy := &http.Cookie{Name: legacyGameCookie, Value: real}
	rec = gameReq(h, "GET", "/", "", realLegacy, "198.51.100.3:1")
	if c := gameCookieOf(rec); c == nil || c.Value != real {
		t.Fatalf("live legacy cookie not migrated in place: %+v", c)
	}
	rec = gameReq(h, "GET", "/api/status", "", realLegacy, "")
	if c := gameCookieOf(rec); c == nil || c.Value != real {
		t.Fatalf("status did not migrate live legacy cookie: %+v", c)
	}
	var st map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	rooms := st["rooms"].([]any)
	if rooms[1].(map[string]any)["players"] != float64(1) {
		t.Fatalf("migrated pilot lost seat: %v", rooms[1])
	}
	// Joining (moving rooms) under the legacy name also keeps
	// the id for a live session.
	rec = gameReq(h, "POST", "/api/join", `{"room":"arena-3"}`, realLegacy, "198.51.100.3:1")
	if c := gameCookieOf(rec); rec.Code != 200 || c == nil || c.Value != real {
		t.Fatalf("live legacy join -> %d cookie %+v", rec.Code, c)
	}

	// An expired session is no longer a known pilot: its id is
	// not echoed either.
	g := e.gameState()
	g.mu.Lock()
	sess := g.sessions[real]
	sess.seen = time.Now().Add(-gameSessionTTL - time.Second)
	g.sessions[real] = sess
	g.mu.Unlock()
	rec = gameReq(h, "GET", "/", "", realLegacy, "198.51.100.3:1")
	if c := gameCookieOf(rec); c == nil || c.Value == real {
		t.Fatalf("expired legacy cookie echoed: %+v", c)
	}
}

func scoresFiles(t *testing.T, dir string) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "scores-*.json"))
	if err != nil {
		t.Fatal(err)
	}
	return matches
}

func TestRound5BScoresSuffixedMigration(t *testing.T) {
	// Previous plain name migrates to scores-<suffix>.json.
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, gameScoresFile),
		[]byte(`[{"name":"ace","score":42,"at":1}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	e := saltedEngine("round5b-scores")
	if top := e.gameState().topScores(5); len(top) != 1 || top[0].Name != "ace" {
		t.Fatalf("scores not migrated: %+v", top)
	}
	if _, err := os.Stat(filepath.Join(dir, gameScoresFile)); !os.IsNotExist(err) {
		t.Fatal("previous scores file left behind")
	}
	files := scoresFiles(t, dir)
	if len(files) != 1 || filepath.Base(files[0]) != "scores-"+e.fileSuffixFor("scores")+".json" {
		t.Fatalf("suffixed scores files = %v, want scores-%s.json", files, e.fileSuffixFor("scores"))
	}
	if raw := mustRead(t, files[0]); !strings.Contains(string(raw), "ace") {
		t.Fatal("migrated scores must be plain JSON")
	}
	// A later engine with a different salt finds the same file
	// by scanning and keeps writing to it (no second file).
	e2 := saltedEngine("round5b-scores-other-salt")
	if top := e2.gameState().topScores(5); len(top) != 1 || top[0].Score != 42 {
		t.Fatalf("suffixed board not rediscovered: %+v", top)
	}
	rec := gameReq(e2.handler(), "POST", "/api/score",
		`{"name":"bea","score":7}`, nil, "198.51.100.4:1")
	if rec.Code != 201 {
		t.Fatalf("score post -> %d %s", rec.Code, rec.Body)
	}
	if files2 := scoresFiles(t, dir); len(files2) != 1 || files2[0] != files[0] {
		t.Fatalf("scores file hopped suffix: %v -> %v", files, files2)
	}

	// Branded previous name and oldest encoded name migrate too.
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{prevScoresFile, []byte(`[{"name":"ace","score":42,"at":1}]`)},
		{legacyScoresFile, encodeBlob([]byte(`[{"name":"ace","score":42,"at":1}]`))},
	} {
		dir2 := t.TempDir()
		t.Setenv("STATE_DIR", dir2)
		if err := os.WriteFile(filepath.Join(dir2, tc.name), tc.raw, 0o600); err != nil {
			t.Fatal(err)
		}
		e3 := saltedEngine("round5b-scores-legacy")
		if top := e3.gameState().topScores(5); len(top) != 1 || top[0].Name != "ace" {
			t.Fatalf("%s not migrated: %+v", tc.name, top)
		}
		if _, err := os.Stat(filepath.Join(dir2, tc.name)); !os.IsNotExist(err) {
			t.Fatalf("%s left behind", tc.name)
		}
		if files := scoresFiles(t, dir2); len(files) != 1 {
			t.Fatalf("%s migration files = %v", tc.name, files)
		}
	}

	// Corrupt suffixed file is kept aside as .bad-*, board
	// restarts empty and writable under the deployment suffix.
	dir3 := t.TempDir()
	t.Setenv("STATE_DIR", dir3)
	bad := filepath.Join(dir3, "scores-abcdef.json")
	if err := os.WriteFile(bad, []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	e4 := saltedEngine("round5b-scores-corrupt")
	if top := e4.gameState().topScores(5); len(top) != 0 {
		t.Fatalf("corrupt board = %+v, want empty", top)
	}
	if matches, _ := filepath.Glob(bad + ".bad-*"); len(matches) != 1 {
		t.Fatalf("corrupt suffixed file not isolated: %v", matches)
	}
	rec = gameReq(e4.handler(), "POST", "/api/score",
		`{"name":"cy","score":9}`, nil, "198.51.100.5:1")
	if rec.Code != 201 {
		t.Fatalf("score after corrupt -> %d %s", rec.Code, rec.Body)
	}
	if files := scoresFiles(t, dir3); len(files) != 1 ||
		filepath.Base(files[0]) != "scores-"+e4.fileSuffixFor("scores")+".json" {
		t.Fatalf("post-corrupt scores files = %v", files)
	}

	// Corrupt previous-name file keeps the .bad logic too.
	dir4 := t.TempDir()
	t.Setenv("STATE_DIR", dir4)
	if err := os.WriteFile(filepath.Join(dir4, gameScoresFile),
		[]byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	e5 := saltedEngine("round5b-scores-corrupt-legacy")
	if top := e5.gameState().topScores(5); len(top) != 0 {
		t.Fatalf("corrupt legacy board = %+v, want empty", top)
	}
	if matches, _ := filepath.Glob(filepath.Join(dir4, gameScoresFile+".bad-*")); len(matches) != 1 {
		t.Fatalf("corrupt legacy file not isolated: %v", matches)
	}
}

// ===== merged from round5c_test.go =====

var variantNameRe = regexp.MustCompile(`^[a-z]+-[0-9a-f]{6}\.dat$`)

// Round 5C: previous-generation settings/launcher files migrate
// onto profile-<suffix>.dat / lobby-<suffix>.dat with values
// intact, one shared deployment suffix, and no legacy copy left.
func TestSettingsSuffixMigrationRound5c(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	raw := encodeBlob([]byte(`{"j":"HK","k":"saved-pass"}`))
	if err := os.WriteFile(filepath.Join(dir, prefsFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	got := loadSettingsFile(prefsFileName)
	if got.Prefix != "HK" || got.ConsolePass != "saved-pass" {
		t.Fatalf("settings migration lost values: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, prefsFileName)); !os.IsNotExist(err) {
		t.Fatal("legacy settings file left behind after migration")
	}
	path, suffix, found := findVariantFile(settingsBase, "dat")
	if !found || !variantNameRe.MatchString(filepath.Base(path)) {
		t.Fatalf("migrated settings file = %q found=%v, want profile-<6hex>.dat", path, found)
	}
	// Reload and save keep the same suffix (scan-stable).
	if got := loadSettingsFile(settingsBase); got.Prefix != "HK" {
		t.Fatalf("reload after migration: %+v", got)
	}
	if err := savePrefs(settings{Prefix: "JP"}); err != nil {
		t.Fatal(err)
	}
	if _, suffix2, _ := findVariantFile(settingsBase, "dat"); suffix2 != suffix {
		t.Fatalf("savePrefs changed suffix %q -> %q", suffix, suffix2)
	}
	if got := loadSettingsFile(prefsFileName); got.Prefix != "JP" {
		t.Fatalf("saved prefs not read back: %+v", got)
	}

	// Launcher legacy file migrates onto the same suffix.
	lraw := encodeBlob([]byte(`{"j":"SG"}`))
	if err := os.WriteFile(filepath.Join(dir, launcherFileName), lraw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadSettingsFile(launcherFileName); got.Prefix != "SG" {
		t.Fatalf("launcher migration lost values: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, launcherFileName)); !os.IsNotExist(err) {
		t.Fatal("legacy launcher file left behind after migration")
	}
	lpath, lsuffix, found := findVariantFile(launcherBase, "dat")
	if !found || lsuffix != suffix || !variantNameRe.MatchString(filepath.Base(lpath)) {
		t.Fatalf("launcher file = %q suffix %q, want lobby-%s.dat", lpath, lsuffix, suffix)
	}

	// The branded generation migrates the same way.
	dir2 := t.TempDir()
	t.Setenv("STATE_DIR", dir2)
	if err := os.WriteFile(filepath.Join(dir2, prevPrefsFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadSettingsFile(prefsFileName); got.Prefix != "HK" {
		t.Fatalf("branded settings migration lost values: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(dir2, prevPrefsFileName)); !os.IsNotExist(err) {
		t.Fatal("branded settings file left behind after migration")
	}
	if _, _, found := findVariantFile(settingsBase, "dat"); !found {
		t.Fatal("no profile-<suffix>.dat after branded migration")
	}
}

// Round 5C: outbound fetches carry the neutral tool UA (correct
// architecture, no browser costume) on country lookup and TG.
func TestOutboundUANoChromeArchRound5c(t *testing.T) {
	e := testEngine()
	e.st.VariantSalt = "round5c-test-salt-0123456789"
	ua := e.outboundUA()
	if strings.Contains(ua, "Chrome") || strings.Contains(ua, "Mozilla") {
		t.Fatalf("outbound UA still wears a browser costume: %q", ua)
	}
	// Arch spelling matches the launcher's _outbound_ua
	// (x86_64/aarch64), not the Go runtime names (amd64/arm64).
	wantArch := runtime.GOARCH
	switch wantArch {
	case "amd64":
		wantArch = "x86_64"
	case "arm64":
		wantArch = "aarch64"
	}
	if !strings.Contains(ua, "("+wantArch+"; linux)") {
		t.Fatalf("outbound UA %q missing arch %q", ua, wantArch)
	}

	var countryUA atomic.Value
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		countryUA.Store(r.UserAgent())
		_, _ = w.Write([]byte(`{"country":"HK"}`))
	}))
	defer src.Close()
	client := &http.Client{Timeout: 2 * time.Second}
	if cc := e.fetchCountry(client, []string{src.URL}); cc != "HK" {
		t.Fatalf("fetchCountry = %q, want HK", cc)
	}
	if got, _ := countryUA.Load().(string); got != ua {
		t.Fatalf("country lookup UA = %q, want %q", got, ua)
	}

	var tgUA atomic.Value
	tg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tgUA.Store(r.UserAgent())
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tg.Close()
	t.Setenv("TG_API_BASE", tg.URL)
	e.saved = settings{BotToken: "123:test-bot", ChatID: "456"}
	if err := e.tgSend("hello"); err != nil {
		t.Fatalf("tgSend: %v", err)
	}
	if got, _ := tgUA.Load().(string); got != ua {
		t.Fatalf("TG UA = %q, want %q", got, ua)
	}
	if _, err := e.tgFetchChatID(); err == nil {
		t.Fatal("tgFetchChatID with no messages must error")
	}
	if got, _ := tgUA.Load().(string); got != ua {
		t.Fatalf("TG getUpdates UA = %q, want %q", got, ua)
	}
}

// Round 5C: preview errors are title-case site pages; the busy
// answer is a polite 429 with Retry-After.
func TestPreview429RetryAfterTitleCaseRound5c(t *testing.T) {
	e := testEngine()
	e.st.VariantSalt = "round5c-test-salt-0123456789"
	previewSem <- struct{}{}
	previewSem <- struct{}{}
	req := httptest.NewRequest("POST", "/preview", strings.NewReader("not multipart"))
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	e.servePreview(rec, req)
	<-previewSem
	<-previewSem
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("busy preview -> %d, want 429", rec.Code)
	}
	if got := rec.Header().Get("Retry-After"); got != "30" {
		t.Fatalf("429 Retry-After = %q, want 30", got)
	}
	// 1918: the 429 keeps Retry-After and gains the site error
	// face's Cache-Control: no-store.
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("429 Cache-Control %q, want no-store", cc)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "<title>Busy</title>") ||
		!strings.Contains(body, "429 — Busy") {
		t.Fatalf("429 page not title-case site style: %.200q", body)
	}

	req = httptest.NewRequest("POST", "/preview", strings.NewReader("not multipart"))
	req.Header.Set("Content-Type", "text/plain")
	rec = httptest.NewRecorder()
	e.servePreview(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad upload -> %d, want 400", rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, "<title>Bad Upload</title>") {
		t.Fatalf("400 page not title-case site style: %.200q", body)
	}
}

// Round 5C: country cache round-trips through misc-<suffix>.dat,
// shares the deployment suffix with settings, reports staleness
// past the TTL, and ignores damaged contents silently.
func TestCountryCacheRoundTripRound5c(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	if cc, fresh := loadCountryCache(); cc != "" || fresh {
		t.Fatalf("empty cache = %q fresh=%v", cc, fresh)
	}
	saveCountryCache("HK")
	cc, fresh := loadCountryCache()
	if cc != "HK" || !fresh {
		t.Fatalf("cache after save = %q fresh=%v, want HK fresh", cc, fresh)
	}
	gpath, gsuffix, found := findVariantFile(geoBase, "dat")
	if !found || !variantNameRe.MatchString(filepath.Base(gpath)) {
		t.Fatalf("country cache file = %q found=%v, want misc-<6hex>.dat", gpath, found)
	}
	// Settings save independently (round 6: no shared suffix).
	if err := savePrefs(settings{Prefix: "JP"}); err != nil {
		t.Fatal(err)
	}
	if _, _, found := findVariantFile(settingsBase, "dat"); !found {
		t.Fatal("settings file missing after save")
	}
	_ = gsuffix

	// Stale entry: code still readable, fresh=false.
	plain, _ := json.Marshal(countryCache{
		CC: "SG", At: time.Now().Add(-48 * time.Hour).Unix()})
	if err := os.WriteFile(gpath, encodeForSuffix(gsuffix, geoBase, plain), 0o600); err != nil {
		t.Fatal(err)
	}
	if cc, fresh := loadCountryCache(); cc != "SG" || fresh {
		t.Fatalf("stale cache = %q fresh=%v, want SG stale", cc, fresh)
	}

	// Damaged entry: ignored, no code invented.
	if err := os.WriteFile(gpath, []byte("not a blob"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cc, fresh := loadCountryCache(); cc != "" || fresh {
		t.Fatalf("damaged cache = %q fresh=%v, want empty", cc, fresh)
	}
}

// Round 5C: a hand-filled prefix and a fresh cache both skip
// the country lookup entirely (zero outbound hits).
func TestCountryLookupSkippedRound5c(t *testing.T) {
	var hits atomic.Int32
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("JP"))
	}))
	defer src.Close()
	t.Setenv("COUNTRY_LOOKUP_ENDPOINTS", src.URL)

	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	e := testEngine()
	e.saved = settings{Prefix: "MY"}
	e.countryDone = make(chan struct{})
	e.countryDeadline = time.Now().Add(5 * time.Second)
	e.resolveCountry()
	if hits.Load() != 0 {
		t.Fatalf("manual prefix still queried country (%d hits)", hits.Load())
	}
	if got := e.snapshot().prefix; got != "MY" {
		t.Fatalf("prefix = %q, want MY", got)
	}

	dir2 := t.TempDir()
	t.Setenv("STATE_DIR", dir2)
	saveCountryCache("HK")
	e2 := testEngine()
	e2.countryDone = make(chan struct{})
	e2.countryDeadline = time.Now().Add(5 * time.Second)
	e2.resolveCountry()
	if hits.Load() != 0 {
		t.Fatalf("fresh cache still queried country (%d hits)", hits.Load())
	}
	if e2.country != "HK" || e2.snapshot().prefix != "HK" {
		t.Fatalf("cached country not settled: country=%q prefix=%q",
			e2.country, e2.snapshot().prefix)
	}
}

// ===== merged from round6_test.go =====

// Round 6 (formal-round mouse fixes): country cache no longer
// self-reports as geo-*.dat; a legacy geo file migrates forward
// to misc-<same suffix>.dat and is removed.
func TestCountryCacheLegacyGeoMigrationRound6(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	plain, _ := json.Marshal(countryCache{CC: "HK", At: time.Now().Unix()})
	legacyPath := filepath.Join(dir, legacyGeoBase+"-a1b2c3.dat")
	if err := os.WriteFile(legacyPath, encodeForSuffix("a1b2c3", geoBase, plain), 0o600); err != nil {
		t.Fatal(err)
	}
	cc, fresh := loadCountryCache()
	if cc != "HK" || !fresh {
		t.Fatalf("legacy cache = %q fresh=%v, want HK fresh", cc, fresh)
	}
	if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Fatal("legacy geo file left behind after migration")
	}
	path, suffix, found := findVariantFile(geoBase, "dat")
	if !found || suffix != "a1b2c3" || !strings.HasPrefix(filepath.Base(path), "misc-") {
		t.Fatalf("migrated cache = %q suffix=%q found=%v, want misc-a1b2c3.dat", path, suffix, found)
	}
	// Save path also cleans a reappearing legacy copy.
	if err := os.WriteFile(legacyPath, encodeForSuffix("a1b2c3", geoBase, plain), 0o600); err != nil {
		t.Fatal(err)
	}
	saveCountryCache("JP")
	if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Fatal("legacy geo file left behind after save")
	}
	if cc, _ := loadCountryCache(); cc != "JP" {
		t.Fatalf("cache after save = %q, want JP", cc)
	}
}

// Per-file suffixes and blob widths are domain-separated: one
// deployment's cache/notes/scores names do not share a suffix,
// and wrap widths are not forced identical across files.
func TestPerFileSuffixAndWidthSeparationRound6(t *testing.T) {
	distinctSuffix, distinctWidth := 0, 0
	for i := 0; i < 24; i++ {
		e := &engine{st: &state{VariantSalt: fmt.Sprintf("round6-salt-%d-0123456789abcdef", i)}}
		sufs := map[string]bool{
			e.fileSuffixFor("cache"): true, e.fileSuffixFor("notes"): true,
			e.fileSuffixFor("scores"): true,
		}
		if len(sufs) == 3 {
			distinctSuffix++
		}
		plain := []byte(strings.Repeat("x", 400))
		widths := map[int]bool{}
		for _, d := range []string{"cache", "notes", "settings", "misc"} {
			first := strings.Split(string(e.encodeBlobVariantFor(d, plain)), "\n")[0]
			widths[len(first)] = true
			// Every width still decodes.
			back, err := decodeBlob(e.encodeBlobVariantFor(d, plain))
			if err != nil || string(back) != string(plain) {
				t.Fatalf("blob domain %s does not round-trip", d)
			}
		}
		if len(widths) > 1 {
			distinctWidth++
		}
	}
	if distinctSuffix < 20 {
		t.Fatalf("per-file suffixes rarely distinct: %d/24", distinctSuffix)
	}
	if distinctWidth < 12 {
		t.Fatalf("per-file blob widths rarely distinct: %d/24", distinctWidth)
	}
}

// The 404 door script skeleton varies across deployments
// (trigger/binding/variable names/action construction), while
// staying byte-stable within one.
func Test404ScriptSkeletonVariantsRound6(t *testing.T) {
	skeletons := map[string]bool{}
	for i := 0; i < 24; i++ {
		e := &engine{st: &state{VariantSalt: fmt.Sprintf("round6-404-%d-0123456789abcdef", i)}}
		page := e.notFoundPage(true)
		if page != e.notFoundPage(true) {
			t.Fatal("404 page not stable within a deployment")
		}
		start := strings.Index(page, "<script>")
		if start < 0 {
			t.Fatal("404 page lost its script")
		}
		skeletons[page[start:]] = true
		if !strings.Contains(page, `.name="password"`) || !strings.Contains(page, `+"/login"`) {
			t.Fatal("404 door script lost the login form")
		}
	}
	if len(skeletons) < 12 {
		t.Fatalf("404 script skeletons barely vary: %d distinct of 24", len(skeletons))
	}
}

// 2026121916: the plain 404 carries no residual form-control
// styling (no input/button rules, no script, no password hint),
// and the door page's static stylesheet is byte-identical to the
// plain page's; the door script styles its controls inline.
func TestPlain404NoResidualFormStyle(t *testing.T) {
	styleOf := func(page string) string {
		start := strings.Index(page, "<style>")
		end := strings.Index(page, "</style>")
		if start < 0 || end < start {
			t.Fatalf("page has no style block: %.200q", page)
		}
		return page[start:end]
	}
	for i := 0; i < 12; i++ {
		e := round5aEngine(fmt.Sprintf("plain404-salt-%d-0123456789abcdef", i))
		plain := e.notFoundPage(false)
		door := e.notFoundPage(true)
		for _, bad := range []string{"input", "button", "<script", "<form", "password"} {
			if strings.Contains(plain, bad) {
				t.Fatalf("plain 404 carries residual %q: %.300q", bad, plain)
			}
		}
		if styleOf(plain) != styleOf(door) {
			t.Fatalf("door static style differs from plain 404:\nplain %q\ndoor  %q",
				styleOf(plain), styleOf(door))
		}
		if styleOf(plain) != styleOf(e.badRequestPage()) {
			t.Fatal("400 static style differs from plain 404")
		}
		// Door function unchanged: script-built password form
		// posting to <current-path>/login, controls styled inline.
		for _, want := range []string{
			`createElement("input")`, `createElement("button")`,
			`.name="password"`, `+"/login"`, ".style.cssText=",
		} {
			if !strings.Contains(door, want) {
				t.Fatalf("door page missing %q", want)
			}
		}
	}
}

// ===== merged from round7_test.go =====

func TestMalformedHead(t *testing.T) {
	bad := []string{
		"GET /about\r\nHost: x\r\n\r\n",
		"HELLO WORLD\r\n\r\n",
		"GET / HTTP/2.0\r\nHost: x\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: x\r\nBadHeaderLine\r\n\r\n",
		"GET /%zz HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n",
		"GET  / HTTP/1.1\r\nHost: x\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n",
	}
	for _, h := range bad {
		if !malformedHead([]byte(h)) {
			t.Errorf("want malformed: %q", h)
		}
	}
	good := []string{
		"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
		"POST /api/join HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}",
		"FOO /x HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\r\n",
	}
	for _, h := range good {
		if malformedHead([]byte(h)) {
			t.Errorf("want well-formed: %q", h)
		}
	}
}

func TestBlobNonceHeadsDifferAndLegacyReads(t *testing.T) {
	plain := []byte(`{"hello":"world","n":42}`)
	a := encodeBlob(plain)
	b := encodeBlob(plain)
	da, _ := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(a)), ""))
	db, _ := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(b)), ""))
	if bytes.Equal(da[:8], db[:8]) {
		t.Fatal("nonce heads identical across writes")
	}
	for _, enc := range [][]byte{a, b} {
		got, err := decodeBlob(enc)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("roundtrip: %v %q", err, got)
		}
	}
	// Legacy fixed-keystream format still decodes.
	ks := blobKeystream(len(plain))
	enc := make([]byte, len(plain))
	for i := range plain {
		enc[i] = plain[i] ^ ks[i]
	}
	legacy := []byte(base64.StdEncoding.EncodeToString(enc))
	got, err := decodeBlob(legacy)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("legacy: %v %q", err, got)
	}
}

func TestStatusNoInternalCodename(t *testing.T) {
	e := &engine{st: &state{VariantSalt: "testsalt"}}
	p := e.statusPayload()
	game, _ := p["game"].(string)
	if strings.Contains(game, "-arena") || game == "" {
		t.Fatalf("game codename leaks: %q", game)
	}
	if up, _ := p["uptime_s"].(int); up%60 != 0 {
		t.Fatalf("uptime not coarsened: %d", up)
	}
}

// ===== merged from round8_test.go =====

func TestMalformedHeadRound8(t *testing.T) {
	bad := []string{
		"GET /% HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET /about% HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET /%2 HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: x\r\nX-Test: a\x7fb\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: x\r\nExpect: banana\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: identity\r\n\r\n",
	}
	for _, h := range bad {
		if !malformedHead([]byte(h)) {
			t.Errorf("want malformed: %q", h)
		}
	}
	good := []string{
		"GET /%61bout HTTP/1.1\r\nHost: x\r\n\r\n",
		"POST /api/join HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n",
	}
	for _, h := range good {
		if malformedHead([]byte(h)) {
			t.Errorf("want well-formed: %q", h)
		}
	}
}

// ===== merged from batch2_test.go =====

func badFiles(t *testing.T, dir, prefix string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, en := range entries {
		if strings.HasPrefix(en.Name(), prefix+".bad-") {
			out = append(out, filepath.Join(dir, en.Name()))
		}
	}
	return out
}

func logRingHas(substr string) bool {
	logMu.Lock()
	defer logMu.Unlock()
	for _, line := range logRing {
		if strings.Contains(line, substr) {
			return true
		}
	}
	return false
}

// P0: a truncated identity state must be preserved as evidence
// and announced, never silently regenerated over the original.
func TestTruncatedStatePreservedNotSilent(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	st1, err := loadState("example.com")
	if err != nil {
		t.Fatal(err)
	}
	path := variantPath(t, dir, "cache", "dat")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	truncated := raw[:len(raw)/2]
	if err := os.WriteFile(path, truncated, 0o600); err != nil {
		t.Fatal(err)
	}
	st2, err := loadState("example.com")
	if err != nil {
		t.Fatal(err)
	}
	// Truncated main file: the known-good .prev generation
	// restores the SAME identity (no silent node churn);
	// damaged bytes are still preserved and announced below.
	if st2.UUID == "" || st2.UUID != st1.UUID {
		t.Fatalf("expected identity recovered from known-good backup after truncation")
	}
	if !logRingHas("saved data recovered from backup copy") {
		t.Fatalf("backup recovery must be announced in the log")
	}
	bads := badVariantFiles(t, dir)
	if len(bads) != 1 {
		t.Fatalf("expected exactly one .bad backup, got %v", bads)
	}
	kept, err := os.ReadFile(bads[0])
	if err != nil || !bytes.Equal(kept, truncated) {
		t.Fatalf("backup must hold the original damaged bytes")
	}
	if !logRingHas("saved data unreadable") {
		t.Fatalf("damage must be announced in the log")
	}
	// The new state is healthy and stable on the next load.
	st3, err := loadState("example.com")
	if err != nil || st3.UUID != st2.UUID {
		t.Fatalf("identity must be stable after recovery")
	}
	if got := badVariantFiles(t, dir); len(got) != 1 {
		t.Fatalf("healthy reload must not create more backups: %v", got)
	}
}

// Healthy state: zero churn (file bytes unchanged, no backup).
func TestHealthyStateZeroChurn(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	st1, err := loadState("example.com")
	if err != nil {
		t.Fatal(err)
	}
	path := variantPath(t, dir, "cache", "dat")
	before, _ := os.ReadFile(path)
	st2, err := loadState("example.com")
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if st1.UUID != st2.UUID || !bytes.Equal(before, after) {
		t.Fatalf("healthy reload churned identity or file")
	}
	if got := badVariantFiles(t, dir); len(got) != 0 {
		t.Fatalf("healthy reload created backups: %v", got)
	}
}

// Partial damage (identity present, key missing): backup copy +
// announcement before regenerating the missing piece.
func TestPartialStateBackup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	st1, err := loadState("example.com")
	if err != nil {
		t.Fatal(err)
	}
	origPriv := st1.PrivateKey
	st1.PrivateKey = ""
	raw, _ := json.Marshal(st1)
	path := variantPath(t, dir, "cache", "dat")
	if err := os.WriteFile(path, encodeBlob(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	st2, err := loadState("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if st2.UUID != st1.UUID {
		t.Fatalf("partial damage must keep the identity")
	}
	if st2.PrivateKey == "" {
		t.Fatalf("missing key must be regenerated")
	}
	if got := badVariantFiles(t, dir); len(got) != 1 {
		t.Fatalf("partial damage must keep a backup copy: %v", got)
	}
	// The known-good .prev generation restores the original
	// key instead of regenerating a new identity piece.
	if st2.PrivateKey != origPriv {
		t.Fatalf("partial damage must restore the known-good key")
	}
	if !logRingHas("recovered from backup") {
		t.Fatalf("partial damage recovery must be announced")
	}
}

// P1: damaged prefs are preserved and announced, not silently
// reset (which would undo password/TG-clear/fixed-link settings).
func TestDamagedPrefsPreserved(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	if err := savePrefs(settings{ConsolePass: "x"}); err != nil {
		t.Fatal(err)
	}
	path := variantPath(t, dir, settingsBase, "dat")
	raw, _ := os.ReadFile(path)
	if err := os.WriteFile(path, raw[:len(raw)/3], 0o600); err != nil {
		t.Fatal(err)
	}
	gotPrefs := loadSettingsFile(prefsFileName)
	if got := badVariantFiles(t, dir); len(got) != 1 {
		t.Fatalf("damaged prefs must be preserved: %v", got)
	}
	if !logRingHas("saved settings unreadable") {
		t.Fatalf("prefs damage must be announced")
	}
	// The standing .prev backup restores the settings and
	// rewrites the main file (damaged bytes kept as .bad-*).
	if gotPrefs.ConsolePass != "x" {
		t.Fatalf("damaged prefs not recovered from backup: %+v", gotPrefs)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("restored prefs main file missing: %v", err)
	}
}

// P1: the bare-binary local form never sends TG, even with
// explicit credentials, unless explicitly allowed.
func TestBareBinaryNeverSendsTG(t *testing.T) {
	e := testEngine()
	e.saved = settings{BotToken: "123:tok", ChatID: "123"}
	old := bareBinary
	bareBinary = true
	defer func() { bareBinary = old }()
	if tok, chat := e.tgCreds(); tok != "" || chat != "" {
		t.Fatalf("bare binary must not yield TG credentials")
	}
	t.Setenv("SIMPLE_TG_LOCAL", "1")
	if tok, chat := e.tgCreds(); tok == "" || chat == "" {
		t.Fatalf("explicit local allowance must restore credentials")
	}
	bareBinary = false
	t.Setenv("SIMPLE_TG_LOCAL", "")
	if tok, chat := e.tgCreds(); tok == "" || chat == "" {
		t.Fatalf("launcher form must keep credentials")
	}
}

// P1: login failure timing matches the unknown-path 404 (no
// artificial delay oracle); lockout remains the throttle.
func TestLoginFailureNoTimingOracle(t *testing.T) {
	e := testEngine()
	h := e.handler()
	login := func() time.Duration {
		form := url.Values{"password": {"wrong"}}
		req := httptest.NewRequest(http.MethodPost, consoleBase+"/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "198.51.100.9:1234"
		start := time.Now()
		h.ServeHTTP(httptest.NewRecorder(), req)
		return time.Since(start)
	}
	if d := login(); d > 200*time.Millisecond {
		t.Fatalf("wrong-password response took %v; timing oracle remains", d)
	}
}

// P1: oversized-pixel images are rejected before full decode.
func TestPreviewPixelCap(t *testing.T) {
	e := testEngine()
	post := func(img image.Image) int {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("image", "x.jpg")
		_ = jpeg.Encode(fw, img, nil)
		_ = mw.Close()
		req := httptest.NewRequest(http.MethodPost, "/preview", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		rec := httptest.NewRecorder()
		e.servePreview(rec, req)
		return rec.Code
	}
	big := image.NewRGBA(image.Rect(0, 0, 4000, 3000)) // 12MP > 8MP cap
	big.Set(0, 0, color.RGBA{255, 0, 0, 255})
	if code := post(big); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("12MP image: got %d, want 413", code)
	}
	small := image.NewRGBA(image.Rect(0, 0, 64, 64))
	if code := post(small); code != http.StatusOK {
		t.Fatalf("small image: got %d, want 200", code)
	}
}

// P1: the connection cap is really wired (acquire/release),
// per-source and HTTP sub-pool caps hold, loopback probe slots
// survive a full house, and max_conn is read live.
func TestConnCapWired(t *testing.T) {
	e := testEngine()
	e.connGov = newConnGovernor()
	e.saved.MaxConn = "1"
	if !e.acquireConnKey("peer:203.0.113.1") {
		t.Fatal("first acquire must succeed")
	}
	if e.acquireConnKey("peer:203.0.113.2") {
		t.Fatal("second acquire past cap must fail")
	}
	// Watchdog reserve: loopback still gets in at full house.
	if !e.acquireConnKey("loop") {
		t.Fatal("loopback probe must bypass a full house")
	}
	e.releaseConnKey("loop", false)
	e.releaseConnKey("peer:203.0.113.1", false)
	if !e.acquireConnKey("peer:203.0.113.1") {
		t.Fatal("acquire after release must succeed")
	}
	e.releaseConnKey("peer:203.0.113.1", false)
	e.releaseConnKey("peer:203.0.113.1", false) // over-release must not go negative
	if !e.acquireConnKey("peer:203.0.113.1") || e.acquireConnKey("peer:203.0.113.2") {
		t.Fatal("cap must still hold after over-release")
	}
	e.releaseConnKey("peer:203.0.113.1", false)
	// Live limit: raising max_conn applies without restart.
	e.saved.MaxConn = "128"
	for i := 0; i < 64; i++ {
		if !e.acquireConnKey("peer:198.51.100.1") {
			t.Fatalf("per-source acquire %d must succeed", i)
		}
	}
	if e.acquireConnKey("peer:198.51.100.1") {
		t.Fatal("per-source cap must stop one source taking all slots")
	}
	if !e.acquireConnKey("peer:198.51.100.2") {
		t.Fatal("another source must still get a slot")
	}
	// HTTP sub-pool reserves a quarter for proxy classes.
	e2 := testEngine()
	e2.connGov = newConnGovernor()
	e2.saved.MaxConn = "8"
	for i := 0; i < 6; i++ {
		key := "peer:192.0.2." + strconv.Itoa(i+1)
		if !e2.acquireConnKey(key) || !e2.markConnHTTP(key) {
			t.Fatalf("http acquire %d must succeed", i)
		}
	}
	if e2.markConnHTTP("peer:192.0.2.99") {
		t.Fatal("http sub-pool must reserve proxy capacity")
	}
}

// ===== merged from wsprobe_test.go =====

// A websocket upgrade to an unknown path used to get the plain
// 404 body but no Connection: close, hanging on keepalive,
// while an ordinary Connection: close request closed at once —
// a differential tell. Failed upgrades must now answer and
// close exactly like an ordinary close request; valid upgrades
// on the real WS paths and ordinary keepalive 404s are
// untouched.

const wsProbeHead = "GET %s HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n" +
	"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
	"Sec-WebSocket-Version: 13\r\n\r\n"

func TestRewriteUpgradeClose(t *testing.T) {
	e := testEngine()
	cases := []struct {
		name string
		head string
		want bool // rewritten?
	}{
		{"unknown path", sprintfHead(wsProbeHead, "/definitely-not-here"), true},
		{"console door", sprintfHead(wsProbeHead, consoleBase), true},
		{"valid ws path", sprintfHead(wsProbeHead, e.wsPath(0)), false},
		{"valid ws path with query", sprintfHead(wsProbeHead, e.wsPath(1)+"?ed=2560"), false},
		{"absolute-form unknown", sprintfHead(wsProbeHead, "http://x/definitely-not-here"), true},
		{"absolute-form valid", sprintfHead(wsProbeHead, "http://x"+e.wsPath(2)), false},
		{"ordinary request", "GET /definitely-not-here HTTP/1.1\r\nHost: x\r\n\r\n", false},
		{"ordinary close", "GET /definitely-not-here HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", false},
		{"upgrade already close", strings.Replace(
			sprintfHead(wsProbeHead, "/definitely-not-here"),
			"Connection: Upgrade", "Connection: Upgrade, close", 1), false},
		{"ws path missing key", strings.Replace(
			sprintfHead(wsProbeHead, e.wsPath(0)),
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n", "", 1), true},
		{"ws path wrong method", strings.Replace(
			sprintfHead(wsProbeHead, e.wsPath(0)), "GET ", "POST ", 1), true},
		{"upgrade without connection header", strings.Replace(
			sprintfHead(wsProbeHead, "/definitely-not-here"),
			"Connection: Upgrade\r\n", "", 1), true},
	}
	for _, c := range cases {
		out, ok := e.rewriteUpgradeClose([]byte(c.head))
		if ok != c.want {
			t.Fatalf("%s: rewritten=%v, want %v", c.name, ok, c.want)
		}
		if !ok {
			continue
		}
		if !strings.Contains(strings.ToLower(string(out)), "connection:") ||
			!strings.Contains(strings.ToLower(string(out)), "close") {
			t.Fatalf("%s: rewritten head lacks close token:\n%s", c.name, out)
		}
	}
}

func sprintfHead(format, arg string) string {
	return strings.Replace(format, "%s", arg, 1)
}

func TestWSProbeHandlerClose(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	e := testEngine()
	h := e.handler()
	probe := func(path string, upgrade bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "198.51.100.1:1000"
		if upgrade {
			req.Header.Set("Upgrade", "websocket")
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
			req.Header.Set("Sec-WebSocket-Version", "13")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	plain := probe("/definitely-not-here", false)
	if plain.Code != 404 || plain.Header().Get("Connection") != "" {
		t.Fatalf("ordinary 404 changed: %d Connection=%q",
			plain.Code, plain.Header().Get("Connection"))
	}
	for _, path := range []string{"/definitely-not-here", e.wsPath(0)} {
		// wsPath(0) here is a valid upgrade shape but no inbound
		// is registered in the test engine, so it too must
		// answer the plain 404 and close.
		rec := probe(path, true)
		if rec.Code != 404 || rec.Body.String() != plain.Body.String() {
			t.Fatalf("WS probe %s -> %d, body differs from plain 404", path, rec.Code)
		}
		if rec.Header().Get("Connection") != "close" {
			t.Fatalf("WS probe %s Connection=%q, want close",
				path, rec.Header().Get("Connection"))
		}
	}
	// Bare probe on a WS path (no Upgrade header) is unchanged.
	bare := probe(e.wsPath(0), false)
	if bare.Code != 404 || bare.Header().Get("Connection") != "" ||
		bare.Body.String() != plain.Body.String() {
		t.Fatalf("bare WS probe changed: %d Connection=%q",
			bare.Code, bare.Header().Get("Connection"))
	}
}

// Wire level: a WS probe to an unknown path must be
// byte-identical (modulo Date) to an ordinary Connection: close
// 404 and the connection must actually close; an ordinary
// keepalive 404 must still keep the connection usable.
func TestWSProbeWireDifferential(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	e := testEngine()
	e.port = freePort()
	if err := e.startFront(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		e.mu.Lock()
		fln := e.frontLn
		e.mu.Unlock()
		if fln != nil {
			_ = fln.Close()
		}
	}()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(e.port))

	roundTripClose := func(req string) string {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := io.WriteString(c, req); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		raw, err := io.ReadAll(c) // returns on EOF; timeout = hang
		if err != nil {
			t.Fatalf("connection did not close: %v (got %.200q)", err, raw)
		}
		return string(raw)
	}
	stripDate := func(resp string) string {
		var keep []string
		for _, line := range strings.Split(resp, "\r\n") {
			if strings.HasPrefix(line, "Date: ") {
				continue
			}
			keep = append(keep, line)
		}
		return strings.Join(keep, "\r\n")
	}

	ordinary := roundTripClose(
		"GET /definitely-not-here HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	probe := roundTripClose(sprintfHead(wsProbeHead, "/definitely-not-here"))
	if stripDate(probe) != stripDate(ordinary) {
		t.Fatalf("WS probe response differs from ordinary close 404:\nprobe:\n%s\nordinary:\n%s",
			probe, ordinary)
	}

	// Ordinary keepalive 404 unchanged: no close header, and a
	// second request on the same connection still answers. A WS
	// probe as that second request must then close.
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c,
		"GET /definitely-not-here HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	first := readHTTPResponse(t, c)
	if !strings.Contains(first, "404 Not Found") ||
		strings.Contains(first, "Connection: close") {
		t.Fatalf("ordinary keepalive 404 changed:\n%s", first)
	}
	if _, err := io.WriteString(c, sprintfHead(wsProbeHead, "/also-not-here")); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("second-request WS probe did not close: %v", err)
	}
	if !strings.Contains(string(raw), "404 Not Found") ||
		!strings.Contains(string(raw), "Connection: close") {
		t.Fatalf("second-request WS probe response:\n%s", raw)
	}
}

func readHTTPResponse(t *testing.T, c net.Conn) string {
	t.Helper()
	var buf []byte
	tmp := make([]byte, 4096)
	for {
		n, err := c.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			t.Fatalf("reading response: %v (got %.200q)", err, buf)
		}
		head, body, ok := strings.Cut(string(buf), "\r\n\r\n")
		if !ok {
			continue
		}
		cl := -1
		for _, line := range strings.Split(head, "\r\n") {
			if strings.HasPrefix(strings.ToLower(line), "content-length:") {
				cl, _ = strconv.Atoi(strings.TrimSpace(line[len("content-length:"):]))
			}
		}
		if cl >= 0 && len(body) >= cl {
			return string(buf)
		}
	}
}

// ===== merged from loopback_test.go =====

// The origin must answer on both loopback families so a
// dashboard-default http://localhost:<port> fixed-tunnel
// origin works whether localhost resolves to ::1 or
// 127.0.0.1 first, and Close must free both.
func TestListenLoopbackDualStack(t *testing.T) {
	port := freePort()
	ln, err := listenLoopback(port)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	})}
	go func() { _ = srv.Serve(ln) }()
	client := &http.Client{Timeout: 3 * time.Second}
	for _, host := range []string{"127.0.0.1", "[::1]"} {
		resp, err := client.Get(fmt.Sprintf("http://%s:%d/", host, port))
		if err != nil {
			if host == "[::1]" {
				t.Skipf("IPv6 loopback unavailable here: %v", err)
			}
			t.Fatalf("GET %s: %v", host, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(body) != "ok" {
			t.Fatalf("GET %s body %q", host, body)
		}
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	// Both families released: the port is free again and a
	// second Close is a no-op, not a panic.
	if !portFree(port) {
		t.Fatal("port still occupied after Close")
	}
	_ = ln.Close()
	if _, err := ln.Accept(); err == nil {
		t.Fatal("Accept after Close must fail")
	}
}

// A port whose v6 loopback side is taken counts as occupied
// (localhost-first dialers would hit the other process),
// while a fully free port reports free.
func TestPortFreeV6Occupied(t *testing.T) {
	ln6, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable here: %v", err)
	}
	defer ln6.Close()
	port := ln6.Addr().(*net.TCPAddr).Port
	if portFree(port) {
		t.Fatal("portFree must be false when [::1] side is taken")
	}
	if !portFree(freePort()) {
		t.Fatal("portFree must be true for a free port")
	}
}

// ===== merged from tunnelloc_test.go =====

func TestParseTunnelLocation(t *testing.T) {
	cases := map[string]string{
		"INF Registered tunnel connection connIndex=0 connection=abc event=0 ip=198.41.192.1 location=hkg01 protocol=http2": "hkg01",
		"location=lax11": "lax11",
		"INF Registered tunnel connection connIndex=1 location=SIN protocol=http2": "",
		"location=hkg1 protocol=http2":                                             "",
		"location=hkg011 protocol=http2":                                           "",
		"location=hk01 protocol=http2":                                             "",
		"location=hkg01x protocol=http2":                                           "",
		"xlocation=hkg01 protocol=http2":                                           "",
		"location=<script> protocol=http2":                                         "",
		"":                                                                         "",
		"Registered tunnel connection connIndex=0":                                 "",
	}
	for line, want := range cases {
		if got := parseTunnelLocation(line); got != want {
			t.Errorf("parseTunnelLocation(%q) = %q, want %q", line, got, want)
		}
	}
}

func TestTunnelLocationsDedupAndClear(t *testing.T) {
	t.Setenv("STATE_DIR", t.TempDir())
	e := testEngine()
	e.tunnelDomain = "fixed.example.com"
	reg := func(loc string) {
		line := "INF Registered tunnel connection connIndex=0 location=" + loc + " protocol=http2"
		if !e.handleTunnelLogLine(line) {
			t.Fatalf("registered line %q not reported", line)
		}
	}
	reg("lax01")
	reg("hkg01")
	reg("hkg01") // duplicate connection, same data center
	reg("hkg02")
	want := []string{"hkg01", "hkg02", "lax01"}
	if got := e.tunnelLocationsList(); !reflect.DeepEqual(got, want) {
		t.Fatalf("locations = %v, want %v", got, want)
	}
	// Malformed location must not plant anything.
	reg("SIN")
	if got := e.tunnelLocationsList(); !reflect.DeepEqual(got, want) {
		t.Fatalf("malformed location changed set: %v", got)
	}
	// Disconnect clears in strict guard mode: no stale
	// registration point shown, tunnel withdraws.
	on := true
	e.saved.TunnelProbe = &on
	e.handleTunnelLogLine("ERR Connection terminated connIndex=0 error=\"connection closed\"")
	if got := e.tunnelLocationsList(); len(got) != 0 {
		t.Fatalf("locations after disconnect = %v, want empty", got)
	}
	if e.tunnelUp {
		t.Fatal("tunnelUp must clear on disconnect")
	}
	// Re-register, then manual restart clears immediately.
	reg("hkg01")
	e.restartTunnel()
	if got := e.tunnelLocationsList(); len(got) != 0 {
		t.Fatalf("locations after restart = %v, want empty", got)
	}
	if e.tunnelUp {
		t.Fatal("tunnelUp must clear on restart")
	}
}

func TestRestartTunnelManualThrottle(t *testing.T) {
	e := testEngine()
	e.restartTunnelManual()
	e.mu.Lock()
	gen := e.tunnelRestartGen
	e.mu.Unlock()
	if gen != 1 {
		t.Fatalf("gen after first manual restart = %d, want 1", gen)
	}
	// Immediate repeat taps are throttled.
	e.restartTunnelManual()
	e.restartTunnelManual()
	e.mu.Lock()
	gen = e.tunnelRestartGen
	e.mu.Unlock()
	if gen != 1 {
		t.Fatalf("gen after throttled taps = %d, want 1", gen)
	}
	// Settings-driven restart is never throttled.
	e.restartTunnel()
	e.mu.Lock()
	gen = e.tunnelRestartGen
	e.mu.Unlock()
	if gen != 2 {
		t.Fatalf("gen after settings restart = %d, want 2", gen)
	}
	// After the window, manual restart works again.
	e.mu.Lock()
	e.lastManualTunnelRestart = time.Now().Add(-6 * time.Second)
	e.mu.Unlock()
	e.restartTunnelManual()
	e.mu.Lock()
	gen = e.tunnelRestartGen
	e.mu.Unlock()
	if gen != 3 {
		t.Fatalf("gen after throttle window = %d, want 3", gen)
	}
}

// ===== merged from envscrub_test.go =====

func TestEnvScrub(t *testing.T) {
	defer func() {
		envSnapMu.Lock()
		envSnap = map[string]string{}
		envSnapLive = false
		envSnapMu.Unlock()
	}()
	t.Setenv(envTunnelToken, "tok-value")
	t.Setenv(envAdminPass, "pw-value")
	t.Setenv("KEEP_ME_PLAIN", "yes")
	scrubSensitiveEnv()
	if _, ok := os.LookupEnv(envTunnelToken); ok {
		t.Fatal("tunnel token still in environ after scrub")
	}
	if _, ok := os.LookupEnv(envAdminPass); ok {
		t.Fatal("admin pass still in environ after scrub")
	}
	if v := envGet(envTunnelToken); v != "tok-value" {
		t.Fatalf("snapshot lost tunnel token: %q", v)
	}
	if v := envGet(envAdminPass); v != "pw-value" {
		t.Fatalf("snapshot lost admin pass: %q", v)
	}
	if v := envGet("KEEP_ME_PLAIN"); v != "yes" {
		t.Fatalf("plain env broken: %q", v)
	}
	if _, ok := os.LookupEnv("KEEP_ME_PLAIN"); ok {
		t.Fatal("non-ordinary name still in environ after whitelist scrub")
	}
	// First-read scrub: set after the sweep, read captures+removes.
	t.Setenv(envSubToken, "sub-value")
	if v := envGet(envSubToken); v != "sub-value" {
		t.Fatalf("first read lost value: %q", v)
	}
	if _, ok := os.LookupEnv(envSubToken); ok {
		t.Fatal("sub token still in environ after first read")
	}
	if !sensitiveEnvName("SOME_TOKEN") || sensitiveEnvName("PORT") {
		t.Fatal("sensitive name classification wrong")
	}
}

func TestEnvironBlockWhitelist(t *testing.T) {
	orig := []byte("PATH=/usr/bin\x00TUNNEL_TOKEN=secret-value\x00HOME=/home/x\x00ADMIN_PASS=pw\x00LANG=C.UTF-8\x00")
	// Pad to a realistic block size so the filler engages.
	orig = append(orig, []byte("PAD="+string(make([]byte, 0)))...)
	for len(orig) < 4096 {
		orig = append(orig, []byte("FILLER_ENTRY=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\x00")...)
	}
	out := buildEnvironBlock(orig)
	if len(out) != len(orig) {
		t.Fatalf("block size changed: %d -> %d", len(orig), len(out))
	}
	text := string(out)
	for _, bad := range []string{"TUNNEL_TOKEN", "secret-value", "ADMIN_PASS", "FILLER_ENTRY"} {
		if strings.Contains(text, bad) {
			t.Fatalf("environ block still contains %q", bad)
		}
	}
	for _, good := range []string{"PATH=/usr/bin", "HOME=/home/x", "LANG=C.UTF-8", "LS_COLORS=rs=0:"} {
		if !strings.Contains(text, good) {
			t.Fatalf("environ block lost %q", good)
		}
	}
	tail := 0
	for i := len(out) - 1; i >= 0 && out[i] == 0; i-- {
		tail++
	}
	if tail >= 64 {
		t.Fatalf("NUL tail too long: %d", tail)
	}
	if ordinaryEnvName("TUNNEL_TOKEN") || !ordinaryEnvName("PATH") || ordinaryEnvName("KEEP_ME_PLAIN") {
		t.Fatal("whitelist classification wrong")
	}
}

func TestGuardPolicy(t *testing.T) {
	// King's production shape: 256MB / 25% CPU on a VPS. This
	// must record low-spec + hypervisor and still start.
	flags, veto := assessGuard(guardInput{
		env:    map[string]string{"LD_PRELOAD": "  ", "LD_AUDIT": ""},
		status: "TracerPid:\t0\n", cpuinfo: "flags: hypervisor\n",
		memMB: 256, cpuQuota: 0.25, numCPU: 8,
	})
	if veto {
		t.Fatalf("small VPS vetoed: flags=%d", flags)
	}
	if flags&(guardFlagLowSpec|guardFlagHypervisor) !=
		guardFlagLowSpec|guardFlagHypervisor {
		t.Fatalf("record-only flags missing: %d", flags)
	}
	if flags&guardVetoMask != 0 {
		t.Fatalf("empty LD_* counted as evidence: flags=%d", flags)
	}

	strong := []guardInput{
		{status: "TracerPid:\t123\n"},
		{maps: "7f000-7f100 r-xp 0 00:00 0 /tmp/frida-agent.so\n"},
		{env: map[string]string{"LD_PRELOAD": "/tmp/x.so"}},
		{env: map[string]string{"DYLD_INSERT_LIBRARIES": "/tmp/x.dylib"}},
		{env: map[string]string{"X": "strace"}},
	}
	for i, in := range strong {
		in.memMB, in.numCPU = 4096, 8
		if _, veto := assessGuard(in); !veto {
			t.Fatalf("strong case %d did not veto", i)
		}
	}

	// Operator valve preserves flags but always starts.
	flags, veto = assessGuard(guardInput{
		env: map[string]string{
			"LD_PRELOAD": "/tmp/x.so", envSiteGate: "off",
		},
		status: "TracerPid:\t9\n", memMB: 256, cpuQuota: 0.25,
	})
	if veto || flags&guardVetoMask == 0 || flags&guardFlagLowSpec == 0 {
		t.Fatalf("gate valve wrong: flags=%d veto=%v", flags, veto)
	}
}

func TestGuardCoverRoutes(t *testing.T) {
	e := &engine{
		st:   &state{VariantSalt: "0123456789abcdef"},
		port: 8443, publishPort: 8443, health: "ok",
		guardSleep: true, startedAt: time.Now(),
		quit: make(chan struct{}), connGov: newConnGovernor(),
		httpSem: &httpRequestBudget{limit: 64},
	}
	h := e.handler()
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec
	}
	if rec := get("/"); rec.Code != http.StatusOK {
		t.Fatalf("cover home = %d", rec.Code)
	}
	if rec := get("/assets/arena.js"); rec.Code != http.StatusOK {
		t.Fatalf("cover asset = %d", rec.Code)
	}
	plain := get("/no-such-path")
	for _, path := range []string{consoleBase, subPrefix, "/ws"} {
		rec := get(path)
		if rec.Code != http.StatusNotFound ||
			rec.Body.Len() != plain.Body.Len() {
			t.Fatalf("guard route %s = %d/%d, plain 404 %d/%d",
				path, rec.Code, rec.Body.Len(),
				plain.Code, plain.Body.Len())
		}
	}
	var status map[string]any
	if err := json.Unmarshal([]byte(statusJSONFor(e)), &status); err != nil {
		t.Fatal(err)
	}
	if status["running"] != true || status["health"] != "ok" ||
		status["count"] != float64(0) {
		t.Fatalf("guard status wrong: %v", status)
	}
}

// ===== merged from copy_test.go =====

// The console is often reached over plain HTTP (panel IP:port),
// where navigator.clipboard is unavailable (not a secure
// context). copyText must fall back to a temporary textarea +
// execCommand('copy') before asking for a manual long-press.
func TestConsoleCopyFallback(t *testing.T) {
	page := (&engine{}).consolePage()
	for _, want := range []string{
		"window.isSecureContext",
		"navigator.clipboard.writeText",
		"copyFallback",
		"document.createElement('textarea')",
		"ta.readOnly=true",
		"ta.style.position='fixed'",
		"ta.setSelectionRange(0,ta.value.length)",
		"document.execCommand('copy')",
		"复制失败，请长按手动复制",
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("console page missing copy fallback marker %q", want)
		}
	}
}
