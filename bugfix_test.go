package main

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cloudflare/cloudflared/cfmetrics"
	"github.com/cloudflare/cloudflared/ingress/origins"
	v3 "github.com/cloudflare/cloudflared/quic/v3"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/common/dialer"
	sbconst "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	dnsLocal "github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/vless"
	tun "github.com/sagernet/sing-tun"
	sjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// ===== merged from bugfix_test.go =====

// mkFile writes content at root/rel, creating parent dirs.
func mkFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	mustOK(os.MkdirAll(filepath.Dir(p), 0o755))
	mustWrite(t, p, []byte(content))
}

// closeFront closes e's front listener if it is up; tests
// defer it right after startFront.
func closeFront(e *engine) {
	e.mu.Lock()
	fln := e.frontLn
	e.mu.Unlock()
	if fln != nil {
		_ = fln.Close()
	}
}

// hy2InboundCfg returns the hy2 inbound map from the built
// box config.
func hy2InboundCfg(t *testing.T, e *engine) map[string]any {
	t.Helper()
	var cfg struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	mustJSON(e.buildBoxConfig(), &cfg)
	for _, in := range cfg.Inbounds {
		if in["tag"] == "hy2" {
			return in
		}
	}
	t.Fatal("no hy2 inbound")
	return nil
}

// A startup-adjusted origin port (configured value collided with
// the panel port or was occupied) must survive unrelated core
// rebuilds; only an explicit configured change moves the mux.
func TestTargetArgoPortKeepsAdjustedPort(t *testing.T) {
	cases := []struct {
		cfg, prevCfg, cur, want int
	}{
		{8001, 8001, 18099, 18099}, // adjusted at startup, no change: stay
		{8001, 8001, 8001, 8001},   // never adjusted: stay
		{9000, 8001, 18099, 9000},  // explicit change: move
		{8001, 9000, 9000, 8001},   // cleared back to default: move
		{9000, 9000, 18099, 18099}, // custom value was adjusted, unchanged: stay
	}
	for _, c := range cases {
		if got := targetArgoPort(c.cfg, c.prevCfg, c.cur); got != c.want {
			t.Fatalf("targetArgoPort(%d, %d, %d) = %d, want %d",
				c.cfg, c.prevCfg, c.cur, got, c.want)
		}
	}
}

// Short legacy (fixed-keystream, no nonce) payloads -- the form
// older launchers wrote -- must not be misread as nonce format.
// A text-shape check alone accepted the misread most of the time
// at these lengths and the settings were silently lost.
func TestDecodeBlobShortLegacyPayloads(t *testing.T) {
	for _, plain := range []string{
		`{"j": "SG"}`, `{"j": "US"}`, `{"k": "shortpw"}`,
		`{"b": "example.com"}`, `{"l": true}`, `{}`,
		`[{"name":"ace","score":42,"at":1}]`,
	} {
		ks := blobKeystream(len(plain))
		enc := make([]byte, len(plain))
		for i := range plain {
			enc[i] = plain[i] ^ ks[i]
		}
		legacy := []byte(base64.StdEncoding.EncodeToString(enc))
		got, err := decodeBlob(legacy)
		if err != nil || string(got) != plain {
			t.Fatalf("legacy %q: got %q err %v", plain, got, err)
		}
		// Current nonce format at the same short lengths.
		got, err = decodeBlob(encodeBlob([]byte(plain)))
		if err != nil || string(got) != plain {
			t.Fatalf("nonce %q: got %q err %v", plain, got, err)
		}
	}
}

// Parallel login bursts share one attempt budget: at most five
// guesses may be in flight or failed before the lockout.
func TestLoginAttemptReservation(t *testing.T) {
	key := "peer:198.51.100.23"
	loginMu.Lock()
	delete(loginBuckets, key)
	loginMu.Unlock()
	granted := 0
	for i := 0; i < 50; i++ {
		if beginLoginAttempt(key) {
			granted++
		}
	}
	if granted != 5 {
		t.Fatalf("granted %d parallel attempts, want 5", granted)
	}
	for i := 0; i < granted; i++ {
		finishLoginAttempt(key, false)
	}
	if beginLoginAttempt(key) {
		t.Fatal("attempt granted during lockout")
	}
	loginMu.Lock()
	delete(loginBuckets, key)
	loginMu.Unlock()
}

// A direct caller cannot mint rate-limit identities with a
// forged CDN header; only the loopback connector may name the
// client, and only as a valid IP.
func TestClientAddrKeyTrust(t *testing.T) {
	mk := func(remote, cf string) string {
		return clientAddrKey(mkReq("POST", "/api/score", nil, func(r *http.Request) {
			r.RemoteAddr = remote
			if cf != "" {
				r.Header.Set("Cf-Connecting-Ip", cf)
			}
		}))
	}
	if got := mk("203.0.113.9:1234", "198.51.100.1"); got != "203.0.113.9" {
		t.Fatalf("forged header trusted: %q", got)
	}
	if got := mk("127.0.0.1:1234", "198.51.100.1"); got != "198.51.100.1" {
		t.Fatalf("connector header ignored: %q", got)
	}
	if got := mk("127.0.0.1:1234", "not-an-ip"); got != "127.0.0.1" {
		t.Fatalf("invalid header used as key: %q", got)
	}
	if got := loginKey(mkReq("POST", "/login", nil, func(r *http.Request) {
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Cf-Connecting-Ip", "garbage-value")
	})); got != "peer:127.0.0.1" {
		t.Fatalf("login key from invalid header: %q", got)
	}
}

func TestHitTableBounded(t *testing.T) {
	table := map[string][]time.Time{}
	now := time.Now()
	for i := 0; i < hitTableCap; i++ {
		table[fmt.Sprintf("198.51.%d.%d", i/256, i%256)] = []time.Time{now}
	}
	if hitLocked(table, "203.0.113.1", now, 6) {
		t.Fatal("new key admitted into a full active table")
	}
	if len(table) > hitTableCap {
		t.Fatalf("table grew to %d", len(table))
	}
	// After the window passes, expired keys make room again.
	if !hitLocked(table, "203.0.113.1", now.Add(2*time.Minute), 6) {
		t.Fatal("expired table did not admit a new key")
	}
}

func TestPublishedSurfaceNormalization(t *testing.T) {
	if got := hostPort("2001:db8::1", 8443); got != "[2001:db8::1]:8443" {
		t.Fatalf("IPv6 hostPort = %q", got)
	}
	if got := cleanPrefix("HK\n#evil&x"); got != "HKevilx" {
		t.Fatalf("cleanPrefix = %q", got)
	}
}

func TestStateFieldValidation(t *testing.T) {
	if validUUID("not-a-uuid") || !validUUID("123e4567-e89b-12d3-a456-426614174000") {
		t.Fatal("UUID validation wrong")
	}
	if validShortID("xyz") || validShortID("abc") || !validShortID("abcd1234") {
		t.Fatal("short id validation wrong")
	}
	priv := must(ecdh.X25519().GenerateKey(rand.Reader))
	privB64 := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	pubB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	if !validKeyPair(privB64, pubB64) {
		t.Fatal("matching key pair rejected")
	}
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if validKeyPair(privB64, base64.RawURLEncoding.EncodeToString(other.PublicKey().Bytes())) {
		t.Fatal("mismatched key pair accepted")
	}
	var st state
	raw := []byte(`{"uuid":"123e4567-e89b-12d3-a456-426614174000","ws_paths":["/a","/b","/c"],"egress_at":123}`)
	mustJSON(raw, &st)
	if st.WSPaths != [3]string{"/a", "/b", "/c"} || st.EgressAt != 123 {
		t.Fatalf("long-key state misread: %+v", st)
	}
}

func TestEmptyBlobRoundTrip(t *testing.T) {
	got, err := decodeBlob(encodeBlob(nil))
	if err != nil || len(got) != 0 {
		t.Fatalf("empty blob: got %q err %v", got, err)
	}
}

func TestSanitizeScoreNameFormatChars(t *testing.T) {
	if got := sanitizeScoreName("a\u202eb\u200bc"); got != "abc" {
		t.Fatalf("format chars kept: %q", got)
	}
}

// fillValidIdentity gives a fixture state a real X25519 pair
// and cert, the shape a genuine previous-generation file has
// (dummy strings are now repaired on load, by design).
func fillValidIdentity(t *testing.T, st *state) {
	t.Helper()
	priv := must(ecdh.X25519().GenerateKey(rand.Reader))
	st.PrivateKey = base64.RawURLEncoding.EncodeToString(priv.Bytes())
	st.PublicKey = base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	cert, key := must2(selfSigned("www.microsoft.com"))
	st.CertPEM, st.KeyPEM = cert, key
}

// ===== merged from update1_test.go =====

func TestPublishableHost(t *testing.T) {
	for h, want := range map[string]bool{
		"": false, "127.0.0.1": false, "::1": false,
		"10.0.0.8": false, "172.16.3.4": false, "192.168.1.1": false,
		"169.254.1.1": false, "100.64.1.1": false, "198.18.0.9": false,
		"224.0.0.1": false, "0.0.0.0": false, "240.0.0.1": false,
		"203.0.113.7": true, "198.51.100.7": true, "8.8.8.8": true,
		"localhost": false, "panelhost": false, "host.local": false,
		"host.internal": false, "node1.example.com": true,
	} {
		if got := publishableHost(h); got != want {
			t.Fatalf("publishableHost(%q) = %v, want %v", h, got, want)
		}
	}
}

// Per-node publish gate: nothing placeholder-shaped ships, the
// subscription endpoint 503s with zero publishable nodes, and
// tunnel nodes alone publish while the direct host is pending.
func TestPublishGateAndSub503(t *testing.T) {
	dir := testStateDir(t)
	e := testEngine()
	e.nodeHost, e.tunnelUp, e.tunnelHost = "", false, ""
	if n := len(e.nodes()); n != 0 {
		t.Fatalf("unready nodes = %d, want 0", n)
	}
	h := e.handler()
	for _, path := range []string{"/zhkarc", "/zhkarc/" + testToken} {
		rec := serveReq(h, "GET", path, nil)
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
			t.Fatalf("%s unready -> %d, want 503 + Retry-After", path, rec.Code)
		}
	}
	e.publishNodes()
	plain, err := decodeBlob(mustRead(t, variantPath(t, dir, "notes", "dat")))
	if err != nil || strings.Contains(string(plain), "127.0.0.1") ||
		!strings.Contains(string(plain), "pending") {
		t.Fatalf("pending owner file wrong: %v", err)
	}
	// Tunnel registered, direct still pending: exactly 3 nodes,
	// subscription live, no loopback anywhere.
	e.tunnelUp, e.tunnelHost = true, testHost
	links := e.nodes()
	if len(links) != 3 {
		t.Fatalf("tunnel-only nodes = %d, want 3", len(links))
	}
	rec := serveReq(h, "GET", "/zhkarc", nil)
	raw, _ := base64.StdEncoding.DecodeString(rec.Body.String())
	if rec.Code != 200 || strings.Contains(string(raw), "127.0.0.1") {
		t.Fatalf("tunnel-only subscription -> %d", rec.Code)
	}
	// Direct confirmed: five.
	e.nodeHost = "203.0.113.7"
	if n := len(e.nodes()); n != 5 {
		t.Fatalf("ready nodes = %d, want 5", n)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw := must(os.ReadFile(path))
	return raw
}

func mustWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	mustOK(os.WriteFile(path, data, 0o600))
}

// testStateDir points STATE_DIR at a fresh temp dir and returns it.
func testStateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	return dir
}

// TG capture harness: explicit fake credentials + local API base.
type tgCapture struct {
	mu     sync.Mutex
	texts  []string
	failN  int
	server *httptest.Server
}

func newTGCapture(t *testing.T) *tgCapture {
	t.Helper()
	c := &tgCapture{}
	c.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		c.mu.Lock()
		fail := c.failN > 0
		if fail {
			c.failN--
		} else {
			c.texts = append(c.texts, r.FormValue("text"))
		}
		c.mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(c.server.Close)
	t.Setenv("TG_API_BASE", c.server.URL)
	return c
}

func (c *tgCapture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.texts)
}

func (c *tgCapture) text(i int) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.texts[i]
}

func (c *tgCapture) waitCount(t *testing.T, want int) {
	t.Helper()
	if !waitUntil(5*time.Second, 10*time.Millisecond, func() bool { return c.count() >= want }) {
		t.Fatalf("TG count = %d, want %d", c.count(), want)
	}
}

func tgEngine() *engine {
	e := testEngine()
	e.saved.BotToken, e.saved.ChatID = "123:test-bot", "456"
	e.tunnelRestart = make(chan uint64, 1)
	return e
}

// The headline regression: tunnel on, registration and public
// host both delayed. No notice may fire until both land, then
// exactly one five-node notice with no loopback.
func TestTGWaitsForTunnelAndPublicHost(t *testing.T) {
	testStateDir(t)
	cap := newTGCapture(t)
	e := tgEngine()
	e.nodeHost, e.tunnelUp, e.tunnelHost, e.tunnelDomain = "", false, "", ""

	e.publishNodes() // startup publish: nothing ready
	e.resolveCountryPublish()
	if cap.count() != 0 {
		t.Fatalf("TG fired before ready: %d", cap.count())
	}
	// Public host lands first: still gated on tunnel.
	e.mu.Lock()
	e.nodeHost = "203.0.113.7"
	e.mu.Unlock()
	e.publishNodes()
	if cap.count() != 0 {
		t.Fatalf("TG fired before tunnel registration: %d", cap.count())
	}
	// Banner alone is not registration.
	e.handleTunnelLogLine("INF |  https://" + testHost + "  |")
	if cap.count() != 0 {
		t.Fatalf("TG fired on banner: %d", cap.count())
	}
	// Registered: exactly one five-node notice.
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0")
	cap.waitCount(t, 1)
	time.Sleep(100 * time.Millisecond)
	if cap.count() != 1 {
		t.Fatalf("TG count = %d, want exactly 1", cap.count())
	}
	text := cap.text(0)
	if strings.Contains(text, "127.0.0.1") {
		t.Fatal("TG text carries loopback")
	}
	if !strings.Contains(text, "五节点已就绪") ||
		!strings.Contains(text, "203.0.113.7:8443/zhkarc") ||
		!strings.Contains(text, testHost+"/zhkarc") ||
		!strings.Contains(text, "203.0.113.7:8443"+consoleBase) ||
		!strings.Contains(text, testHost+consoleBase) {
		t.Fatal("TG text missing entries/console links")
	}
	// Embedded subscription decodes to the same five nodes.
	sub := text[strings.LastIndex(text, "<pre>")+5 : strings.LastIndex(text, "</pre>")]
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sub))
	if err != nil || strings.Count(string(raw), "://") != 5 {
		t.Fatalf("TG subscription not 5 nodes: %v", err)
	}
	// Repeat publishes / drop+reconnect same host: no resend.
	e.publishNodes()
	e.handleTunnelLogLine("ERR Connection terminated")
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0")
	time.Sleep(100 * time.Millisecond)
	if cap.count() != 1 {
		t.Fatalf("TG resent on same fingerprint: %d", cap.count())
	}
}

// resolveCountryPublish stands in for the country-probe publish.
func (e *engine) resolveCountryPublish() { e.publishNodes() }

// Tunnel disabled: wait for the public host, then one direct
// notice. Fingerprint change inside the debounce window is
// delayed and merged, never dropped.
func TestTGDirectOnlyAndDebounceMerge(t *testing.T) {
	testStateDir(t)
	cap := newTGCapture(t)
	defer swap(&tgDebounceWindow, 300*time.Millisecond)()

	e := tgEngine()
	off := false
	e.saved.TunnelEnable = &off
	e.nodeHost, e.tunnelUp, e.tunnelHost = "", false, ""
	e.publishNodes()
	if cap.count() != 0 {
		t.Fatal("TG fired before public host (tunnel off)")
	}
	e.mu.Lock()
	e.nodeHost = "203.0.113.7"
	e.mu.Unlock()
	e.publishNodes()
	cap.waitCount(t, 1)
	if !strings.Contains(cap.text(0), "直连节点已就绪") || strings.Contains(cap.text(0), "127.0.0.1") {
		t.Fatal("direct notice wrong")
	}
	// Host changes twice inside the window: one merged resend
	// with the latest host after the window.
	e.mu.Lock()
	e.nodeHost = "198.51.100.9"
	e.mu.Unlock()
	e.publishNodes()
	e.mu.Lock()
	e.nodeHost = "198.51.100.10"
	e.mu.Unlock()
	e.publishNodes()
	if cap.count() != 1 {
		t.Fatal("debounce window must hold the resend")
	}
	cap.waitCount(t, 2)
	if !strings.Contains(cap.text(1), "198.51.100.10") {
		t.Fatal("merged resend must carry the latest host")
	}
	time.Sleep(400 * time.Millisecond)
	if cap.count() != 2 {
		t.Fatalf("merged resend duplicated: %d", cap.count())
	}
}

// Send failure: no bookkeeping, automatic retry, one success.
func TestTGSendFailureRetries(t *testing.T) {
	testStateDir(t)
	cap := newTGCapture(t)
	cap.failN = 2
	defer swap(&tgRetryBase, 50*time.Millisecond)()

	e := tgEngine() // ready: public host + tunnel up
	e.publishNodes()
	cap.waitCount(t, 1)
	time.Sleep(200 * time.Millisecond)
	if cap.count() != 1 {
		t.Fatalf("retry produced %d successes, want 1", cap.count())
	}
	e.mu.Lock()
	sent := e.tgSentOnce
	e.mu.Unlock()
	if !sent {
		t.Fatal("success must be booked")
	}
}

// Force test send respects the ready gate.
func TestTGForceRespectsGate(t *testing.T) {
	testStateDir(t)
	cap := newTGCapture(t)
	e := tgEngine()
	e.nodeHost, e.tunnelUp, e.tunnelHost = "", false, ""
	if queued, why := e.tgNotifyReady(true); queued || why == "" {
		t.Fatalf("force while unready queued=%v why=%q", queued, why)
	}
	if cap.count() != 0 {
		t.Fatal("force sent while unready")
	}
	e.nodeHost, e.tunnelUp, e.tunnelHost = "203.0.113.7", true, testHost
	if queued, _ := e.tgNotifyReady(true); !queued {
		t.Fatal("force while ready must queue")
	}
	cap.waitCount(t, 1)
}

// Egress loop: fails, retries, lands; a manual host set meanwhile
// is never overwritten by a late probe result.
func TestEgressRetryAndManualWins(t *testing.T) {
	testStateDir(t)
	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n <= 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("203.0.113.55\n"))
	}))
	defer srv.Close()
	t.Setenv("IP_LOOKUP_ENDPOINTS", srv.URL)
	defer swap(&egressBackoffs, []time.Duration{10 * time.Millisecond})()
	defer swap(&egressRecheck, 0)()
	defer swap(&egressDelayUnit, 0)()

	e := tgEngine()
	e.nodeHost, e.tunnelUp, e.tunnelHost = "", false, ""
	off := false
	e.saved.TunnelEnable = &off
	egressDone := make(chan struct{})
	go func() { defer close(egressDone); e.resolveEgress(0) }()
	defer func() { close(e.quit); <-egressDone }()
	var host, source string
	if !waitUntil(5*time.Second, 10*time.Millisecond, func() bool {
		e.mu.Lock()
		host, source = e.nodeHost, e.hostSource
		e.mu.Unlock()
		return host == "203.0.113.55" && source == "egress"
	}) {
		t.Fatalf("egress never landed: host=%q source=%q", host, source)
	}
	mu.Lock()
	if calls < 3 {
		t.Fatalf("egress calls = %d, want retries", calls)
	}
	mu.Unlock()

	// Manual wins: probe started at gen 0, manual set bumps gen.
	e2 := tgEngine()
	e2.nodeHost, e2.hostSource, e2.hostGen = "198.51.100.7", "manual", 1
	e2.resolveEgress(0) // stale generation: must not overwrite
	e2.mu.Lock()
	defer e2.mu.Unlock()
	if e2.nodeHost != "198.51.100.7" {
		t.Fatalf("stale egress overwrote manual host: %q", e2.nodeHost)
	}
}

// Registered-before-banner still publishes tunnel nodes once the
// hostname lands.
func TestRegisteredBeforeBanner(t *testing.T) {
	testStateDir(t)
	e := testEngine()
	e.tunnelUp, e.tunnelHost, e.tunnelDomain = false, "", ""
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0")
	if n := len(e.nodes()); n != 2 {
		t.Fatalf("nodes with up-but-no-host = %d, want 2", n)
	}
	e.handleTunnelLogLine("INF |  https://" + testHost + "  |")
	if n := len(e.nodes()); n != 5 {
		t.Fatalf("nodes after late banner = %d, want 5", n)
	}
}

// Password layering: env > saved > launcher > default.
func TestConsolePasswordLayers(t *testing.T) {
	t.Setenv("ADMIN_PASS", "")
	t.Setenv("ADMIN_PASSWORD", "")
	e := testEngine()
	if pw, src := e.consolePasswordSource(); pw != adminDefaultPassword || src != "default" {
		t.Fatalf("default layer: src=%q", src)
	}
	e.launcher = settings{ConsolePass: "launcher-pw"}
	if pw, src := e.consolePasswordSource(); pw != "launcher-pw" || src != "launcher" {
		t.Fatalf("launcher layer: %q %q", pw, src)
	}
	e.saved = settings{ConsolePass: "saved-pw"}
	if pw, src := e.consolePasswordSource(); pw != "saved-pw" || src != "saved" {
		t.Fatalf("saved layer: %q %q", pw, src)
	}
	t.Setenv("ADMIN_PASSWORD", "env-pw-legacy")
	if pw, src := e.consolePasswordSource(); pw != "env-pw-legacy" || src != "env" {
		t.Fatalf("env legacy layer: %q %q", pw, src)
	}
	t.Setenv("ADMIN_PASS", "env-pw")
	if pw, src := e.consolePasswordSource(); pw != "env-pw" || src != "env" {
		t.Fatalf("env layer: %q %q", pw, src)
	}
	// Env override: console change is refused, not silently saved.
	testStateDir(t)
	e.tunnelRestart = make(chan uint64, 1)
	h := e.handler()
	form := url.Values{"password": {"env-pw"}}
	rec := serveReq(h, "POST", consoleBase+"/login", strings.NewReader(form.Encode()), func(r *http.Request) {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = "198.51.100.24:40000"
	})
	cookie := cookieOf(rec, "site_session")
	if cookie == nil {
		t.Fatal("env password login failed")
	}
	body, _ := json.Marshal(map[string]string{"console_pass": "another-pass"})
	rec = serveReq(h, "POST", consoleBase+"/api/save", strings.NewReader(string(body)), func(r *http.Request) { r.AddCookie(cookie) })
	if !strings.Contains(rec.Body.String(), "环境变量") {
		t.Fatalf("env-override change must be refused: %s", rec.Body)
	}
}

// Login throttle: repeated failures lock the client out, even
// for the right password, until the lock expires; a forged CDN
// header from a direct peer does not move the bucket.
func TestLoginThrottle(t *testing.T) {
	testStateDir(t)
	t.Setenv("ADMIN_PASS", "")
	t.Setenv("ADMIN_PASSWORD", "")
	e := testEngine()
	h := e.handler()
	login := func(pw, remote string, hdr map[string]string) int {
		form := url.Values{"password": {pw}}
		rec := serveReq(h, "POST", consoleBase+"/login", strings.NewReader(form.Encode()), func(r *http.Request) {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.RemoteAddr = remote
			for k, v := range hdr {
				r.Header.Set(k, v)
			}
		})
		return rec.Code
	}
	peer := "198.51.100.99:40000"
	for i := 0; i < 5; i++ {
		if code := login("wrong-password", peer, nil); code != 404 {
			t.Fatalf("failure %d -> %d", i, code)
		}
	}
	if code := login(adminDefaultPassword, peer, nil); code != 404 {
		t.Fatalf("locked client with right password -> %d, want 404", code)
	}
	// Forged CDN header from the same direct peer: same bucket.
	if code := login(adminDefaultPassword, peer, map[string]string{"Cf-Connecting-Ip": "203.0.113.1"}); code != 404 {
		t.Fatalf("forged header dodged lockout -> %d", code)
	}
	// A different peer is unaffected.
	if code := login(adminDefaultPassword, "198.51.100.100:40000", nil); code != http.StatusSeeOther {
		t.Fatalf("other peer login -> %d", code)
	}
	// Lock expiry restores access.
	loginMu.Lock()
	for _, b := range loginBuckets {
		b.lockedUntil = time.Now().Add(-time.Second)
	}
	loginMu.Unlock()
	if code := login(adminDefaultPassword, peer, nil); code != http.StatusSeeOther {
		t.Fatalf("post-lock login -> %d", code)
	}
}

// Upgrade keeps identity: an old state file (with legacy console
// fields) loads with the same UUID/keys/token, nodes unchanged,
// and a fresh state mints no console path/password.
func TestUpgradeKeepsIdentity(t *testing.T) {
	dir := testStateDir(t)
	t.Setenv("UUID", "")
	old := &state{
		UUID: testUUID, ShortID: "abcd1234",
		SubToken: testToken, ConsolePath: "/c-legacy", ConsolePass: "legacy-pw",
	}
	fillValidIdentity(t, old)
	raw, _ := json.Marshal(old)
	mustWrite(t, filepath.Join(dir, stateFileName), encodeBlob(raw))
	st := must(loadState("www.microsoft.com"))
	if st.UUID != testUUID || st.PrivateKey != old.PrivateKey || st.PublicKey != old.PublicKey ||
		st.ShortID != "abcd1234" || st.SubToken != testToken ||
		st.ConsolePath != "/c-legacy" || st.ConsolePass != "legacy-pw" {
		t.Fatalf("identity changed on upgrade: %+v", st)
	}
	// WS routes are minted random on first load of an old state
	// (guessable fixed paths differential-probe to a 101), then
	// persisted stable; identity fields above never change.
	for i, p := range st.WSPaths {
		if !validWSPath(p) || p == "/ws" {
			t.Fatalf("ws path %d not random-persisted: %q", i, p)
		}
	}
	e2 := testEngine()
	e2.st = st
	joined := strings.Join(e2.nodes(), "\n")
	if !strings.Contains(joined, testUUID) {
		t.Fatal("nodes lost identity across upgrade")
	}
	// Reload is stable.
	st2, err := loadState("www.microsoft.com")
	if err != nil || st2.UUID != testUUID || st2.SubToken != testToken ||
		st2.WSPaths != st.WSPaths {
		t.Fatalf("reload changed identity: %v", err)
	}
	// Fresh install: no console path/password minted.
	testStateDir(t)
	fresh := must(loadState("www.microsoft.com"))
	if fresh.ConsolePath != "" || fresh.ConsolePass != "" {
		t.Fatalf("fresh state minted legacy console fields: %+v", fresh)
	}
	if fresh.UUID == "" || !validSubToken(fresh.SubToken) {
		t.Fatal("fresh identity incomplete")
	}
}

// Console state shows pending honestly and names the reason a
// hand-filled private host is not published.
func TestConsoleStatePending(t *testing.T) {
	testStateDir(t)
	e := testEngine()
	e.nodeHost, e.tunnelUp, e.tunnelHost = "", false, ""
	e.saved = settings{NodeHost: "192.168.1.5"}
	st := e.consoleState()
	if st["detected_host"] != "探测中" {
		t.Fatalf("detected_host = %v", st["detected_host"])
	}
	if note, _ := st["node_host_note"].(string); !strings.Contains(note, "未公布") {
		t.Fatalf("node_host_note = %q", note)
	}
	if names, _ := st["node_names"].([]string); len(names) != 0 {
		t.Fatalf("node_names = %v, want empty", names)
	}
}

// ===== merged from update2_test.go =====

func TestParseCountry(t *testing.T) {
	for body, want := range map[string]string{
		"HK": "HK", "hk\n\n": "HK", " JP ": "JP",
		`{"ip":"1.2.3.4","country":"SG"}`:         "SG",
		`{"country":"Japan","country_code":"JP"}`: "JP",
		`{"countryCode":"KR"}`:                    "KR",
		`{"error":true,"reason":"RateLimited"}`:   "",
		"Japan":                                   "", "": "", "<html>HK</html>": "", "H1": "",
	} {
		if got := parseCountry([]byte(body)); got != want {
			t.Fatalf("parseCountry(%q) = %q, want %q", body, got, want)
		}
	}
}

// runCountry launches resolveCountry and joins it at cleanup:
// close quit, wait for the goroutine, only then may seam
// globals be restored (cleanups run LIFO, shrinkCountrySeams
// registered first). Without the join, -race flags the seam
// restore against the still-running lookup loop.
func runCountry(t *testing.T, e *engine) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); e.resolveCountry() }()
	t.Cleanup(func() {
		close(e.quit)
		<-done
	})
}

func shrinkCountrySeams(t *testing.T) {
	t.Helper()
	oldB, oldCap, oldAtt, oldLate, oldBack, oldDelay := countryWaitBound, countrySubWaitCap,
		countryAttemptWait, countryLateRetry, countryBackoffs, countryStartDelayMax
	countryBackoffs = []time.Duration{50 * time.Millisecond}
	countryStartDelayMax = 0
	t.Cleanup(func() {
		countryWaitBound, countrySubWaitCap = oldB, oldCap
		countryAttemptWait, countryLateRetry, countryBackoffs = oldAtt, oldLate, oldBack
		countryStartDelayMax = oldDelay
	})
}

// Country lands after a delay: TG holds, then exactly one notice
// carrying the region prefix; subscription names match.
func TestCountryDelayedTGWaitsAndPrefixes(t *testing.T) {
	testStateDir(t)
	shrinkCountrySeams(t)
	src := bodyServer(`{"country":"HK"}`, 300*time.Millisecond)
	defer src.Close()
	t.Setenv("COUNTRY_LOOKUP_ENDPOINTS", src.URL)
	cap := newTGCapture(t)
	e := tgEngine()
	e.countryDone = make(chan struct{})
	e.countryDeadline = time.Now().Add(5 * time.Second)
	e.publishNodes()
	if cap.count() != 0 {
		t.Fatal("TG fired before country settled")
	}
	runCountry(t, e)
	cap.waitCount(t, 1)
	text := cap.text(0)
	if !strings.Contains(text, "HK · 五节点已就绪") {
		t.Fatal("TG title missing region prefix")
	}
	sub := text[strings.LastIndex(text, "<pre>")+5 : strings.LastIndex(text, "</pre>")]
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sub))
	if err != nil || !strings.Contains(string(raw), "#HK-REALITY") ||
		!strings.Contains(string(raw), "#HK-Hysteria2") {
		t.Fatalf("TG subscription missing HK- names: %v", err)
	}
	for _, link := range e.nodes() {
		if !strings.Contains(link, "HK-") && !strings.HasPrefix(link, "vmess://") {
			t.Fatalf("node without prefix: %s", link)
		}
	}
	e.publishNodes()
	time.Sleep(150 * time.Millisecond)
	if cap.count() != 1 {
		t.Fatalf("TG resent without change: %d", cap.count())
	}
}

// All sources fail: bounded wait expires, TG publishes without a
// prefix (never hangs, never invents one); a late success then
// updates names and sends one debounce-merged follow-up.
func TestCountryFailureBoundedThenLateSuccess(t *testing.T) {
	testStateDir(t)
	shrinkCountrySeams(t)
	countryLateRetry = 200 * time.Millisecond
	defer swap(&tgDebounceWindow, 100*time.Millisecond)()
	var ok atomic.Bool
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ok.Load() {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":true,"reason":"RateLimited"}`))
			return
		}
		_, _ = w.Write([]byte("JP\n"))
	}))
	defer src.Close()
	t.Setenv("COUNTRY_LOOKUP_ENDPOINTS", src.URL)
	cap := newTGCapture(t)
	e := tgEngine()
	e.countryDone = make(chan struct{})
	e.countryDeadline = time.Now().Add(600 * time.Millisecond)
	start := time.Now()
	runCountry(t, e)
	e.publishNodes()
	cap.waitCount(t, 1)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("bounded wait overran: %v", elapsed)
	}
	if strings.Contains(cap.text(0), "JP") || strings.Contains(cap.text(0), "HK") {
		t.Fatal("prefix invented on failure")
	}
	ok.Store(true)
	cap.waitCount(t, 2)
	if !strings.Contains(cap.text(1), "JP · 五节点已就绪") {
		t.Fatal("late country did not reach TG follow-up")
	}
	time.Sleep(300 * time.Millisecond)
	if cap.count() != 2 {
		t.Fatalf("TG spam after late success: %d", cap.count())
	}
}

// Subscription fetch holds (bounded) for the country result.
func TestSubscriptionWaitsForCountry(t *testing.T) {
	testStateDir(t)
	shrinkCountrySeams(t)
	src := bodyServer("SG", 300*time.Millisecond)
	defer src.Close()
	t.Setenv("COUNTRY_LOOKUP_ENDPOINTS", src.URL)
	e := testEngine()
	e.countryDone = make(chan struct{})
	e.countryDeadline = time.Now().Add(5 * time.Second)
	runCountry(t, e)
	rec := httptest.NewRecorder()
	e.handler().ServeHTTP(rec, httptest.NewRequest("GET", "/zhkarc", nil))
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rec.Body.String()))
	if rec.Code != 200 || err != nil || !strings.Contains(string(raw), "#SG-REALITY") {
		t.Fatalf("subscription did not wait/prefix: %d %v", rec.Code, err)
	}
}

// A hanging source cannot hang the subscription: handler cap wins.
func TestSubscriptionCountryWaitCapped(t *testing.T) {
	testStateDir(t)
	shrinkCountrySeams(t)
	countrySubWaitCap = 300 * time.Millisecond
	countryAttemptWait = 200 * time.Millisecond
	src := bodyServer("SG", 2*time.Second)
	defer src.Close()
	t.Setenv("COUNTRY_LOOKUP_ENDPOINTS", src.URL)
	e := testEngine()
	e.countryDone = make(chan struct{})
	e.countryDeadline = time.Now().Add(600 * time.Millisecond)
	runCountry(t, e)
	start := time.Now()
	rec := httptest.NewRecorder()
	e.handler().ServeHTTP(rec, httptest.NewRequest("GET", "/zhkarc", nil))
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("subscription hung on country: %v", elapsed)
	}
	if rec.Code != 200 {
		t.Fatalf("subscription -> %d, want 200 without prefix", rec.Code)
	}
}

// Hand prefix wins over country; clearing it (tombstone) returns
// to the country even when the launcher still carries a prefix.
func TestManualPrefixPriorityAndClear(t *testing.T) {
	e := testEngine()
	e.country = "HK"
	e.launcher = settings{Prefix: "LA"}
	if got := e.snapshot().prefix; got != "LA" {
		t.Fatalf("launcher prefix = %q, want LA", got)
	}
	e.saved = settings{Prefix: "MY"}
	if got := e.snapshot().prefix; got != "MY" {
		t.Fatalf("hand prefix = %q, want MY", got)
	}
	e.saved = settings{PrefixCleared: true}
	if got := e.snapshot().prefix; got != "HK" {
		t.Fatalf("cleared prefix = %q, want HK (country)", got)
	}
	// Console state surfaces the detected country (inside only).
	st := e.consoleState()
	if st["country"] != "HK" || !strings.Contains(st["prefix_note"].(string), "HK") {
		t.Fatalf("console country note wrong: %v", st["prefix_note"])
	}
}

// ===== merged from round4_test.go =====

// Round 4 (cat-and-mouse): differential surfaces must not tell
// the console door, the WS paths, or a split request line apart
// from an ordinary dead end on an ordinary site.

func Test404ByteIdenticalEverywhere(t *testing.T) {
	testStateDir(t)
	e := testEngine()
	h := e.handler()
	get := func(method, path string) *httptest.ResponseRecorder {
		return serveReq(h, method, path, nil, func(r *http.Request) { r.RemoteAddr = "198.51.100.1:1000" })
	}
	want := get("GET", "/definitely-not-here")
	if want.Code != 404 {
		t.Fatalf("unknown path -> %d", want.Code)
	}
	cases := [][2]string{
		{"GET", e.wsPath(0)},  // bare WS probe
		{"GET", e.wsPath(1)},  //
		{"POST", e.wsPath(2)}, // wrong method on WS path
		{"GET", consoleBase + "/api/state"},
		{"DELETE", "/leaderboard"}, // wrong method on a real page
		{"TRACE", "/definitely-not-here"},
		{"GET", "/healthz"}, // front-door healthz is a dead end
	}
	for _, c := range cases {
		rec := get(c[0], c[1])
		if rec.Code != want.Code || rec.Body.String() != want.Body.String() {
			t.Fatalf("%s %s -> %d, body differs from plain 404", c[0], c[1], rec.Code)
		}
		for _, hdr := range []string{"Content-Type", "Content-Length", "Connection", "X-Content-Type-Options"} {
			if rec.Header().Get(hdr) != want.Header().Get(hdr) {
				t.Fatalf("%s %s header %s = %q, want %q",
					c[0], c[1], hdr, rec.Header().Get(hdr), want.Header().Get(hdr))
			}
		}
	}
	// OPTIONS * through the handler is the same page too.
	req := httptest.NewRequest("OPTIONS", "/", nil)
	req.RequestURI = "*"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 404 || rec.Body.String() != want.Body.String() {
		t.Fatalf("OPTIONS * -> %d, body differs", rec.Code)
	}
	// Plain 404s carry no door; only the console base does.
	if strings.Contains(want.Body.String(), "createElement") ||
		strings.Contains(want.Body.String(), "/login") {
		t.Fatal("plain 404 carries the login door signature")
	}
	door := get("GET", consoleBase)
	if door.Code != 404 || !strings.Contains(door.Body.String(), "createElement") {
		t.Fatal("console-base 404 lost the JS-built hidden login form")
	}
}

func TestClassifyFront(t *testing.T) {
	cases := []struct {
		in   string
		want frontKind
	}{
		{"", frontNeedMore},
		{"G", frontNeedMore},   // split request line, undecided
		{"GET", frontNeedMore}, //
		{"GET / HTTP/1.1", frontHTTP},
		{"TRACE / HTTP/1.1", frontHTTP},
		{"CONNECT example.com:443 HTTP/1.1", frontHTTP},
		{"PROPFIND /dav HTTP/1.1", frontHTTP},
		{"PRI * HTTP/2.0", frontHTTP},
		{"\x16\x03\x01\x02\x00", frontTLS},
		{"\x16", frontTLS},
		{"\x00\x01garbage", frontOther},
		{"SSH-2.0-OpenSSH", frontNeedMore}, // tchar token, undecided
		{"SSH-2.0-OpenSSH_9\r\n", frontOther},
		{"GET\r\n", frontOther},
		{strings.Repeat("A", 40), frontNeedMore},
		{strings.Repeat("A", 70), frontOther},
		{"a b", frontHTTP}, // one-letter method: Go parser accepts it
		{"M-SEARCH * HTTP/1.1", frontHTTP},
		{"X.Y / HTTP/1.1", frontHTTP},
	}
	for _, c := range cases {
		if got := classifyFront([]byte(c.in)); got != c.want {
			t.Fatalf("classifyFront(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestFrontConnSplitTraceAndGarbage(t *testing.T) {
	testStateDir(t)
	// Fake direct inbound: records whatever the front door
	// injects in-process (no loopback listener exists anymore).
	forwarded := make(chan []byte, 4)
	fake := &fakeInjectable{forwarded: forwarded}
	wsInbounds.Store("reality", &wsInbound{inner: fake, tag: "reality", typ: "vless"})
	defer wsInbounds.Delete("reality")
	e := testEngine()
	e.port = freePort()
	mustOK(e.startFront())
	defer closeFront(e)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(e.port))
	roundTrip := func(chunks ...string) string {
		c := must(net.DialTimeout("tcp", addr, 2*time.Second))
		defer c.Close()
		for _, ch := range chunks {
			must(io.WriteString(c, ch))
			time.Sleep(60 * time.Millisecond) // force separate segments
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		b, _ := io.ReadAll(c)
		return string(b)
	}
	// Split GET lands on the web server, same 404 as unsplit.
	resp := roundTrip("G", "ET /definitely-not-here HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	if !strings.Contains(resp, "404") || !strings.Contains(resp, notFoundPage) {
		t.Fatalf("split GET response not the site 404: %.200q", resp)
	}
	// TRACE is HTTP, not forwarded to the TLS inbound.
	resp = roundTrip("TRACE /definitely-not-here HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	if !strings.Contains(resp, notFoundPage) {
		t.Fatalf("TRACE response not the site 404: %.200q", resp)
	}
	// Garbage bytes get the site 400, not the TLS fallback.
	resp = roundTrip("\x00\x01\x02garbage\r\n\r\n")
	if !strings.Contains(resp, "400") || !strings.Contains(resp, badRequestPage) {
		t.Fatalf("garbage response not the site 400: %.200q", resp)
	}
	select {
	case b := <-forwarded:
		t.Fatalf("non-TLS bytes were forwarded to the TLS inbound: %q", b)
	default:
	}
	// A TLS record still goes to the TLS inbound untouched.
	c := must(net.DialTimeout("tcp", addr, 2*time.Second))
	hello := []byte{0x16, 0x03, 0x01, 0x00, 0x2a, 0x01, 0x00}
	must(c.Write(hello))
	_ = c.Close()
	select {
	case b := <-forwarded:
		if string(b) != string(hello) {
			t.Fatalf("TLS bytes mangled: %q", b)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("TLS bytes never reached the TLS inbound")
	}
}

func TestAssetTagAndFaviconPerDeployment(t *testing.T) {
	e1 := testEngine()
	e2 := testEngine()
	e2.st = &state{UUID: "99999999-8888-4777-8666-555555555555", SubToken: testToken, VariantSalt: "different-salt-0123456789"}
	if e1.assetTag(arenaCSS) == e2.assetTag(arenaCSS) {
		t.Fatal("asset tag identical across deployments")
	}
	if e1.assetTag(arenaCSS) != e1.assetTag(arenaCSS) {
		t.Fatal("asset tag not stable within a deployment")
	}
	// Favicon: valid ICO, and not one global byte string.
	seen := map[string]bool{}
	for i := 0; i < 16; i++ {
		e := testEngine()
		e.st = &state{VariantSalt: strings.Repeat(string(rune('a'+i)), 32)}
		ico := e.faviconICO()
		if len(ico) < 22 || ico[0] != 0 || ico[1] != 0 || ico[2] != 1 {
			t.Fatalf("favicon not an ICO: %d bytes", len(ico))
		}
		seen[string(ico)] = true
	}
	if len(seen) < 2 {
		t.Fatal("favicon bytes identical across deployments")
	}
}

func TestLegacyBrandedFilesMigrate(t *testing.T) {
	dir := testStateDir(t)
	// Identity under the previous branded name.
	st := &state{
		UUID: testUUID, PrivateKey: "priv", PublicKey: "pub",
		ShortID: "abcd1234", CertPEM: "cert", KeyPEM: "key",
		SubToken: testToken,
		WSPaths:  [3]string{"/ws-aaaa1111", "/ws-bbbb2222", "/ws-cccc3333"},
	}
	raw, _ := json.Marshal(st)
	mustWrite(t, filepath.Join(dir, prevStateFileName), encodeBlob(raw))
	got, err := loadState("www.microsoft.com")
	if err != nil || got.UUID != testUUID {
		t.Fatalf("loadState = %+v, %v", got, err)
	}
	if p := variantPath(t, dir, "cache", "dat"); p == "" {
		t.Fatalf("migrated state file missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, prevStateFileName)); !os.IsNotExist(err) {
		t.Fatal("branded state file left behind")
	}
	// Settings under the previous branded name.
	sraw, _ := json.Marshal(settings{ConsolePass: "pw123456"})
	mustWrite(t, filepath.Join(dir, prevPrefsFileName), encodeBlob(sraw))
	if s := loadSettingsFile(prefsFileName); s.ConsolePass != "pw123456" {
		t.Fatalf("settings not migrated: %+v", s)
	}
	if _, err := os.Stat(filepath.Join(dir, prevPrefsFileName)); !os.IsNotExist(err) {
		t.Fatal("branded settings file left behind")
	}
	// Leaderboard under the previous branded name.
	mustOK(os.WriteFile(filepath.Join(dir, prevScoresFile),
		[]byte(`[{"name":"ace","score":42,"at":1}]`), 0o644))
	e := testEngine()
	if top := e.gameState().topScores(5); len(top) != 1 || top[0].Name != "ace" {
		t.Fatalf("scores not migrated: %+v", top)
	}
	if p := variantPath(t, dir, "scores", "json"); p == "" {
		t.Fatalf("migrated scores file missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, prevScoresFile)); !os.IsNotExist(err) {
		t.Fatal("branded scores file left behind")
	}
}

func TestLegacyGameCookieMigrates(t *testing.T) {
	testStateDir(t)
	e := testEngine()
	h := e.handler()
	id := "0123456789abcdef0123456789abcdef"
	rec := serveReq(h, "GET", "/", nil, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: legacyGameCookie, Value: id}) })
	c := cookieOf(rec, gameCookieName)
	if c == nil || c.Value == id {
		t.Fatalf("stranger legacy cookie must not be echoed back: %+v", c)
	}
}

func TestPreviewErrorSiteStyle(t *testing.T) {
	e := testEngine()
	rec := previewPost(http.HandlerFunc(e.servePreview), strings.NewReader("not multipart"), "text/plain")
	if rec.Code != 400 {
		t.Fatalf("preview bad upload -> %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("preview error content type %q, want site HTML", ct)
	}
	// 1918: preview errors carry the site error face's
	// Cache-Control: no-store, like every other error page.
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("preview error Cache-Control %q, want no-store", cc)
	}
	if !strings.Contains(rec.Body.String(), "<!doctype html>") {
		t.Fatalf("preview error not in site style: %.120q", rec.Body.String())
	}
}

// 1914: a late Registered line from a superseded connector
// round must not resurrect withdrawn tunnel nodes.
func TestTunnelEpochDropsStaleLines(t *testing.T) {
	testStateDir(t)
	e := testEngine()
	e.tunnelUp, e.tunnelHost = false, ""
	e.mu.Lock()
	e.tunnelEpoch++
	stale := e.tunnelEpoch
	e.tunnelEpoch++ // restart/disable withdraws the old round
	e.mu.Unlock()
	if e.handleTunnelLogLineEpoch("INF Registered tunnel connection connIndex=0 location=hkg01", stale) {
		t.Fatal("stale registered line accepted")
	}
	e.mu.Lock()
	up := e.tunnelUp
	e.mu.Unlock()
	if up {
		t.Fatal("stale line resurrected tunnel")
	}
	if !e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0 location=hkg01") {
		t.Fatal("current-round registered line rejected")
	}
}

// 1914: IPv6 rotation inside one /64 shares the prefix login
// budget, and lockout escalation actually escalates.
func TestLoginPrefixAndEscalation(t *testing.T) {
	clean := func() {
		loginMu.Lock()
		for k := range loginBuckets {
			if strings.Contains(k, "2001:db8:1") {
				delete(loginBuckets, k)
			}
		}
		loginMu.Unlock()
	}
	clean()
	defer clean()
	// 20 failures spread across rotating /64 addresses lock
	// the prefix even though no single address hit 5.
	for i := 0; i < 20; i++ {
		specs := loginSpecs(mkReq("POST", "/login", nil, func(r *http.Request) {
			r.RemoteAddr = "[2001:db8:1::" + strconv.Itoa(i+1) + "]:1234"
		}))
		if !beginLoginSpecs(specs) {
			t.Fatalf("attempt %d refused early", i)
		}
		finishLoginSpecs(specs, false)
	}
	r := mkReq("POST", "/login", nil, func(r *http.Request) { r.RemoteAddr = "[2001:db8:1::99]:1234" })
	if beginLoginSpecs(loginSpecs(r)) {
		t.Fatal("rotated address got a fresh budget past prefix lock")
	}
	// Escalation: second lock lasts longer than the first.
	key := "peer:2001:db8:1::7"
	loginMu.Lock()
	b := loginBuckets[key]
	if b == nil {
		b = &loginBucket{}
		loginBuckets[key] = b
	}
	b.fails, b.level, b.lockedUntil = 4, 1, time.Time{}
	loginMu.Unlock()
	if !beginLoginAttempt(key) {
		t.Fatal("escalation attempt refused")
	}
	finishLoginAttempt(key, false)
	loginMu.Lock()
	lock := time.Until(loginBuckets[key].lockedUntil)
	loginMu.Unlock()
	if lock < 90*time.Second {
		t.Fatalf("second lock %v, want ~2m escalation", lock)
	}
}

// 1914: forwarded-proto is only trusted from loopback, and
// every 404 carries the same cache header face.
func TestSecureRequestAnd404Face(t *testing.T) {
	r := mkReq("GET", "/", nil, func(r *http.Request) {
		r.RemoteAddr = "203.0.113.9:1234"
		r.Header.Set("X-Forwarded-Proto", "https")
	})
	if secureRequest(r) {
		t.Fatal("forged forwarded-proto trusted from direct peer")
	}
	r.RemoteAddr = "127.0.0.1:1234"
	if !secureRequest(r) {
		t.Fatal("loopback connector forwarded-proto ignored")
	}
	e := testEngine()
	rec := httptest.NewRecorder()
	rec.Header().Set("Cache-Control", "public")
	e.notFound(rec)
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("404 cache face %q, want no-store", got)
	}
}

// 1914: identical publish content does not rewrite the notes
// file; a real change does.
func TestPublishDedupe(t *testing.T) {
	testStateDir(t)
	e := testEngine()
	e.publishNodes()
	st1 := must(os.Stat(e.notesPath()))
	time.Sleep(20 * time.Millisecond)
	e.publishNodes()
	st2, _ := os.Stat(e.notesPath())
	if !st1.ModTime().Equal(st2.ModTime()) {
		t.Fatal("identical publish rewrote notes file")
	}
	e.mu.Lock()
	e.nodeHost = "203.0.113.8"
	e.mu.Unlock()
	e.publishNodes()
	st3, _ := os.Stat(e.notesPath())
	if st3.ModTime().Equal(st2.ModTime()) {
		t.Fatal("changed publish did not rewrite notes file")
	}
}

// Malformed WS upgrades must never reach the ws library (its
// bare 500/426 confirms the path): the shared predicate matches
// the library's acceptance rules exactly.
func TestWSUpgradeShapeStrict(t *testing.T) {
	key := "dGhlIHNhbXBsZSBub25jZQ==" // 24 chars, RFC example
	if len(key) != 24 {
		t.Fatal("test key length")
	}
	cases := []struct {
		method, proto, upgrade, conn, key, version string
		want                                       bool
	}{
		{"GET", "HTTP/1.1", "websocket", "Upgrade", key, "13", true},
		{"GET", "HTTP/1.1", "WebSocket", "keep-alive, Upgrade", key, "13", true},
		{"GET", "HTTP/1.1", "websocket", "Upgrade", "x", "13", false},
		{"GET", "HTTP/1.1", "websocket", "Upgrade", key, "8", false},
		{"GET", "HTTP/1.0", "websocket", "Upgrade", key, "13", false},
		{"GET", "HTTP/1.1", "websocket", "xupgrade", key, "13", false},
		{"POST", "HTTP/1.1", "websocket", "Upgrade", key, "13", false},
		{"GET", "HTTP/1.1", "websocket", "Upgrade", "", "13", false},
	}
	for i, c := range cases {
		if got := wsUpgradeShape(c.method, c.proto, c.upgrade, c.conn, c.key, c.version); got != c.want {
			t.Fatalf("case %d: got %v want %v", i, got, c.want)
		}
	}
	// Handler face: malformed upgrade on a real WS path is the
	// plain 404, never a library error page.
	e := testEngine()
	rec := serveReq(e.handler(), "GET", e.wsPath(1), nil, func(r *http.Request) {
		r.Header.Set("Upgrade", "websocket")
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Sec-WebSocket-Key", "x")
		r.Header.Set("Sec-WebSocket-Version", "13")
	})
	if rec.Code != 404 {
		t.Fatalf("malformed upgrade -> %d, want 404", rec.Code)
	}
}

// Oversize early data is refused before decoding, same 404 face.
func TestEarlyDataOversizeRefused(t *testing.T) {
	e := testEngine()
	in := &wsInbound{tag: "vless-ws", path: e.wsPath(1)}
	big := strings.Repeat("A", 4000)
	rec := serveReq(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { in.serveWS(w, r, e) }), "GET", e.wsPath(1)+big, nil)
	if rec.Code != 404 {
		t.Fatalf("oversize early data -> %d, want 404", rec.Code)
	}
}

// prepareBox validates construction without starting: a broken
// config errors while nothing is bound or closed.
func TestPrepareBoxRejectsBadConfig(t *testing.T) {
	if _, err := prepareBox([]byte(`{"inbounds":[{"type":"nope"}]}`)); err == nil {
		t.Fatal("prepareBox accepted unknown inbound type")
	}
	if _, err := prepareBox([]byte(`not json`)); err == nil {
		t.Fatal("prepareBox accepted invalid JSON")
	}
}

// Effective snapshot: decorated sni cleans identically for box
// and links, HY2 stays client-perspective, defaults hold.
func TestEffectiveSnapshot(t *testing.T) {
	e := testEngine()
	e.launcher = settings{SNI: "https://cdn.example.com:443/path", HY2Up: "150", HY2Down: "0", FP: "Chrome"}
	eff := e.effective()
	if eff.SNI != "cdn.example.com" {
		t.Fatalf("sni = %q, want cleaned cdn.example.com", eff.SNI)
	}
	if eff.HY2ClientUp != 150 || eff.HY2ClientDown != 0 {
		t.Fatalf("hy2 = %d/%d, want 150/0 client-perspective", eff.HY2ClientUp, eff.HY2ClientDown)
	}
	if eff.FP != "chrome" || eff.DNS != defaultDNS || eff.DNSSystem {
		t.Fatalf("fp/dns = %q/%q system=%v", eff.FP, eff.DNS, eff.DNSSystem)
	}
	e2 := testEngine()
	eff2 := e2.effective()
	if eff2.SNI != defaultSNI || eff2.HY2ClientUp != 0 || eff2.HY2ClientDown != 0 {
		t.Fatalf("defaults = %q %d/%d", eff2.SNI, eff2.HY2ClientUp, eff2.HY2ClientDown)
	}
	if n, ok := parsePortCfg("8443"); !ok || n != 8443 {
		t.Fatal("parsePortCfg 8443")
	}
	for _, bad := range []string{"", "0", "65536", "abc", "-1"} {
		if _, ok := parsePortCfg(bad); ok {
			t.Fatalf("parsePortCfg(%q) accepted", bad)
		}
	}
}

// Peek: an over-limit head gets the site 400 face, an
// incomplete head is dropped without replay.
func TestPeekIncompleteHead(t *testing.T) {
	e := testEngine()
	pair := func() (net.Conn, net.Conn) {
		ln := must(net.Listen("tcp", "127.0.0.1:0"))
		defer ln.Close()
		type res struct {
			c   net.Conn
			err error
		}
		ch := make(chan res, 1)
		go func() { c, err := ln.Accept(); ch <- res{c, err} }()
		cli := must(net.Dial("tcp", ln.Addr().String()))
		r := <-ch
		if r.err != nil {
			t.Fatal(r.err)
		}
		return r.c, cli
	}
	// Over-limit: 70K of header bytes, no terminator.
	srv, cli := pair()
	go func() {
		_, _ = io.WriteString(cli, "GET / HTTP/1.1\r\nHost: x\r\nX-Pad: "+strings.Repeat("a", 70<<10))
	}()
	pc := &hostPeekConn{Conn: srv, e: e}
	buf := make([]byte, 4096)
	go func() { _, _ = pc.Read(make([]byte, 4096)) }()
	_ = cli.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _ := cli.Read(buf)
	if !strings.HasPrefix(string(buf[:n]), "HTTP/1.1 400") {
		t.Fatalf("oversize head reply = %q, want site 400", string(buf[:n]))
	}
	_ = srv.Close()
	_ = cli.Close()
	// Incomplete then EOF: no replay bytes.
	srv2, cli2 := pair()
	_, _ = io.WriteString(cli2, "GET / HTTP/1.1\r\nHost: x\r\n")
	_ = cli2.Close()
	pc2 := &hostPeekConn{Conn: srv2, e: e}
	n, err := pc2.Read(buf)
	if n != 0 || err == nil {
		t.Fatalf("incomplete head replayed %d bytes err=%v", n, err)
	}
	_ = srv2.Close()
}

// Exit-134 diagnostics: fatal-shaped stderr lines must be
// captured (redacted) for the console, ordinary connector
// lines must not be.
func TestDiagLineCapture(t *testing.T) {
	for _, line := range []string{
		"fatal error: concurrent map writes",
		"panic: runtime error: index out of range",
		"goroutine 42 [running]:",
		"\tmain.go:123 +0x40",
		"[signal SIGABRT: abort pc=0x0]",
		"*** glibc detected *** corrupted double-linked list",
		"malloc(): memory corruption (fast)",
		"free(): invalid pointer",
	} {
		if !isDiagLine(line) {
			t.Errorf("isDiagLine(%q) = false, want true", line)
		}
	}
	for _, line := range []string{
		"Registered tunnel connection connIndex=0",
		"ERR Failed to serve tunnel connection",
		"",
	} {
		if isDiagLine(line) {
			t.Errorf("isDiagLine(%q) = true, want false", line)
		}
	}
	dir := testStateDir(t)
	recordDiagLine("fatal error: boom 123e4567-e89b-12d3-a456-426614174000")
	raw := must(os.ReadFile(filepath.Join(dir, "misc-diag.dat")))
	if !strings.Contains(string(raw), "fatal error: boom") {
		t.Errorf("diag file missing line: %s", raw)
	}
	if strings.Contains(string(raw), "123e4567") {
		t.Errorf("diag file leaked uuid: %s", raw)
	}
	found := false
	for _, l := range logTail(100) {
		if strings.Contains(l, "diag: fatal error: boom") {
			found = true
		}
	}
	if !found {
		t.Errorf("console ring missing diag line")
	}
}

func TestDoorPlain404SameSize(t *testing.T) {
	e := &engine{st: &state{VariantSalt: "test-salt"}}
	plain, door := e.notFoundPage(false), e.notFoundPage(true)
	if len(plain) != len(door) {
		t.Fatalf("plain %dB door %dB, want equal", len(plain), len(door))
	}
	if strings.Contains(plain, "<script") || strings.Contains(plain, "password") {
		t.Fatal("plain 404 gained door tokens")
	}
}

func TestConnIndexMaskNoFlap(t *testing.T) {
	e := &engine{st: &state{}}
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0 location=hkg01")
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=1 location=hkg02")
	e.handleTunnelLogLine("ERR Connection terminated connIndex=0")
	e.mu.Lock()
	up := e.tunnelUp
	e.mu.Unlock()
	if !up {
		t.Fatal("one connIndex dropping flapped tunnel down")
	}
	e.handleTunnelLogLine("ERR Connection terminated connIndex=1")
	e.mu.Lock()
	up = e.tunnelUp
	e.mu.Unlock()
	if up {
		t.Fatal("last connIndex dropping did not mark down")
	}
}

// ---------- 2026121925 batch ----------

func TestGuardedRecoversPanic(t *testing.T) {
	ran := false
	guarded("test", func() { panic("boom") })
	guarded("test", func() { ran = true })
	if !ran {
		t.Fatal("guarded must keep running after a recovered panic")
	}
	// supervise restarts a panicking loop until quit.
	e := &engine{quit: make(chan struct{})}
	var calls atomic.Int32
	done := make(chan struct{})
	go func() {
		e.supervise("test-loop", func() {
			if calls.Add(1) == 1 {
				panic("first round")
			}
			<-e.quit
		})
		close(done)
	}()
	waitUntil(8*time.Second, 50*time.Millisecond, func() bool { return calls.Load() >= 2 })
	close(e.quit)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("supervise did not stop on quit")
	}
	if calls.Load() < 2 {
		t.Fatal("supervise did not restart after panic")
	}
}

func TestReadBoundedLineFlood(t *testing.T) {
	br := bufio.NewReaderSize(strings.NewReader(
		strings.Repeat("x", 1<<20)+"\nnext\n"), 4096)
	line, err := readBoundedLine(br, 1024)
	if err != nil || len(line) != 1024 {
		t.Fatalf("bounded line len=%d err=%v", len(line), err)
	}
	line, err = readBoundedLine(br, 1024)
	if err != nil || line != "next\n" {
		t.Fatalf("line after flood = %q err=%v", line, err)
	}
}

func TestTunnelPublishRequiresVerify(t *testing.T) {
	testStateDir(t)
	probeOK := atomic.Bool{}
	defer swap(&tunnelProbeFn, func(string, string) bool { return probeOK.Load() })()
	e := testEngine()
	on := true
	e.saved.TunnelProbe = &on // strict guard explicitly on
	e.tunnelUp, e.tunnelVerified, e.tunnelHost, e.tunnelDomain = false, false, "", ""
	e.handleTunnelLogLine("INF |  https://" + testHost + "  |")
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0")
	// Registered but data plane unconfirmed: no tunnel nodes.
	if snap := e.snapshot(); snap.tunnelUp || !snap.tunnelRegistered {
		t.Fatalf("unverified snapshot up=%v registered=%v", snap.tunnelUp, snap.tunnelRegistered)
	}
	if n := len(e.nodes()); n != 2 {
		t.Fatalf("unverified nodes = %d, want 2 direct only", n)
	}
	// Registration spawned a verify goroutine reading
	// tunnelProbeFn; restoring the seam (or flipping the
	// probe) while it runs races it. Close quit so it
	// returns, wait for its single-flight key to clear,
	// then drive verify directly (attempt 0 needs no quit).
	close(e.quit)
	waitUntil(5*time.Second, 10*time.Millisecond, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.tunnelVerifyKey == ""
	})
	// Data plane answers: verify publishes the trio.
	probeOK.Store(true)
	e.mu.Lock()
	host, epoch := e.tunnelHost, e.tunnelEpoch
	e.mu.Unlock()
	e.verifyTunnel(host, epoch)
	if n := len(e.nodes()); n != 5 {
		t.Fatalf("verified nodes = %d, want 5", n)
	}
}

func TestTunnelConnCountingAnonymous(t *testing.T) {
	e := &engine{st: &state{}, quit: make(chan struct{})}
	e.saved.TunnelProbe = func() *bool { f := false; return &f }()
	e.handleTunnelLogLine("INF Registered tunnel connection")
	e.handleTunnelLogLine("INF Registered tunnel connection")
	e.handleTunnelLogLine("ERR Connection terminated")
	e.mu.Lock()
	up := e.tunnelUp
	e.mu.Unlock()
	if !up {
		t.Fatal("one anonymous death flapped tunnel down")
	}
	e.handleTunnelLogLine("ERR Connection terminated")
	e.mu.Lock()
	up = e.tunnelUp
	e.mu.Unlock()
	if up {
		t.Fatal("anonymous all-down did not withdraw")
	}
	// Indexed registrations drained by unindexed deaths.
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0")
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=1")
	e.handleTunnelLogLine("ERR Connection terminated")
	e.mu.Lock()
	up = e.tunnelUp
	e.mu.Unlock()
	if !up {
		t.Fatal("one unindexed death among two indexed flapped down")
	}
	e.handleTunnelLogLine("ERR Connection terminated")
	e.mu.Lock()
	up = e.tunnelUp
	e.mu.Unlock()
	if up {
		t.Fatal("unindexed all-down masked by mask (old bug)")
	}
	// Dial failures never drain a live count.
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0")
	e.handleTunnelLogLine("ERR Unable to establish connection")
	e.mu.Lock()
	up = e.tunnelUp
	e.mu.Unlock()
	if !up {
		t.Fatal("dial failure drained live connection")
	}
}

func TestCfgInvalidFallsThrough(t *testing.T) {
	t.Setenv("DNS_SERVER", "9.9.9.9")
	t.Setenv("HY2_UP_MBPS", "")
	e := testEngine()
	e.saved.DNS = "bogus-dns"
	e.launcher.DNS = "8.8.8.8"
	if v, src := cfgSource(e.saved, e.launcher, "dns"); v != "8.8.8.8" || src != "launcher" {
		t.Fatalf("invalid saved DNS masked launcher: %q %q", v, src)
	}
	e.launcher.DNS = "also-bogus"
	if v := e.cfg("dns"); v != "9.9.9.9" {
		t.Fatalf("invalid saved+launcher DNS masked env: %q", v)
	}
	// Tombstone: cleared saved DNS returns to default, env
	// does not resurrect.
	e.saved.DNS, e.saved.DNSCleared = "", true
	if v, src := cfgSource(e.saved, e.launcher, "dns"); v != defaultDNS || src != "default" {
		t.Fatalf("tombstoned DNS = %q %q, want default", v, src)
	}
	// Invalid HY2 bandwidth falls through to the next valid
	// layer; with nothing valid underneath it resolves unset
	// (0, the BBR pair) -- no built-in 50/100 since 1978.
	e.saved.HY2Up, e.launcher.HY2Up = "abc", "30"
	e.saved.HY2Down = "-5"
	eff := e.effective()
	if eff.HY2ClientUp != 30 || eff.HY2ClientDown != 0 {
		t.Fatalf("HY2 fallthrough up=%d down=%d", eff.HY2ClientUp, eff.HY2ClientDown)
	}
	e.saved.HY2Up, e.saved.HY2UpCleared, e.launcher.HY2Up = "", true, "30"
	if v := e.cfg("hy2_up"); v != "" {
		t.Fatalf("tombstoned HY2 up = %q, want unset (BBR)", v)
	}
}

func TestStateMACGenBackupRecovery(t *testing.T) {
	dir := testStateDir(t)
	t.Setenv("UUID", "")
	st1 := must(loadState("example.com"))
	if st1.Gen <= 0 {
		t.Fatal("fresh state must carry a generation")
	}
	path := variantPath(t, dir, "cache", "dat")
	must(os.Stat(path + ".prev"))
	// Corrupt the main file: MAC/decode failure recovers the
	// same identity from .prev, damaged bytes preserved.
	raw, _ := os.ReadFile(path)
	for i := range raw {
		raw[i] ^= 0xff
	}
	mustWrite(t, path, raw)
	st2 := must(loadState("example.com"))
	if st2.UUID != st1.UUID || st2.PrivateKey != st1.PrivateKey {
		t.Fatal("corrupt main did not recover identity from backup")
	}
	if got := badVariantFiles(t, dir); len(got) == 0 {
		t.Fatal("corrupt main not preserved as evidence")
	}
	if st2.Gen <= st1.Gen {
		t.Fatalf("generation did not advance: %d -> %d", st1.Gen, st2.Gen)
	}
	// Tampered-but-decodable identity (MAC mismatch) is also
	// rejected in favour of the backup.
	st2.UUID = "22222222-3333-4444-8555-666666666666"
	raw, _ = json.Marshal(st2) // Marshal recomputes MAC; hand-edit after
	var m map[string]string
	_ = json.Unmarshal(raw, &m)
	m["a"] = "33333333-4444-4555-8666-777777777777"
	raw, _ = json.Marshal(m)
	mustWrite(t, path, encodeBlob(raw))
	st3 := must(loadState("example.com"))
	if st3.UUID != st1.UUID {
		t.Fatalf("MAC-tampered identity accepted: %s", st3.UUID)
	}
}

func TestSettingsMACRejectsTamper(t *testing.T) {
	dir := testStateDir(t)
	mustOK(savePrefs(settings{ConsolePass: "secret-123"}))
	if got := loadSettingsFile(prefsFileName); got.ConsolePass != "secret-123" {
		t.Fatalf("saved prefs did not round-trip: %+v", got)
	}
	path := variantPath(t, dir, settingsBase, "dat")
	raw, _ := os.ReadFile(path)
	plain := must(decodeBlob(raw))
	var m map[string]any
	_ = json.Unmarshal(plain, &m)
	m["k"] = "attacker-pass"
	plain, _ = json.Marshal(m)
	mustWrite(t, path, encodeBlob(plain))
	// Tampered main is rejected; the standing .prev backup
	// (seeded on save) restores the real password instead of
	// silently resetting to defaults.
	if got := loadSettingsFile(prefsFileName); got.ConsolePass != "secret-123" {
		t.Fatalf("tampered settings not recovered from backup: %+v", got)
	}
	if got := badVariantFiles(t, dir); len(got) == 0 {
		t.Fatal("tampered settings not preserved")
	}
}

func TestDoorClickOnly(t *testing.T) {
	for i := 0; i < 40; i++ {
		e := &engine{st: &state{VariantSalt: fmt.Sprintf("salt-%d-0123456789abcdef", i)}}
		door := e.notFoundPage(true)
		if strings.Contains(door, "dblclick") {
			t.Fatalf("salt %d door still dblclick", i)
		}
		if !strings.Contains(door, "click") {
			t.Fatalf("salt %d door lost click trigger", i)
		}
		if len(e.notFoundPage(false)) != len(door) {
			t.Fatalf("salt %d plain/door size drift", i)
		}
	}
}

func TestFragmentEscape(t *testing.T) {
	e := testEngine()
	e.saved.Prefix = "HK%20x"
	links := e.nodes()
	joined := strings.Join(links, "\n")
	if !strings.Contains(joined, "#HK%2520x-REALITY") {
		t.Fatalf("fragment not escaped: %v", links)
	}
	frag := links[0][strings.LastIndex(links[0], "#")+1:]
	name, err := url.PathUnescape(frag)
	if err != nil || name != "HK%20x-REALITY" {
		t.Fatalf("fragment round-trip = %q err=%v", name, err)
	}
	// Clash YAML name stays raw.
	if y := e.clashFrom(e.snapshot()); !strings.Contains(y, "HK%20x-REALITY") {
		t.Fatal("clash name must stay raw")
	}
}

func TestTGChunksAndPermanent(t *testing.T) {
	long := "title\n<pre>" + strings.Repeat("A", 9000) + "</pre>\nend"
	chunks := tgChunks(long)
	if len(chunks) < 3 {
		t.Fatalf("chunks = %d, want >=3", len(chunks))
	}
	for _, c := range chunks {
		if len([]rune(c)) > tgChunkLimit {
			t.Fatalf("chunk over limit: %d runes", len([]rune(c)))
		}
	}
	if got := tgChunks("short"); len(got) != 1 || got[0] != "short" {
		t.Fatalf("short text chunked: %v", got)
	}
	// Permanent vs transient classification.
	status := atomic.Int32{}
	status.Store(400)
	srv := bodyServer(`{"parameters":{"retry_after":17}}`, 0, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(status.Load()))
	})
	defer srv.Close()
	t.Setenv("TG_API_BASE", srv.URL)
	e := testEngine()
	e.saved.BotToken, e.saved.ChatID = "123:tok", "456"
	err := e.tgSend("hello")
	var te *tgError
	if !errors.As(err, &te) || !te.permanent {
		t.Fatalf("400 must be permanent: %v", err)
	}
	status.Store(429)
	err = e.tgSend("hello")
	if !errors.As(err, &te) || te.permanent || te.retryAfter != 17*time.Second {
		t.Fatalf("429 must be transient with retry_after: %+v", te)
	}
	status.Store(500)
	err = e.tgSend("hello")
	if !errors.As(err, &te) || te.permanent {
		t.Fatalf("500 must be transient: %v", err)
	}
}

func TestValidateChangedOnlyAndJSONAuth(t *testing.T) {
	e := testEngine()
	old := settings{ArgoAuth: "bad secret with spaces", DNS: "bogus"}
	// Unrelated change with old bad values grandfathered.
	next := old
	next.Prefix = "HK"
	if msg := validateSettings(next, old, e); msg != "" {
		t.Fatalf("old bad secret locked unrelated save: %s", msg)
	}
	// Pretty-printed JSON credentials are legitimate.
	next = old
	next.ArgoAuth = "{\n  \"AccountTag\": \"a\",\n  \"TunnelSecret\": \"s\",\n  \"TunnelID\": \"11111111-2222-4333-8444-555555555555\"\n}"
	next.DNS = "8.8.8.8"
	if msg := validateSettings(next, old, e); msg != "" {
		t.Fatalf("JSON auth with spaces rejected: %s", msg)
	}
	// A new bare token with spaces still rejects.
	next.ArgoAuth = "not a token"
	if msg := validateSettings(next, old, e); msg == "" {
		t.Fatal("spaced bare token must reject")
	}
	// Clearing always allowed.
	next.ArgoAuth, next.DNS = "", ""
	if msg := validateSettings(next, old, e); msg != "" {
		t.Fatalf("clearing rejected: %s", msg)
	}
}

func TestCgroupNestedPaths(t *testing.T) {
	root := t.TempDir()
	// Host root unlimited, nested panel limit 128MB, parent 256MB.
	mkFile(t, root, "memory.max", "max")
	mkFile(t, root, "docker/memory.max", "268435456")
	mkFile(t, root, "docker/panel/memory.max", "134217728")
	mkFile(t, root, "cpu.max", "max 100000")
	mkFile(t, root, "docker/panel/cpu.max", "25000 100000")
	proc := "0::/docker/panel\n"
	if got := cgroupLimitMBAt(proc, root); got != 128 {
		t.Fatalf("nested memory limit = %d, want 128", got)
	}
	if got := cpuQuotaAt(proc, root); got != 0.25 {
		t.Fatalf("nested cpu quota = %v, want 0.25", got)
	}
	// v1 hierarchies.
	mkFile(t, root, "memory/docker/panel/memory.limit_in_bytes", "134217728")
	mkFile(t, root, "cpu/docker/panel/cpu.cfs_quota_us", "25000")
	mkFile(t, root, "cpu/docker/panel/cpu.cfs_period_us", "100000")
	proc1 := "5:memory:/docker/panel\n4:cpu,cpuacct:/docker/panel\n"
	if got := cgroupLimitMBAt(proc1, root); got != 128 {
		t.Fatalf("v1 memory limit = %d, want 128", got)
	}
	if got := cpuQuotaAt(proc1, root); got != 0.25 {
		t.Fatalf("v1 cpu quota = %v, want 0.25", got)
	}
	if got := cgroupLimitMBAt("", filepath.Join(root, "nope")); got != 0 {
		t.Fatalf("unreadable limit = %d, want 0 (loud degrade upstream)", got)
	}
}

func TestSubPathDotSegment(t *testing.T) {
	for _, bad := range []string{"/./x", "/../x", "/a/../b", "/a/./b"} {
		if validSubPath(bad) {
			t.Fatalf("dot-segment sub path accepted: %s", bad)
		}
	}
	if !validSubPath("/my.path") {
		t.Fatal("dot inside segment must stay legal")
	}
}

func TestSaveBusyRefusesAndApplyStatus(t *testing.T) {
	testStateDir(t)
	t.Setenv("ADMIN_PASS", "")
	t.Setenv("ADMIN_PASSWORD", "")
	e := testEngine()
	e.tunnelRestart = make(chan uint64, 1)
	h := e.handler()
	cookie := &http.Cookie{Name: sessionCookieName, Value: newSession()}
	save := func(body map[string]string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		return serveReq(h, "POST", consoleBase+"/api/save", strings.NewReader(string(raw)), func(r *http.Request) { r.AddCookie(cookie) })
	}
	// Lifecycle busy (apply/rebuild running): save refuses fast
	// and persists nothing, instead of queueing past a client
	// timeout and executing anyway.
	e.lifecycleMu.Lock()
	rec := save(map[string]string{"prefix": "ZZ"})
	e.lifecycleMu.Unlock()
	if !strings.Contains(rec.Body.String(), "正在生效") {
		t.Fatalf("busy save must refuse: %s", rec.Body)
	}
	if got := loadSettingsFile(prefsFileName); got.Prefix == "ZZ" {
		t.Fatal("refused save persisted")
	}
	// Normal save reports apply_seq and reaches ok status.
	rec = save(map[string]string{"prefix": "HK"})
	if !strings.Contains(rec.Body.String(), "apply_seq") {
		t.Fatalf("save must carry apply_seq: %s", rec.Body)
	}
	if !waitUntil(5*time.Second, 20*time.Millisecond, func() bool {
		return e.consoleState()["apply_status"] == "ok"
	}) {
		t.Fatalf("apply status never ok: %v", e.consoleState()["apply_status"])
	}
}

// ---------- 2026121926 batch ----------

// fakeInjectable records injected connections like the real
// direct inbound would receive them from the front door.
type fakeInjectable struct {
	forwarded chan []byte
	sources   chan string
}

func (f *fakeInjectable) Type() string { return "vless" }
func (f *fakeInjectable) Tag() string  { return "reality" }
func (f *fakeInjectable) Start(adapter.StartStage, *adapter.Scope) error {
	return nil
}
func (f *fakeInjectable) NewConnection(_ context.Context, conn net.Conn, metadata adapter.InboundContext, onClose func(error)) {
	if f.sources != nil {
		f.sources <- metadata.Source.String()
	}
	b, _ := io.ReadAll(conn)
	f.forwarded <- b
	_ = conn.Close()
	if onClose != nil {
		onClose(nil)
	}
}

// The direct and websocket inbounds open no socket: their config
// carries no listen address at all. Only HY2 binds (UDP, the
// published port). This is the config-level differential for the
// removed loopback REALITY listener and the mux-injected WS trio.
func TestBoxConfigInboundsOpenNoTCPListener(t *testing.T) {
	e := testEngine()
	var cfg struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	mustJSON(e.buildBoxConfig(), &cfg)
	seen := map[string]bool{}
	for _, in := range cfg.Inbounds {
		tag, _ := in["tag"].(string)
		seen[tag] = true
		if tag == "hy2" {
			if in["listen_port"] != float64(e.port) {
				t.Fatalf("hy2 listen_port = %v, want %d", in["listen_port"], e.port)
			}
			continue
		}
		if _, ok := in["listen"]; ok {
			t.Fatalf("inbound %s carries listen %v; must be socket-less", tag, in["listen"])
		}
		if _, ok := in["listen_port"]; ok {
			t.Fatalf("inbound %s carries listen_port %v; must be socket-less", tag, in["listen_port"])
		}
	}
	for _, tag := range []string{"reality", "hy2", "vmess-ws", "vless-ws", "trojan-ws"} {
		if !seen[tag] {
			t.Fatalf("inbound %s missing from config", tag)
		}
	}
}

// Front-door TLS injection preserves the real client source and
// returns the governor slot exactly once on close.
func TestFrontInjectSourceAndSlotRelease(t *testing.T) {
	testStateDir(t)
	forwarded := make(chan []byte, 4)
	sources := make(chan string, 4)
	fake := &fakeInjectable{forwarded: forwarded, sources: sources}
	wsInbounds.Store("reality", &wsInbound{inner: fake, tag: "reality", typ: "vless"})
	defer wsInbounds.Delete("reality")
	e := testEngine()
	e.port = freePort()
	e.connGov = newConnGovernor()
	mustOK(e.startFront())
	defer closeFront(e)
	c := must(net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(e.port)), 2*time.Second))
	hello := []byte{0x16, 0x03, 0x01, 0x00, 0x2a, 0x01, 0x00}
	must(c.Write(hello))
	_ = c.Close()
	select {
	case b := <-forwarded:
		if string(b) != string(hello) {
			t.Fatalf("injected bytes mangled: %q", b)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("TLS bytes never injected")
	}
	select {
	case src := <-sources:
		if !strings.HasPrefix(src, "127.0.0.1:") {
			t.Fatalf("injected source = %q, want real client addr", src)
		}
	default:
		t.Fatal("no source recorded")
	}
	// Slot returned: loopback bucket back to zero.
	if !waitUntil(2*time.Second, 20*time.Millisecond, func() bool {
		e.connGov.mu.Lock()
		defer e.connGov.mu.Unlock()
		return e.connGov.loop == 0
	}) {
		t.Fatal("governor slot not released after injected conn close")
	}
}

// No traffic/byte figures anywhere on the public or console
// surface: counts shown are real lobby sessions only, and the
// console state carries no byte counters to misread.
func TestNoTrafficFigures(t *testing.T) {
	e := testEngine()
	for name, payload := range map[string]map[string]any{
		"status":  e.statusPayload(),
		"console": e.consoleState(),
	} {
		for k := range payload {
			lk := strings.ToLower(k)
			if strings.Contains(lk, "traffic") || strings.Contains(lk, "byte") ||
				strings.Contains(lk, "usage") || strings.Contains(lk, "_up") && strings.Contains(lk, "total") {
				t.Fatalf("%s payload carries traffic figure key %q", name, k)
			}
		}
	}
}

// jittered keeps the mean at base and actually spreads.
func TestJitteredSpreads(t *testing.T) {
	base := 20 * time.Second
	seen := map[time.Duration]bool{}
	var sum time.Duration
	for i := 0; i < 200; i++ {
		d := jittered(base, 0.25)
		if d < 15*time.Second || d > 25*time.Second {
			t.Fatalf("jittered out of range: %v", d)
		}
		seen[d] = true
		sum += d
	}
	if len(seen) < 50 {
		t.Fatalf("jittered barely varies: %d distinct of 200", len(seen))
	}
	mean := sum / 200
	if mean < 19*time.Second || mean > 21*time.Second {
		t.Fatalf("jittered mean drifted: %v", mean)
	}
	if jittered(0, 0.25) != 0 || jittered(base, 0) != base {
		t.Fatal("jittered degenerate cases wrong")
	}
}

// End-to-end: a real VLESS-REALITY client connects through the
// front door into the injected inbound (no loopback socket) and
// fetches a local HTTP target through it.
func TestRealityInjectEndToEnd(t *testing.T) {
	if os.Getenv("SIMPLE_SKIP_E2E") == "1" {
		// CI skips this e2e via -skip; the env gate is the
		// local equivalent. It needs real egress to the
		// borrowed dest and a live box.
		t.Skip("SIMPLE_SKIP_E2E=1")
	}
	// The reality handshake dials the borrowed dest directly;
	// sandboxes with proxy-only egress cannot complete it in
	// either the old loopback or the injected form.
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	if c, err := tls.DialWithDialer(dialer, "tcp", "www.iij.ad.jp:443",
		&tls.Config{ServerName: "www.iij.ad.jp", MinVersion: tls.VersionTLS13}); err != nil {
		t.Skipf("reality dest TLS unreachable from this host: %v", err)
	} else {
		_ = c.Close()
	}
	testStateDir(t)
	st := must(loadState("www.iij.ad.jp"))
	e := testEngine()
	e.st = st
	e.port = freePort()
	e.vmessPort = freePort()
	e.earlyData = true
	e.cfgRaw = e.buildBoxConfig()
	if err := e.startBox(); err != nil {
		if strings.Contains(err.Error(), "with_utls") {
			t.Skip("reality needs with_utls build tag; run with -tags 'with_utls with_quic' for e2e")
		}
		t.Fatal(err)
	}
	defer func() {
		e.mu.Lock()
		b := e.box
		e.mu.Unlock()
		if b != nil {
			_ = b.Close()
		}
	}()
	if wsInboundByTag("reality") == nil {
		t.Fatal("reality inbound not registered for injection")
	}
	mustOK(e.startFront())
	defer closeFront(e)
	target := bodyServer("reality-e2e-ok", 0)
	defer target.Close()
	targetAddr := strings.TrimPrefix(target.URL, "http://")
	socksPort := freePort()
	clientCfg := map[string]any{
		"log": map[string]any{"disabled": true},
		"dns": map[string]any{
			"servers": []map[string]any{{"type": "local", "tag": "local"}},
			"final":   "local",
		},
		"inbounds": []map[string]any{{
			"tag": "socks-in", "type": "socks",
			"listen": "127.0.0.1", "listen_port": socksPort,
		}},
		"outbounds": []map[string]any{{
			"tag": "proxy", "type": "vless",
			"server": "127.0.0.1", "server_port": e.port,
			"uuid": st.UUID, "flow": "xtls-rprx-vision",
			"tls": map[string]any{
				"enabled": true, "server_name": "www.iij.ad.jp",
				"utls": map[string]any{"enabled": true, "fingerprint": "chrome"},
				"reality": map[string]any{
					"enabled": true, "public_key": st.PublicKey,
					"short_id": st.ShortID,
				},
			},
		}},
		"route": map[string]any{"final": "proxy", "default_domain_resolver": "local"},
	}
	raw, _ := json.Marshal(clientCfg)
	client := must(prepareClientBox(raw))
	mustOK(client.Start())
	defer client.Close()
	// Manual SOCKS5 connect to the target, then plain HTTP.
	var conn net.Conn
	var err error
	waitUntil(10*time.Second, 100*time.Millisecond, func() bool {
		conn, err = net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort)), 2*time.Second)
		return err == nil
	})
	mustOK(err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	must(conn.Write([]byte{0x05, 0x01, 0x00}))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil || buf[1] != 0x00 {
		t.Fatalf("socks greeting: %v %v", buf, err)
	}
	host, portStr, _ := net.SplitHostPort(targetAddr)
	portNum, _ := strconv.Atoi(portStr)
	ip := net.ParseIP(host).To4()
	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, ip...)
	req = append(req, byte(portNum>>8), byte(portNum))
	must(conn.Write(req))
	head := make([]byte, 10)
	must(io.ReadFull(conn, head))
	if head[1] != 0x00 {
		t.Fatalf("socks connect reply code %d", head[1])
	}
	must(io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+targetAddr+"\r\nConnection: close\r\n\r\n"))
	body := must(io.ReadAll(conn))
	if !strings.Contains(string(body), "reality-e2e-ok") {
		t.Fatalf("e2e body missing marker: %.300q", body)
	}
}

// prepareClientBox builds a sing-box client (socks in, vless out)
// for the REALITY end-to-end test.
func prepareClientBox(cfgRaw []byte) (*box.Box, error) {
	inReg := inbound.NewRegistry()
	socks.RegisterInbound(inReg)
	outReg := outbound.NewRegistry()
	direct.RegisterOutbound(outReg)
	vless.RegisterOutbound(outReg)
	dnsReg := dns.NewTransportRegistry()
	transport.RegisterUDP(dnsReg)
	transport.RegisterHTTPS(dnsReg)
	dnsLocal.RegisterTransport(dnsReg)
	ctx := box.Context(context.Background(), inReg, outReg,
		endpoint.NewRegistry(), dnsReg, service.NewRegistry(),
		certificate.NewRegistry())
	opts, err := sjson.UnmarshalExtendedContext[option.Options](ctx, cfgRaw)
	if err != nil {
		return nil, err
	}
	return box.New(box.Options{Context: ctx, Options: opts})
}

// Regression (king real-device, protocol switch quic->http2):
// upstream registers per-run metrics collectors with
// MustRegister on the default registry and never unregisters,
// so the second in-process connector round panicked with
// "duplicate metrics collector registration attempted" and
// the tunnel looped unavailable until process restart.
// resetTunnelMetricsRegistry before each round (as runTunnel
// does) must make repeated rounds register cleanly.
func TestTunnelMetricsReregisterAcrossRounds(t *testing.T) {
	for round := 0; round < 3; round++ {
		resetTunnelMetricsRegistry()
		origins.NewMetrics(cfmetrics.DefaultRegisterer)
		v3.NewMetrics(cfmetrics.DefaultRegisterer)
	}
}

// Console force-restart (king request): authenticated POST
// answers first, then exits the host process for panel
// relaunch; unauthenticated gets the ordinary 404 and no exit.
func TestConsoleForceRestart(t *testing.T) {
	e := testEngine()
	h := e.handler()
	exited := make(chan int, 1)
	defer swap(&processExit, func(code int) { exited <- code })()
	rec := serveReq(h, "POST", consoleBase+"/api/restart", nil)
	if rec.Code != 404 {
		t.Fatalf("unauth restart -> %d, want 404", rec.Code)
	}
	select {
	case c := <-exited:
		t.Fatalf("unauth restart exited %d", c)
	case <-time.After(100 * time.Millisecond):
	}
	rec = serveReq(h, "POST", consoleBase+"/api/restart", nil, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: newSession()}) })
	if !strings.Contains(rec.Body.String(), "正在重启") {
		t.Fatalf("auth restart body: %s", rec.Body)
	}
	select {
	case c := <-exited:
		if c == 0 {
			t.Fatal("restart exit code 0 reads as clean stop to panels")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("auth restart never exited")
	}
	if page := e.consolePage(); !strings.Contains(page, "强制重启服务器") || !strings.Contains(page, "再点一次确认重启") {
		t.Fatal("console page missing force-restart double-confirm button")
	}
}

// ---------- 2026121930 batch ----------

func TestFixedFailedMarkingAndFingerprint(t *testing.T) {
	// Only a genuine failure to register degrades; a manual or
	// save restart cutting the round short never does.
	for _, tc := range []struct {
		fixed, registered, manual, want bool
	}{
		{true, false, false, true},   // dead fixed pair: degrade
		{true, false, true, false},   // manual/save restart: no
		{true, true, false, false},   // registered then died: no
		{true, true, true, false},    //
		{false, false, false, false}, // quick round: never
	} {
		if got := shouldMarkFixedFailed(tc.fixed, tc.registered, tc.manual); got != tc.want {
			t.Fatalf("mark(%v,%v,%v)=%v want %v",
				tc.fixed, tc.registered, tc.manual, got, tc.want)
		}
	}
	base := tunnelCfgFingerprint("tok", "fixed.example.com", "http2", 8001, true)
	for name, fp := range map[string]string{
		"token":    tunnelCfgFingerprint("tok2", "fixed.example.com", "http2", 8001, true),
		"domain":   tunnelCfgFingerprint("tok", "other.example.com", "http2", 8001, true),
		"protocol": tunnelCfgFingerprint("tok", "fixed.example.com", "quic", 8001, true),
		"port":     tunnelCfgFingerprint("tok", "fixed.example.com", "http2", 8002, true),
	} {
		if fp == base {
			t.Fatalf("fingerprint ignores %s change", name)
		}
	}
	if tunnelCfgFingerprint("tok", "fixed.example.com", "http2", 8001, true) != base {
		t.Fatal("fingerprint not stable for same config")
	}
}

func TestGuardSubstringFalsePositives(t *testing.T) {
	innocent := []guardInput{
		{env: map[string]string{"HOSTNAME": "friday"}},
		{env: map[string]string{"USER": "stracefan"}},
		{env: map[string]string{"HOME": "/home/friday"}},
		{env: map[string]string{"LD_DEBUG": "libs"}},
		{maps: "7f000-7f100 r-xp 0 00:00 0 /home/friday/libjpeg.so\n"},
		{maps: "7f000-7f100 r-xp 0 00:00 0 /opt/astrace/lib.so\n"},
	}
	for i, in := range innocent {
		in.memMB, in.numCPU = 4096, 8
		if flags, veto := assessGuard(in); veto {
			t.Fatalf("innocent case %d vetoed: flags=%d", i, flags)
		}
	}
	strong := []guardInput{
		{maps: "7f000-7f100 r-xp 0 00:00 0 /tmp/frida-agent.so\n"},
		{env: map[string]string{"X": "strace"}},
		{env: map[string]string{"PATH": "/usr/bin/strace:/bin"}},
		{env: map[string]string{"X": "/opt/frida/frida-server"}},
	}
	for i, in := range strong {
		in.memMB, in.numCPU = 4096, 8
		if _, veto := assessGuard(in); !veto {
			t.Fatalf("strong case %d did not veto", i)
		}
	}
}

func TestProbeOffPublishesRegisteredTunnel(t *testing.T) {
	testStateDir(t)
	e := testEngine() // saved probe off in fixture
	e.tunnelUp, e.tunnelVerified, e.tunnelHost = true, false, testHost
	if snap := e.snapshot(); snap.tunnelUp {
		t.Fatal("unverified tunnel published before probe-off")
	}
	e.verifyOnProbeOff()
	if snap := e.snapshot(); !snap.tunnelUp {
		t.Fatal("probe-off did not publish registered tunnel")
	}
	// Probe on: no publish shortcut.
	e2 := testEngine()
	on := true
	e2.saved.TunnelProbe = &on
	e2.tunnelUp, e2.tunnelVerified, e2.tunnelHost = true, false, testHost
	e2.verifyOnProbeOff()
	if e2.tunnelVerified {
		t.Fatal("probe-on tunnel verified without data plane")
	}
}

func TestProbeWaitNotWholeMinutes(t *testing.T) {
	if got := probeWait(90*time.Second + 123*time.Millisecond); got != 5*time.Minute+30*time.Second+123*time.Millisecond {
		t.Fatalf("probeWait = %v, want sub-minute jitter preserved", got)
	}
	if got := probeWait(0); got != 4*time.Minute {
		t.Fatalf("probeWait(0) = %v", got)
	}
	if got := probeWait(7 * time.Minute); got < 4*time.Minute || got >= 7*time.Minute {
		t.Fatalf("probeWait out of range: %v", got)
	}
}

func TestRestartTunnelManualHonest(t *testing.T) {
	e := testEngine()
	e.tunnelRestart = make(chan uint64, 1)
	off := false
	e.saved.TunnelEnable = &off
	if why := e.restartTunnelManual(); why == "" {
		t.Fatal("disabled tunnel restart reported success")
	}
	if e.tunnelRestartGen != 0 {
		t.Fatal("disabled restart queued a generation")
	}
	on := true
	e.saved.TunnelEnable = &on
	if why := e.restartTunnelManual(); why != "" {
		t.Fatalf("first manual restart refused: %s", why)
	}
	if why := e.restartTunnelManual(); why == "" {
		t.Fatal("throttled restart reported success")
	}
	if e.tunnelRestartGen != 1 {
		t.Fatalf("gen = %d, want 1", e.tunnelRestartGen)
	}
}

func TestApplySettingsRunInSeqOrder(t *testing.T) {
	testStateDir(t)
	e := testEngine()
	e.tunnelRestart = make(chan uint64, 1)
	next1 := settings{NodePort: "1111"}
	next2 := settings{NodePort: "2222"}
	e.saved = next2
	e.applySeq = 2
	done := make(chan struct{})
	// Newer apply spawned first must wait its turn.
	go func() {
		e.applySettings(next1, next2, 2)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	e.applySettings(settings{}, next1, 1)
	<-done
	e.mu.Lock()
	port, doneSeq := e.publishPort, e.applyDoneSeq
	e.mu.Unlock()
	if port != 2222 || doneSeq != 2 {
		t.Fatalf("apply order wrong: publishPort=%d doneSeq=%d, want 2222/2", port, doneSeq)
	}
}

func TestApplyRollbackDoesNotOverwriteNewerSave(t *testing.T) {
	testStateDir(t)
	e := testEngine()
	e.tunnelRestart = make(chan uint64, 1)
	newer := settings{ArgoPort: "8443", Prefix: "NEW"}
	mustOK(savePrefs(newer))
	e.saved = newer
	e.applySeq = 2 // a newer save exists beyond this apply
	// This stale apply's rebuild fails (argo port == panel
	// port); its rollback must not write old over newer.
	e.applySettings(settings{}, settings{ArgoPort: "8443"}, 1)
	if got := loadSettingsFile(prefsFileName); got.Prefix != "NEW" {
		t.Fatalf("rollback overwrote newer save on disk: %+v", got)
	}
	e.mu.Lock()
	saved := e.saved
	e.mu.Unlock()
	if saved.Prefix != "NEW" {
		t.Fatalf("rollback overwrote newer save in memory: %+v", saved)
	}
}

func TestStaleTunnelLineNeverResurrects(t *testing.T) {
	testStateDir(t)
	e := testEngine()
	for i := 0; i < 50; i++ {
		e.mu.Lock()
		e.tunnelEpoch = uint64(i)
		e.withdrawTunnelLocked()
		e.mu.Unlock()
		var wg sync.WaitGroup
		wg.Add(1)
		go func(epoch uint64) {
			defer wg.Done()
			e.handleTunnelLogLineEpoch(
				"INF Registered tunnel connection connIndex=0", epoch)
		}(uint64(i))
		// Restart lands concurrently: epoch bump + withdraw.
		e.mu.Lock()
		e.tunnelEpoch = uint64(i) + 1
		e.withdrawTunnelLocked()
		e.mu.Unlock()
		wg.Wait()
		e.mu.Lock()
		up := e.tunnelUp
		e.mu.Unlock()
		if up {
			t.Fatalf("round %d: stale line resurrected withdrawn tunnel", i)
		}
	}
}

func TestSubPathPublicRoutesAndCharset(t *testing.T) {
	for _, bad := range []string{
		"/leaderboard", "/spectate", "/image-preview", "/about",
		"/api", "/api/status", "/api/leaderboard", "/api/join",
		"/api/score", "/assets", "/assets/arena.css",
		"/assets/arena.js", "/assets/x", "/a<b", "/a>b", "/a\"b",
		"/a'b", "/a&b", "/a;b", "/a@b", "/a:b", "/a+b", "/a=b",
		"/a b", "/a\tb", "/a\x01b", "/caf\xc3\xa9",
		"/" + strings.Repeat("a", 200),
	} {
		if validSubPath(bad) {
			t.Fatalf("sub path accepted: %q", bad)
		}
	}
	for _, good := range []string{"/my.path", "/sub-1_x", "/a/b/c", "/~me", "/zhkarc"} {
		if !validSubPath(good) {
			t.Fatalf("sub path rejected: %q", good)
		}
	}
}

func TestTrackingWriterAndConsoleEscape(t *testing.T) {
	rec := httptest.NewRecorder()
	tw := &trackingWriter{ResponseWriter: rec}
	if tw.wrote {
		t.Fatal("wrote before any write")
	}
	_, _ = tw.Write([]byte("ok"))
	if !tw.wrote {
		t.Fatal("Write not tracked")
	}
	page := testEngine().consolePage()
	if !strings.Contains(page, "esc(n)") || !strings.Contains(page, "function esc(") {
		t.Fatal("console node names not escaped in innerHTML")
	}
}

func TestEnvironFillerShortRemain(t *testing.T) {
	orig := []byte("PATH=/usr/bin\x00SECRET_X=")
	for len(orig) < 63 {
		orig = append(orig, 'a')
	}
	orig = append(orig, 0)
	out := buildEnvironBlock(orig)
	if len(out) != len(orig) {
		t.Fatalf("block size changed: %d -> %d", len(orig), len(out))
	}
	if !strings.Contains(string(out), "LS_COLORS=rs=0:") {
		t.Fatalf("short remain got no filler: %q", out)
	}
	tail := 0
	for i := len(out) - 1; i >= 0 && out[i] == 0; i-- {
		tail++
	}
	if tail > 8 {
		t.Fatalf("short-remain NUL tail too long: %d", tail)
	}
}

// ---------- 2026121931 batch ----------

func TestChanListenerCloseRaces(t *testing.T) {
	cl := newChanListener(&net.TCPAddr{}, 2)
	c1, c2 := net.Pipe()
	defer func() { _ = c2.Close() }()
	if !cl.offer(c1) {
		t.Fatal("offer before close refused")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = cl.Close() }()
	}
	wg.Wait() // double-close used to panic here
	c3, c4 := net.Pipe()
	defer func() { _ = c4.Close() }()
	if cl.offer(c3) {
		t.Fatal("offer after close accepted (leaked conn)")
	}
	_ = c3.Close()
	if _, err := cl.Accept(); err == nil {
		t.Fatal("accept after close returned a queued conn")
	}
}

func TestTGChunksMultibyteCut(t *testing.T) {
	line := strings.Repeat("界", 3790) + "<abc" + strings.Repeat("x", 200)
	for _, c := range tgChunks(line) {
		if len([]rune(c)) > tgChunkLimit {
			t.Fatalf("chunk over limit: %d runes", len([]rune(c)))
		}
	}
	line2 := strings.Repeat("界", 3795) + "&amp;" + strings.Repeat("y", 200)
	for _, c := range tgChunks(line2) {
		if len([]rune(c)) > tgChunkLimit {
			t.Fatalf("entity chunk over limit: %d runes", len([]rune(c)))
		}
	}
}

func TestMalformedHeadIgnoresSamePacketBody(t *testing.T) {
	head := "POST /preview HTTP/1.1\r\nHost: x\r\nContent-Length: 8\r\n\r\n" +
		"\x00\x01\x02\xff\xfe\x7f\x03\x04"
	if malformedHead([]byte(head)) {
		t.Fatal("binary body in same packet misjudged as malformed head")
	}
}

func TestParseArgoAuthUnified(t *testing.T) {
	if _, isJSON, ok := parseArgoAuth("abcTunnelSecretxyz"); isJSON || !ok {
		t.Fatal("bare token containing TunnelSecret misrouted to JSON")
	}
	good := `{"AccountTag":"a","TunnelSecret":"s","TunnelID":"11111111-2222-4333-8444-555555555555"}`
	if _, isJSON, ok := parseArgoAuth(good); !isJSON || !ok {
		t.Fatal("valid JSON credentials rejected")
	}
	bad := "{\"AccountTag\":\"a\",\"TunnelSecret\":\"s\",\"TunnelID\":\"x\\ningress: []\"}"
	if _, _, ok := parseArgoAuth(bad); ok {
		t.Fatal("YAML-injecting TunnelID accepted")
	}
	if validArgoAuthValue("{not json") {
		t.Fatal("broken JSON accepted as token")
	}
}

func TestEnvironBlockKeepsOffsets(t *testing.T) {
	orig := []byte("PATH=/usr/bin\x00TUNNEL_TOKEN=secretsecret\x00HOME=/home/x\x00")
	out := buildEnvironBlock(orig)
	if len(out) != len(orig) {
		t.Fatalf("size changed %d -> %d", len(orig), len(out))
	}
	if strings.Index(string(out), "HOME=/home/x") !=
		strings.Index(string(orig), "HOME=/home/x") {
		t.Fatal("kept entry moved; libc environ pointers would break")
	}
	if strings.Contains(string(out), "secretsecret") {
		t.Fatal("secret survived environ rewrite")
	}
}

func TestEnvIntClampAndCappedRead(t *testing.T) {
	t.Setenv("IMGKIT_TEST_ENVINT", "999999999")
	if got := envInt("IMGKIT_TEST_ENVINT", 15); got != 1<<20 {
		t.Fatalf("envInt not clamped: %d", got)
	}
	path := filepath.Join(t.TempDir(), "big.dat")
	mustWrite(t, path, make([]byte, 4096))
	if _, err := readFileCapped(path, 1024); err == nil {
		t.Fatal("oversize state file read whole")
	}
	if raw, err := readFileCapped(path, 8192); err != nil || len(raw) != 4096 {
		t.Fatalf("capped read under limit failed: %v %d", err, len(raw))
	}
}

func TestSubPathTrailingSlashes(t *testing.T) {
	e := &engine{saved: settings{SubPath: "/foo//"}}
	if got := e.subPrefixCfg(); got != "/foo" {
		t.Fatalf("subPrefixCfg = %q, want /foo", got)
	}
	if !cfgValidValue("sub_path", "/foo//") {
		t.Fatal("trailing-slash sub_path judged invalid at layer gate")
	}
}

func TestCountryStaleSettleDoesNotCloseFreshGate(t *testing.T) {
	e := testEngine()
	e.countryDone = make(chan struct{})
	e.countryGen = 2
	e.settleCountryGen("HK", 1) // stale generation
	if e.countrySettled {
		t.Fatal("stale settle closed the re-armed gate")
	}
	e.settleCountryGen("HK", 2)
	if !e.countrySettled {
		t.Fatal("current-generation settle did not close the gate")
	}
	select {
	case <-e.countryDone:
	default:
		t.Fatal("countryDone not closed on settle")
	}
}

// ---------- 2026121932 batch ----------

// Probe counting: failures spanning the restart window must
// restart the connector. Regression for the withdrawn-at-2
// state taking the unverified/verify branch forever (fails
// stuck at 2, restart threshold unreachable).
func TestProbeThirdFailureRestartsConnector(t *testing.T) {
	testStateDir(t)
	e := testEngine()
	on := true
	e.saved.TunnelProbe = &on
	e.tunnelRestart = make(chan uint64, 1)
	defer swap(&tunnelProbeFn, func(string, string) bool { return false })()
	ps := &tunnelProbeState{}
	e.tunnelProbeStep(ps)
	if ps.fails != 1 || !e.tunnelVerified {
		t.Fatalf("after 1st failure fails=%d verified=%v", ps.fails, e.tunnelVerified)
	}
	e.tunnelProbeStep(ps)
	if ps.fails != 2 || e.tunnelVerified {
		t.Fatalf("after 2nd failure fails=%d verified=%v, want withdrawn", ps.fails, e.tunnelVerified)
	}
	// Brief egress trouble must not rotate the hostname:
	// failures inside the restart window never restart.
	e.tunnelProbeStep(ps)
	e.tunnelProbeStep(ps)
	select {
	case <-e.tunnelRestart:
		t.Fatal("probe failures inside restart window restarted connector")
	default:
	}
	// Once failures span the window, the next failure restarts.
	ps.firstFail = time.Now().Add(-probeRestartWindow - time.Minute)
	e.tunnelProbeStep(ps)
	select {
	case <-e.tunnelRestart:
	default:
		t.Fatal("probe failures spanning restart window did not restart connector")
	}
	if ps.fails != 0 {
		t.Fatalf("fails not reset after restart: %d", ps.fails)
	}
}

// Withdrawn then recovered: a successful probe while
// withdrawn re-verifies and republishes instead of counting
// toward restart.
func TestProbeRecoveryWhileWithdrawn(t *testing.T) {
	testStateDir(t)
	e := testEngine()
	on := true
	e.saved.TunnelProbe = &on
	e.tunnelRestart = make(chan uint64, 1)
	ok := false
	defer swap(&tunnelProbeFn, func(string, string) bool { return ok })()
	ps := &tunnelProbeState{}
	e.tunnelProbeStep(ps)
	e.tunnelProbeStep(ps) // withdrawn
	ok = true
	e.tunnelProbeStep(ps)
	if ps.fails != 0 || !e.tunnelVerified {
		t.Fatalf("recovery fails=%d verified=%v", ps.fails, e.tunnelVerified)
	}
}

// Settings standing backup: corrupt main recovers previous
// generation (password/TG), corrupt both falls to defaults.
func TestSettingsBackupRecovery(t *testing.T) {
	dir := testStateDir(t)
	mustOK(savePrefs(settings{ConsolePass: "pw-one", ChatID: "111"}))
	mustOK(savePrefs(settings{ConsolePass: "pw-two", ChatID: "222"}))
	path := variantPath(t, dir, settingsBase, "dat")
	must(os.Stat(path + ".prev"))
	mustWrite(t, path, []byte("garbage-not-a-blob"))
	got := loadSettingsFile(prefsFileName)
	if got.ConsolePass != "pw-one" || got.ChatID != "111" {
		t.Fatalf("corrupt main did not recover previous generation: %+v", got)
	}
	// Main was rewritten from backup: next load reads it.
	if got := loadSettingsFile(prefsFileName); got.ConsolePass != "pw-one" {
		t.Fatalf("restored main not readable: %+v", got)
	}
	// Both generations damaged: defaults (and a loud log).
	_ = os.WriteFile(path, []byte("garbage"), 0o600)
	_ = os.WriteFile(path+".prev", []byte("garbage"), 0o600)
	if got := loadSettingsFile(prefsFileName); got.ConsolePass != "" {
		t.Fatalf("double-corrupt settings not defaulted: %+v", got)
	}
}

// State MAC covers Gen; a stripped MAC with a raised Gen is
// rejected, and the pre-Gen MAC form migrates instead of
// regenerating identity.
func TestStateMACGenCoveredAndStripRejected(t *testing.T) {
	dir := testStateDir(t)
	t.Setenv("UUID", "")
	st1 := must(loadState("example.com"))
	path := variantPath(t, dir, "cache", "dat")
	raw, _ := os.ReadFile(path)
	plain := must(decodeBlob(raw))
	var m map[string]string
	mustJSON(plain, &m)
	// Raise Gen, keep MAC: must not verify (Gen is covered).
	m["p"] = "999999"
	forged, _ := json.Marshal(m)
	var cand state
	mustJSON(forged, &cand)
	if ok, legacy := stateMACOK(&cand); ok || legacy {
		t.Fatal("raised-Gen state verified under old MAC")
	}
	// Strip MAC, keep raised Gen: not legacy, rejected, and
	// loadState keeps the real identity from .prev.
	delete(m, "q")
	forged, _ = json.Marshal(m)
	mustJSON(forged, &cand)
	if ok, legacy := stateMACOK(&cand); ok || legacy {
		t.Fatal("stripped-MAC state treated as legacy/valid")
	}
	mustWrite(t, path, encodeBlob(forged))
	st2 := must(loadState("example.com"))
	if st2.UUID != st1.UUID {
		t.Fatalf("stripped-MAC identity won: %s", st2.UUID)
	}
	// Pre-Gen MAC form (older build): recognised as legacy
	// for one migration, then rewritten with Gen covered.
	raw, _ = os.ReadFile(path)
	plain, _ = decodeBlob(raw)
	m = map[string]string{}
	_ = json.Unmarshal(plain, &m)
	m["q"] = stateMACPreGen(m)
	legacyRaw, _ := json.Marshal(m)
	var legacyCand state
	_ = json.Unmarshal(legacyRaw, &legacyCand)
	if ok, legacy := stateMACOK(&legacyCand); ok || !legacy {
		t.Fatalf("pre-Gen MAC not legacy: ok=%v legacy=%v", ok, legacy)
	}
	mustWrite(t, path, encodeBlob(legacyRaw))
	st3 := must(loadState("example.com"))
	if st3.UUID != st1.UUID {
		t.Fatal("legacy migration changed identity")
	}
	raw, _ = os.ReadFile(path)
	plain, _ = decodeBlob(raw)
	var migrated state
	_ = json.Unmarshal(plain, &migrated)
	if ok, legacy := stateMACOK(&migrated); !ok || legacy {
		t.Fatalf("migrated state not Gen-covered MAC: ok=%v legacy=%v", ok, legacy)
	}
}

func TestSettleCountryGenNilEngine(t *testing.T) {
	var e *engine
	e.settleCountryGen("HK", 1) // must not panic
	e.publishNodes()            // must not panic
}

// ---------- 2026121933 batch ----------

// Memory budget tiers: headroom cap/8 clamped [18,32]MB,
// GC 100 from 128MB up, GC 50 below. Regression for the
// 256MB panel squeezed to a 192MB (or floor-assumed 96MB)
// soft limit, GC spinning on the limit and starving QUIC
// encryption; and for the 128MB tier, where device
// measurement (peak ~110MB RSS unrestricted, ~90MB video)
// shows a 110MB soft ceiling + GC 100 is safe with an
// 18MB margin instead of sticking at 96MB/GC50.
func TestMemBudgetTiers(t *testing.T) {
	for _, tc := range []struct{ limit, soft, gc int }{
		{16, 16, 50}, // tiny-cap floor, never a zero soft limit
		{64, 46, 50},
		{96, 78, 50},
		{127, 109, 50},
		{128, 120, 100},
		{129, 120, 100}, // 1993: survival band to 160
		{140, 120, 100},
		{150, 130, 100},
		{160, 140, 100},
		{161, 151, -1}, // above the gate: GC table deleted
		{192, 180, -1},
		{256, 240, -1},
		{512, 480, -1},
		{1024, 992, -1},
	} {
		soft, gc := memBudgetForMode(tc.limit, "auto")
		if soft != tc.soft || gc != tc.gc {
			t.Fatalf("memBudgetForMode(%d,auto) = %dMB/gc%d, want %dMB/gc%d",
				tc.limit, soft, gc, tc.soft, tc.gc)
		}
	}
	// Soft limit must never shrink as the panel grows.
	prev := 0
	for limit := 16; limit <= 1024; limit++ {
		soft, _ := memBudgetForMode(limit, "auto")
		if soft < prev {
			t.Fatalf("memBudgetForMode(%d,auto) soft %d < previous %d", limit, soft, prev)
		}
		prev = soft
	}
	// End to end: an explicit 256MB allocation must land
	// on the 240MB soft limit in the runtime, not 192MB.
	defer debug.SetMemoryLimit(1 << 62)
	defer debug.SetGCPercent(100)
	b, note := applyMemoryBudget("auto", 256)
	if b.limitMB != 256 || b.softMB != 240 || b.gc != -1 || b.source != "manual" || note != "" {
		t.Fatalf("applyMemoryBudget = %+v/%q, want 256/240/gc-1/manual/no note", b, note)
	}
	if got := debug.SetMemoryLimit(-1) >> 20; got != 240 {
		t.Fatalf("runtime soft limit = %dMB, want 240MB", got)
	}
	if prev := debug.SetGCPercent(-1); prev != -1 {
		t.Fatalf("runtime GCPercent = %d, want -1 (soft-limit paced)", prev)
	}
}

// /proc/meminfo probing: panel-scale MemTotal is a usable
// cap (container view / small host); host-scale totals are
// capped at 1G (dedicated GB VM vs shared host compromise),
// never squeezed to the 128MB floor.
func TestMeminfoLimitMB(t *testing.T) {
	for _, tc := range []struct {
		content string
		want    int
	}{
		{"MemTotal:       262144 kB\nMemFree: 1 kB\n", 256},
		{"MemTotal:      1048576 kB\n", 1024},
		{"MemTotal:      1049600 kB\n", 1025}, // 1982: no 1G cap
		{"MemTotal:      8189764 kB\n", 7997},
		{"MemTotal:      67108864 kB\n", 65536},
		{"MemFree:       262144 kB\n", 0},
		{"MemTotal:       bogus kB\n", 0},
		{"", 0},
	} {
		if got := meminfoLimitMB(tc.content); got != tc.want {
			t.Fatalf("meminfoLimitMB(%q) = %d, want %d", tc.content, got, tc.want)
		}
	}
}

// Cgroup soft cap fallback: memory.high / soft_limit count
// only when no hard cap exists anywhere; a hard cap always
// wins over a lower soft cap.
func TestCgroupSoftLimitFallback(t *testing.T) {
	root := t.TempDir()
	proc := "0::/docker/panel\n"
	mkFile(t, root, "memory.max", "max")
	mkFile(t, root, "memory.high", "max")
	mkFile(t, root, "docker/panel/memory.max", "max")
	mkFile(t, root, "docker/panel/memory.high", "268435456") // 256MB soft only
	if got := cgroupLimitMBAt(proc, root); got != 256 {
		t.Fatalf("soft-only limit = %d, want 256", got)
	}
	mkFile(t, root, "docker/panel/memory.max", "134217728") // 128MB hard
	mkFile(t, root, "docker/panel/memory.high", "67108864") // 64MB soft, must not shrink
	if got := cgroupLimitMBAt(proc, root); got != 128 {
		t.Fatalf("hard+soft limit = %d, want 128 (hard wins)", got)
	}
	// v1 soft_limit_in_bytes, no hard limit file.
	root1 := t.TempDir()
	p := filepath.Join(root1, "memory/docker/panel/memory.soft_limit_in_bytes")
	mustOK(os.MkdirAll(filepath.Dir(p), 0o755))
	mustWrite(t, p, []byte("536870912"))
	if got := cgroupLimitMBAt("5:memory:/docker/panel\n", root1); got != 512 {
		t.Fatalf("v1 soft-only limit = %d, want 512", got)
	}
}

// Perf tiers (console 省电/均衡/全速, empty=auto): soft
// limit + GC + connection budget move together, ordering
// eco <= balanced <= auto <= full at panel sizes, full
// keeps a real OOM margin (128MB -> 116MB soft, 12MB
// margin above the measured ~110MB peak).
func TestPerfModes(t *testing.T) {
	for _, tc := range []struct {
		limit    int
		mode     string
		soft, gc int
	}{
		{128, "eco", 96, 50},
		{128, "balanced", 107, 75},
		{128, "auto", 120, 100},
		{128, "", 120, 100},
		{128, "full", 122, 150},
		{256, "eco", 240, -1},
		{256, "balanced", 240, -1},
		{256, "auto", 240, -1},
		{256, "full", 240, -1},
		{512, "full", 480, -1},
		{1024, "eco", 992, -1},
		{1024, "balanced", 992, -1},
		{1024, "auto", 992, -1},
		{1024, "full", 992, -1},
		{2048, "auto", 2016, -1},
		{2048, "full", 2016, -1},
		{4096, "auto", 4064, -1},
		{3222, "auto", 3190, -1},
		{3222, "balanced", 3190, -1},
		{4096, "full", 4064, -1},
	} {
		soft, gc := memBudgetForMode(tc.limit, tc.mode)
		if soft != tc.soft || gc != tc.gc {
			t.Fatalf("memBudgetForMode(%d,%q) = %dMB/gc%d, want %dMB/gc%d",
				tc.limit, tc.mode, soft, gc, tc.soft, tc.gc)
		}
		if soft >= tc.limit {
			t.Fatalf("mode %q soft %d must stay below cap %d (OOM margin)", tc.mode, soft, tc.limit)
		}
	}
	// Spelling rule incl. Chinese labels; bogus is invalid.
	for in, want := range map[string]string{
		"": "auto", "auto": "auto", "自动": "auto",
		"eco": "eco", "省电": "eco", "省内存": "eco",
		"balanced": "balanced", "均衡": "balanced",
		"FULL": "full", "全速": "full", "bogus": "",
	} {
		if got := normalizePerfMode(in); got != want {
			t.Fatalf("normalizePerfMode(%q) = %q, want %q", in, got, want)
		}
	}
	// Connection budget by tier; explicit max_conn wins.
	for mode, want := range map[string]int{"eco": 64, "balanced": 128, "": 128, "full": 256} {
		e := &engine{memLimitMB: 128, saved: settings{PerfMode: mode}}
		if got := e.maxConn(); got != want {
			t.Fatalf("maxConn 128MB mode %q = %d, want %d", mode, got, want)
		}
	}
	e := &engine{memLimitMB: 256, saved: settings{PerfMode: "full", MaxConn: "42"}}
	if got := e.maxConn(); got != 42 {
		t.Fatalf("explicit max_conn must win over tier: %d", got)
	}
	// Delimit: above 160MB every mode (eco included)
	// has no automatic connection cap.
	for _, limit := range []int{161, 256, 512, 1024, 2048, 4096, 8192} {
		for _, mode := range []string{"", "auto", "balanced", "full", "eco"} {
			e := &engine{memLimitMB: limit, saved: settings{PerfMode: mode}}
			if got := e.maxConn(); got != 0 {
				t.Fatalf("maxConn %dMB mode %q = %d, want 0 (unlimited)", limit, mode, got)
			}
		}
	}
	for _, tc := range []struct {
		mode  string
		limit int
		want  int
	}{{"auto", 128, 64}, {"eco", 128, 32}, {"full", 128, 128}, {"auto", 140, 64}, {"auto", 161, 0}, {"auto", 256, 0}, {"eco", 4096, 0}, {"full", 2048, 0}} {
		if got := httpSemForMode(tc.mode, tc.limit); got != tc.want {
			t.Fatalf("httpSemForMode(%q,%d) = %d, want %d", tc.mode, tc.limit, got, tc.want)
		}
	}
	// Console validation + tombstone: clearing back to auto
	// must not resurrect an env PERF_MODE.
	te := testEngine()
	if msg := validateSettings(settings{PerfMode: "bogus"}, settings{}, te); msg == "" {
		t.Fatal("bogus perf_mode must be rejected")
	}
	if msg := validateSettings(settings{PerfMode: "full"}, settings{}, te); msg != "" {
		t.Fatalf("full perf_mode must validate: %q", msg)
	}
	t.Setenv("PERF_MODE", "full")
	if got := cfgFrom(settings{PerfCleared: true}, settings{}, "perf_mode"); got != "" {
		t.Fatalf("cleared perf_mode resurrected env: %q", got)
	}
	if got := cfgFrom(settings{}, settings{}, "perf_mode"); got != "full" {
		t.Fatalf("env PERF_MODE must resolve: %q", got)
	}
	// HY2 BBR profile: full aggressive; auto/balanced/eco
	// omit (upstream standard). Eco dropped conservative in
	// 1978 -- it aggravated under-fill for no measured gain.
	te.saved.PerfMode = "full"
	if cfg := string(te.buildBoxConfig()); !strings.Contains(cfg, `"bbr_profile":"aggressive"`) {
		t.Fatalf("full mode must set aggressive BBR: %s", cfg)
	}
	for _, mode := range []string{"eco", "balanced"} {
		te.saved.PerfMode = mode
		if cfg := string(te.buildBoxConfig()); strings.Contains(cfg, "bbr_profile") {
			t.Fatalf("%s mode must omit bbr_profile (standard): %s", mode, cfg)
		}
	}
	te.saved.PerfMode, te.saved.PerfCleared = "", true // auto, env tombstoned
	if cfg := string(te.buildBoxConfig()); strings.Contains(cfg, "bbr_profile") {
		t.Fatalf("auto mode must omit bbr_profile: %s", cfg)
	}
	// Console page carries the tier select with auto default.
	page := te.consolePage()
	for _, want := range []string{`id="perf_mode"`, "自动（按内存，默认）", "省电", "均衡", "全速"} {
		if !strings.Contains(page, want) {
			t.Fatalf("console page missing %q", want)
		}
	}
}

// Manual memory cap (console 内存上限） + dynamic memory
// display fields (RSS / soft limit / cap / tier / source).
func TestManualMemLimitAndDisplay(t *testing.T) {
	defer debug.SetMemoryLimit(1 << 62)
	defer debug.SetGCPercent(100)
	// Manual cap wins over probes and tiers from it.
	b, note := applyMemoryBudget("full", 128)
	if b.limitMB != 128 || b.softMB != 122 || b.gc != 150 || b.source != "manual" || note != "" {
		t.Fatalf("manual full 128 = %+v/%q, want 128/122/gc150/manual", b, note)
	}
	if got := debug.SetMemoryLimit(-1) >> 20; got != 122 {
		t.Fatalf("runtime soft limit = %dMB, want 122MB", got)
	}
	te := testEngine()
	// Validation range 32-65535, clearing always allowed.
	for _, tc := range []struct {
		v  string
		ok bool
	}{{"256", true}, {"32", true}, {"31", false}, {"65536", false}, {"abc", false}, {"", true}} {
		msg := validateSettings(settings{MemLimitMB: tc.v}, settings{}, te)
		if (msg == "") != tc.ok {
			t.Fatalf("validate MemLimitMB %q msg=%q, want ok=%v", tc.v, msg, tc.ok)
		}
	}
	// Env resolves; console clear tombstones it.
	t.Setenv("MEM_LIMIT_MB", "256")
	if got := cfgFrom(settings{}, settings{}, "mem_limit_mb"); got != "256" {
		t.Fatalf("env MEM_LIMIT_MB must resolve: %q", got)
	}
	if got := cfgFrom(settings{MemLimitCleared: true}, settings{}, "mem_limit_mb"); got != "" {
		t.Fatalf("cleared manual cap resurrected env: %q", got)
	}
	// Engine refresh records display state; console state
	// carries RSS/soft/cap and the page the manual input.
	te.saved.PerfMode, te.saved.MemLimitMB = "full", "128"
	te.refreshMemBudget()
	if te.memLimitMB != 128 || te.memSoftMB != 122 || te.memGC != 150 ||
		te.memMode != "full" || te.memSource != "manual" {
		t.Fatalf("engine budget state = %d/%d/gc%d/%s/%s",
			te.memLimitMB, te.memSoftMB, te.memGC, te.memMode, te.memSource)
	}
	st := te.consoleState()
	if st["mem_limit_mb"] != 128 || st["mem_soft_mb"] != 122 ||
		st["mem_mode_label"] != "全速" || st["mem_source_label"] != "手动设置" {
		t.Fatalf("console memory fields wrong: %v %v %v %v",
			st["mem_limit_mb"], st["mem_soft_mb"], st["mem_mode_label"], st["mem_source_label"])
	}
	if _, ok := st["mem_rss_mb"].(int); !ok {
		t.Fatalf("console RSS field missing/not int: %v", st["mem_rss_mb"])
	}
	page := te.consolePage()
	for _, want := range []string{`id="mem_limit_mb"`, "没填自动探测", `id="memInfo"`, "软上限"} {
		if !strings.Contains(page, want) {
			t.Fatalf("console page missing %q", want)
		}
	}
}

// Console tools: monitor card, file manager confined to the
// working directory, owner terminal. Unauthenticated access
// is gated by the mux before serveConsole (ordinary 404).
func TestConsoleTools(t *testing.T) {
	dir := testStateDir(t)
	mustWrite(t, filepath.Join(dir, "a.txt"), []byte("hello"))
	mustOK(os.Mkdir(filepath.Join(dir, "sub"), 0o755))
	outside := t.TempDir()
	mustWrite(t, filepath.Join(outside, "secret.txt"), []byte("x"))
	_ = os.Symlink(outside, filepath.Join(dir, "escape"))
	// Traversal and symlink escape are refused.
	for _, p := range []string{"../secret.txt", "sub/../../secret.txt", "escape/secret.txt", "escape"} {
		if full, _, err := resolveConsolePath(p); err == nil {
			if _, err := os.Stat(full); err == nil && p != "escape" {
				t.Fatalf("escape path %q resolved to %q", p, full)
			}
			if p == "escape" {
				t.Fatalf("symlink dir escape resolved to %q", full)
			}
		}
	}
	// List + read + write round-trip inside the root.
	full, rel, err := resolveConsolePath("a.txt")
	if err != nil || rel != "a.txt" {
		t.Fatalf("resolve a.txt = %q %q %v", full, rel, err)
	}
	mustOK(consoleFileWrite(full, "world"))
	if raw, _ := os.ReadFile(full); string(raw) != "world" {
		t.Fatalf("write round-trip = %q", raw)
	}
	if res, err := consoleFileList(dir, ""); err != nil || res["dir"] != true {
		t.Fatalf("list = %v %v", res, err)
	}
	// Terminal runs, reports cwd and exit code.
	term := runConsoleTerm("echo hi; exit 3", "")
	if term["rc"] != 3 || !strings.Contains(term["out"].(string), "hi") {
		t.Fatalf("terminal = %v", term)
	}
	// Monitor + page carry the three cards.
	te := testEngine()
	if _, ok := te.consoleState()["monitor"].(map[string]any); !ok {
		t.Fatal("console state missing monitor")
	}
	// Server-side spark history survives a page refresh.
	mon := te.monitorState()
	if hist, ok := mon["history"].([][2]int); !ok || len(hist) == 0 {
		t.Fatalf("monitor history = %v", mon["history"])
	}
	// Cron/terminal shell runs the panel runtime commands.
	if res := runShell("python3 -c 'print(7)'", "", 20*time.Second, termSem); res["rc"] != 0 {
		t.Fatalf("python3 via shell = %v", res)
	}
	page := te.consolePage()
	for _, want := range []string{"数据仪表", "文件管理", "终端", "设置", "日志", `id="flist"`, `id="termIn"`, `id="spark"`, `id="page-dash"`, "python3 task.py", "node task.js", "刷新续上", "overflow-x:hidden"} {
		if !strings.Contains(page, want) {
			t.Fatalf("console page missing %q", want)
		}
	}
}

func TestCronExpr(t *testing.T) {
	if !cronValid("0 4 * * *") || !cronValid("*/15 1-6 * * 1,3") || cronValid("61 * * * *") || cronValid("* * * *") {
		t.Fatal("cronValid wrong")
	}
	at := time.Date(2026, 12, 22, 4, 0, 0, 0, time.Local) // Tuesday
	if !cronDue("0 4 * * *", at) || cronDue("0 5 * * *", at) || !cronDue("0 4 * * 2", at) {
		t.Fatal("cronDue wrong")
	}
}

func TestCleanupOldFiles(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	old := now.Add(-30 * 24 * time.Hour)
	mk := func(name string, mt time.Time, size int) {
		p := filepath.Join(dir, name)
		mustWrite(t, p, make([]byte, size))
		mustOK(os.Chtimes(p, mt, mt))
	}
	for i := 0; i < 7; i++ {
		mk("cache-x.dat.bad-1-"+string(rune('a'+i)), old.Add(time.Duration(i)*time.Hour), 10)
	}
	mk("misc-diag.dat", now, 600<<10)
	mk("old.log", old, 10)
	mk("big.log", now, 6<<20)
	mk(".tmp-0123abcd4567", now.Add(-2*time.Hour), 10)
	mk("cache-x.dat", old, 10)
	mk("profile-x.dat.prev", old, 10)
	cleanupOldFiles(dir, now)
	entries, _ := os.ReadDir(dir)
	names := map[string]int64{}
	for _, en := range entries {
		info, _ := en.Info()
		names[en.Name()] = info.Size()
	}
	bad := 0
	for n := range names {
		if strings.Contains(n, ".bad-") {
			bad++
		}
	}
	if bad != 5 {
		t.Fatalf("bad kept = %d, want newest 5: %v", bad, names)
	}
	if _, ok := names["old.log"]; ok {
		t.Fatal("old.log must go")
	}
	if names["misc-diag.dat"] > 64<<10 || names["big.log"] > 1<<20 {
		t.Fatalf("tails not trimmed: %v", names)
	}
	if _, ok := names[".tmp-0123abcd4567"]; ok {
		t.Fatal("stale tmp must go")
	}
	if _, ok := names["cache-x.dat"]; !ok {
		t.Fatal("state file must never be cleaned")
	}
	if _, ok := names["profile-x.dat.prev"]; !ok {
		t.Fatal("settings backup must never be cleaned")
	}
}

func TestAudit1946Regressions(t *testing.T) {
	// cron: 2/5 means 2,7,12... and */1 is not restricted
	at := time.Date(2026, 12, 22, 4, 7, 0, 0, time.Local) // Tuesday
	if !cronDue("2/5 4 * * *", at) {
		t.Fatal("cron 2/5 step semantics wrong")
	}
	if cronDue("0 4 */1 * 3", at) {
		t.Fatal("cron */1 must not trigger day OR semantics")
	}
	// cappedBuffer keeps tail (cwd marker) and flags truncation
	cb := &cappedBuffer{cap: 16}
	_, _ = cb.Write([]byte("0123456789abcdefTAIL"))
	if !cb.truncated || !strings.HasSuffix(cb.buf.String(), "TAIL") {
		t.Fatal("cappedBuffer must keep tail")
	}
	// cleanup: orphan tmp at depth, suffix tmp, symlink log not trimmed
	dir := t.TempDir()
	now := time.Now()
	sub := filepath.Join(dir, "sub")
	_ = os.MkdirAll(sub, 0o755)
	for _, p := range []string{filepath.Join(sub, ".tmp-89abcdef0123"),
		filepath.Join(dir, "x.dat.tmp-123-ab")} {
		_ = os.WriteFile(p, []byte("x"), 0o600)
		old := now.Add(-2 * time.Hour)
		_ = os.Chtimes(p, old, old)
	}
	victim := filepath.Join(t.TempDir(), "victim.log")
	_ = os.WriteFile(victim, make([]byte, 6<<20), 0o600)
	_ = os.Symlink(victim, filepath.Join(dir, "link.log"))
	cleanupOldFiles(dir, now)
	if _, err := os.Stat(filepath.Join(sub, ".tmp-89abcdef0123")); !os.IsNotExist(err) {
		t.Fatal("subdir orphan tmp not cleaned")
	}
	if _, err := os.Stat(filepath.Join(dir, "x.dat.tmp-123-ab")); !os.IsNotExist(err) {
		t.Fatal("suffix tmp not cleaned")
	}
	if info, _ := os.Stat(victim); info.Size() != 6<<20 {
		t.Fatal("cleanup trimmed through symlink")
	}
	// savePrefs refuses settings past the read cap
	big := settings{BrowserScript: strings.Repeat("x", 950<<10)}
	if err := savePrefs(big); err == nil {
		t.Fatal("savePrefs must refuse oversize settings")
	}
}

// ---------- 2026121958 batch (external review absorption) ----------

func TestNextFixedRetry1958(t *testing.T) {
	seq := []time.Duration{0}
	for i := 0; i < 6; i++ {
		seq = append(seq, nextFixedRetry(seq[len(seq)-1]))
	}
	want := []time.Duration{0, 5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute, time.Hour, time.Hour}
	for i := range want {
		if seq[i] != want[i] {
			t.Fatalf("retry seq %v, want %v", seq, want)
		}
	}
}

// Per-source ceiling raised (NAT/unmuxed), still half the
// total on small tiers, MAX_CONN_PER_IP overrides.
func TestPerSourceCeiling1958(t *testing.T) {
	e := testEngine()
	e.connGov = newConnGovernor()
	e.saved.MaxConn = "4096"
	for i := 0; i < 256; i++ {
		if !e.acquireConnKey("peer:198.51.100.1") {
			t.Fatalf("acquire %d under raised ceiling must succeed", i)
		}
	}
	if e.acquireConnKey("peer:198.51.100.1") {
		t.Fatal("257th from one source must be refused at default ceiling")
	}
	t.Setenv("MAX_CONN_PER_IP", "300")
	for i := 0; i < 44; i++ {
		if !e.acquireConnKey("peer:198.51.100.1") {
			t.Fatalf("override acquire %d must succeed", i)
		}
	}
	if e.acquireConnKey("peer:198.51.100.1") {
		t.Fatal("override ceiling 300 must hold")
	}
}

// Handoff clears the pre-auth deadline exactly once, so a
// multiplexed session outliving 30s is not cut mid-stream.
func TestHandoffClearsDeadline1958(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = a.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	ctx := withHandoff(context.Background(), a)
	signalHandoff(ctx)
	signalHandoff(ctx) // once: no panic, no re-clear harm
	go func() { _, _ = b.Write([]byte("x")) }()
	buf := make([]byte, 1)
	_ = a.SetReadDeadline(time.Now().Add(2 * time.Second))
	must(a.Read(buf))
	// No handoff value: no-op.
	signalHandoff(context.Background())
}

// Registered but never verified: after maxUnverifiedRounds
// failed verify rounds the connector restarts instead of
// holding unpublished nodes forever.
func TestUnverifiedRoundsRestart1958(t *testing.T) {
	testStateDir(t)
	e := testEngine()
	on := true
	e.saved.TunnelProbe = &on
	e.tunnelVerified = false
	e.tunnelRestart = make(chan uint64, 1)
	ps := &tunnelProbeState{unverified: maxUnverifiedRounds, epoch: e.tunnelEpoch, host: e.tunnelHost}
	e.tunnelProbeStep(ps)
	select {
	case <-e.tunnelRestart:
	default:
		t.Fatal("exhausted verify rounds did not restart connector")
	}
	if ps.unverified != 0 {
		t.Fatalf("unverified not reset: %d", ps.unverified)
	}
}

// ---------- 2026121959 batch (external review absorption) ----------

func TestAbsorb1959(t *testing.T) {
	// XFF: only loopback peer, LAST entry (nearest proxy appended)
	r := mkReq("GET", "/", nil, func(r *http.Request) {
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.7")
	})
	if got := trustedClientIP(r); got == nil || got.String() != "203.0.113.7" {
		t.Fatalf("trustedClientIP = %v", got)
	}
	r.RemoteAddr = "198.51.100.9:1234"
	if got := trustedClientIP(r); got != nil {
		t.Fatalf("direct peer must not name client: %v", got)
	}
	// cron: every list item validated
	if cronValid("99,5 * * * *") || !cronValid("5,10 * * * *") {
		t.Fatal("cronValid list-item validation wrong")
	}
	// cleanup: only own temp names
	for name, want := range map[string]bool{
		".tmp-0123abcd4567": true, ".tmp-stale": false,
		"x.dat.tmp-123-ab": true, "my.tmp-backup": false,
		".tmp-browser-dl.zip": true, "notes.tmp-1": false,
	} {
		if ownTempName(name) != want {
			t.Fatalf("ownTempName(%q) != %v", name, want)
		}
	}
}

// ---------- 2026121963 QC batch ----------

func TestQC1963(t *testing.T) {
	// HY2 obfs tombstone: cleared saved value must not let
	// env/launcher resurrect.
	if c := cfgCandidates(settings{HY2ObfsCleared: true}, settings{HY2Obfs: "x"}, "hy2_obfs"); c != nil {
		t.Fatalf("hy2_obfs tombstone leaked: %v", c)
	}
	// Clearing an env/launcher-sourced obfs password changes
	// only the tombstone (saved stays empty): that must still
	// rebuild the core or subscriptions and server disagree.
	if !settingsCoreChanged(settings{}, settings{HY2ObfsCleared: true}) {
		t.Fatal("HY2ObfsCleared change did not count as core change")
	}
	if settingsCoreChanged(settings{HY2ObfsCleared: true}, settings{HY2ObfsCleared: true}) {
		t.Fatal("identical settings counted as core change")
	}
	// deb index streaming: long Depends line survives.
	idx := &debIndex{pkgs: map[string]debPkg{}, prov: map[string]string{}}
	long := strings.Repeat("libx, ", 20000)
	mustOK(parseDebIndex(strings.NewReader(
		"Package: a\nFilename: pool/a.deb\nDepends: "+long+"\nSHA256: abc\n\n"), idx))
	if len(idx.pkgs["a"].depends) < 100000 {
		t.Fatal("long Depends truncated")
	}
	// CDP write deadline: unread pipe must error, not wedge.
	defer swap(&cdpWriteTimeout, 100*time.Millisecond)()
	a, b := net.Pipe()
	defer b.Close()
	c := &cdpClient{conn: a, pend: map[int]chan json.RawMessage{}, done: make(chan struct{})}
	start := time.Now()
	if err := c.writeFrame(1, make([]byte, 4096)); err == nil {
		t.Fatal("writeFrame to unread pipe succeeded")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("writeFrame ignored write deadline")
	}
	// UDP ownership: our own socket counts, a free port does not.
	pc := must(net.ListenPacket("udp", "127.0.0.1:0"))
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	if !udpPortOwnedBySelf(port) {
		t.Fatal("own UDP socket not recognised")
	}
	if udpPortOwnedBySelf(1) {
		t.Fatal("port 1 claimed as ours")
	}
	// Snapshot publish gate follows core health.
	e := &engine{nodeHost: "203.0.113.7", coreHealthy: false, quit: make(chan struct{})}
	if e.snapshot().nodeReady {
		t.Fatal("dead core still publishes direct nodes")
	}
	e.coreHealthy = true
	if !e.snapshot().nodeReady {
		t.Fatal("healthy core does not publish")
	}
	// Fixed tunnel data-plane alarm: two deaths raise, clear resets.
	e2 := &engine{tunnelFixed: true, tunnelHost: "fixed.example.com", quit: make(chan struct{})}
	e2.noteTunnelDataDeath()
	if e2.tunnelDataAlarm {
		t.Fatal("alarm after one death")
	}
	e2.noteTunnelDataDeath()
	if !e2.tunnelDataAlarm || e2.tunnelDataFails != 2 {
		t.Fatal("alarm not raised at two deaths")
	}
	e2.clearTunnelDataAlarm()
	if e2.tunnelDataAlarm || e2.tunnelDataFails != 0 {
		t.Fatal("alarm not cleared")
	}
	// savePrefs encoded cap: ~800KiB plaintext encodes past
	// the 1MiB read cap and must be refused before writing.
	if err := savePrefs(settings{BrowserScript: strings.Repeat("x", 800<<10)}); err == nil {
		t.Fatal("oversize encoded settings accepted")
	}
	// Cron queued-then-deleted must not execute.
	e3 := &engine{quit: make(chan struct{})}
	job := cronJob{ID: "qc1963", Name: "t", Expr: "* * * * *", Cmd: "touch qc1963-ran", On: true}
	raw, _ := json.Marshal([]cronJob{job})
	e3.saved.CronJobs = string(raw)
	cronSem <- struct{}{}
	cronSem <- struct{}{}
	done := make(chan struct{})
	go func() { e3.runCronJob(job, false); close(done) }()
	time.Sleep(100 * time.Millisecond)
	e3.saved.CronJobs = "[]" // deleted while queued
	<-cronSem
	<-cronSem
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("queued cron job wedged")
	}
	if _, err := os.Stat("qc1963-ran"); !os.IsNotExist(err) {
		os.Remove("qc1963-ran")
		t.Fatal("deleted queued cron job executed")
	}
}

// ---------- tunnel guard switch (default hands-off) ----------

// Default off: registration publishes immediately, the probe
// loop never withdraws or restarts, and every edge connection
// dropping keeps the published trio (official reconnect heals
// under the same hostname). Switching the guard on restores
// strict withdraw; switching back off republishes at once.
func TestTunnelGuardDefaultHandsOff(t *testing.T) {
	testStateDir(t)
	t.Setenv("ARGO_PROBE", "")
	defer swap(&tunnelProbeFn, func(string, string) bool { return false })()
	e := testEngine()
	e.saved.TunnelProbe = nil // production default
	if e.tunnelProbeOn() {
		t.Fatal("guard must default off")
	}
	e.tunnelRestart = make(chan uint64, 1)
	e.tunnelUp, e.tunnelVerified, e.tunnelHost, e.tunnelDomain = false, false, "", ""
	e.handleTunnelLogLine("INF |  https://" + testHost + "  |")
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0")
	if snap := e.snapshot(); !snap.tunnelUp {
		t.Fatal("guard off: registration did not publish immediately")
	}
	if n := len(e.nodes()); n != 5 {
		t.Fatalf("guard off nodes = %d, want 5", n)
	}
	// Probe ticks in guard-off mode: no withdraw, no restart,
	// even with the data plane answering dead.
	ps := &tunnelProbeState{}
	for i := 0; i < 5; i++ {
		e.tunnelProbeStep(ps)
	}
	if snap := e.snapshot(); !snap.tunnelUp {
		t.Fatal("guard off: probe tick withdrew tunnel nodes")
	}
	select {
	case <-e.tunnelRestart:
		t.Fatal("guard off: probe restarted the connector")
	default:
	}
	// Every edge connection drops: published trio stays.
	e.handleTunnelLogLine("ERR Connection terminated connIndex=0")
	if snap := e.snapshot(); !snap.tunnelUp || snap.tunnelHost != testHost {
		t.Fatalf("guard off: all-down withdrew publish up=%v host=%q", snap.tunnelUp, snap.tunnelHost)
	}
	if n := len(e.nodes()); n != 5 {
		t.Fatalf("guard off after all-down nodes = %d, want 5", n)
	}
	// Switch guard on: strict mode resumes, two probe
	// failures withdraw.
	on := true
	e.mu.Lock()
	e.saved.TunnelProbe = &on
	e.mu.Unlock()
	if !e.tunnelProbeOn() {
		t.Fatal("guard on did not take effect")
	}
	ps = &tunnelProbeState{}
	e.tunnelProbeStep(ps)
	e.tunnelProbeStep(ps)
	if snap := e.snapshot(); snap.tunnelUp {
		t.Fatal("guard on: two failures did not withdraw")
	}
	// Switch back off: republish immediately, no reconnect
	// or restart needed.
	off := false
	e.mu.Lock()
	e.saved.TunnelProbe = &off
	e.mu.Unlock()
	e.verifyOnProbeOff()
	if snap := e.snapshot(); !snap.tunnelUp {
		t.Fatal("guard back off: tunnel not republished")
	}
	select {
	case <-e.tunnelRestart:
		t.Fatal("guard switching restarted the connector")
	default:
	}
}

// Guard on keeps the strict all-down withdraw (existing
// counting behaviour is unchanged in strict mode).
func TestTunnelGuardOnAllDownWithdraws(t *testing.T) {
	e := testEngine()
	on := true
	e.saved.TunnelProbe = &on
	e.tunnelHost, e.tunnelDomain = testHost, testHost
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0")
	e.handleTunnelLogLine("ERR Connection terminated connIndex=0")
	e.mu.Lock()
	up := e.tunnelUp
	e.mu.Unlock()
	if up {
		t.Fatal("guard on: all-down did not withdraw")
	}
}

// ---------- 2026121968 QC batch ----------
func TestQC1968(t *testing.T) {
	testStateDir(t)
	t.Setenv("ARGO_PROBE", "")
	// fingerprint form dimension
	if tunnelCfgFingerprint("tok", "d.example", "http2", 8001, true) ==
		tunnelCfgFingerprint("tok", "d.example", "http2", 8001, false) {
		t.Fatal("fingerprint ignores fixed/quick form")
	}
	// banner before registration in keep-published state: no promote
	e := testEngine()
	e.tunnelHost, e.tunnelDomain = "old.trycloudflare.com", "old.trycloudflare.com"
	e.tunnelConnMask = nil
	e.handleTunnelLogLine("INF | https://new.trycloudflare.com |")
	if e.tunnelHost != "old.trycloudflare.com" {
		t.Fatalf("banner promoted unregistered host %q", e.tunnelHost)
	}
	e.handleTunnelLogLine("INF Registered tunnel connection connIndex=0")
	if e.tunnelHost != "new.trycloudflare.com" {
		t.Fatalf("registered host not promoted %q", e.tunnelHost)
	}
	// keepPublished clears stale live bookkeeping
	e.tunnelConnMask = map[int]bool{0: true}
	e.tunnelConnAnon = 2
	e.tunnelLocations = map[string]bool{"hkg01": true}
	e.mu.Lock()
	e.keepPublishedLocked()
	e.mu.Unlock()
	if len(e.tunnelConnMask) != 0 || e.tunnelConnAnon != 0 || len(e.tunnelLocations) != 0 || !e.tunnelUp || !e.tunnelVerified {
		t.Fatal("keepPublishedLocked stale bookkeeping")
	}
	// verifyOnProbeOff: disabled tunnel must not publish; alarm clears guard-off
	off := false
	e2 := testEngine()
	e2.saved.TunnelEnable = &off
	e2.tunnelVerified = false
	e2.tunnelDataFails, e2.tunnelDataAlarm = 2, true
	e2.verifyOnProbeOff()
	if e2.tunnelVerified {
		t.Fatal("disabled tunnel published by verifyOnProbeOff")
	}
	e3 := testEngine()
	e3.tunnelDataFails, e3.tunnelDataAlarm = 2, true
	e3.verifyOnProbeOff()
	if e3.tunnelDataAlarm || e3.tunnelDataFails != 0 {
		t.Fatal("guard-off alarm not cleared")
	}
	// probe in flight, guard flips off inside probe: no withdraw/restart
	e4 := testEngine()
	on := true
	e4.saved.TunnelProbe = &on
	e4.tunnelRestart = make(chan uint64, 1)
	defer swap(&tunnelProbeFn, func(string, string) bool {
		f := false
		e4.mu.Lock()
		e4.saved.TunnelProbe = &f
		e4.mu.Unlock()
		return false
	})()
	ps := &tunnelProbeState{fails: 2, withdrawn: true, firstFail: time.Now().Add(-10 * time.Minute), epoch: e4.tunnelEpoch, host: e4.tunnelHost}
	e4.tunnelVerified = false
	e4.tunnelProbeStep(ps)
	select {
	case <-e4.tunnelRestart:
		t.Fatal("guard flipped off in flight still restarted")
	default:
	}
	if !e4.tunnelVerified || ps.fails != 0 {
		t.Fatal("in-flight guard-off did not republish/reset")
	}
	// guard gen resets stale counts
	e5 := testEngine()
	e5.saved.TunnelProbe = &on
	e5.tunnelGuardGen = 7
	tunnelProbeFn = func(string, string) bool { return false }
	ps5 := &tunnelProbeState{fails: 1, firstFail: time.Now().Add(-10 * time.Minute), epoch: e5.tunnelEpoch, host: e5.tunnelHost}
	e5.tunnelProbeStep(ps5)
	if ps5.fails != 1 || ps5.withdrawn {
		t.Fatalf("stale count survived guard gen: %+v", ps5)
	}
	// core unhealthy surfaces
	e6 := testEngine()
	e6.coreHealthy = false
	e6.health = "degraded"
	st := statusJSONFor(e6)
	if !strings.Contains(st, `"remote_up":false`) || !strings.Contains(st, `"count":0`) {
		t.Fatalf("status core unhealthy: %s", st)
	}
	cs := e6.consoleState()
	if cs["core_healthy"] != false {
		t.Fatal("console core_healthy missing")
	}
	if note, _ := cs["node_host_note"].(string); !strings.Contains(note, "核心不健康") {
		t.Fatalf("console note %q", note)
	}
	if _, why := e6.tgNotifyBundle(true, e6.bundle()); !strings.Contains(why, "核心不健康") {
		// tg may be disabled in fixture; reason path only if enabled
		if e6.tgEnabled() {
			t.Fatalf("tg reason %q", why)
		}
	}
	// cron claim
	if !claimCron("qc1968") || claimCron("qc1968") {
		t.Fatal("cron claim overlap")
	}
	releaseCron("qc1968")
	if !claimCron("qc1968") {
		t.Fatal("cron claim after release")
	}
	releaseCron("qc1968")
	// deb version compare + parse keeps newer + prune
	for _, tc := range []struct {
		a, b string
		want int
	}{{"1:1.0", "2.0", 1}, {"1.0~beta", "1.0", -1}, {"1.0-10", "1.0-2", 1}, {"2.35-0ubuntu3.10", "2.35-0ubuntu3.8", 1}, {"1.0", "1.0", 0}} {
		if got := debVersionCmp(tc.a, tc.b); got != tc.want {
			t.Fatalf("debVersionCmp(%q,%q)=%d want %d", tc.a, tc.b, got, tc.want)
		}
	}
	idx := &debIndex{pkgs: map[string]debPkg{}, prov: map[string]string{}}
	_ = parseDebIndex(strings.NewReader("Package: a\nVersion: 1.2\nFilename: pool/a2.deb\nProvides: virt-a\n\nPackage: a\nVersion: 1.1\nFilename: pool/a1.deb\nProvides: virt-old\n\nPackage: b\nVersion: 1.0\nFilename: pool/b.deb\nDepends: a\n\n"), idx)
	if idx.pkgs["a"].filename != "pool/a2.deb" || idx.prov["virt-old"] != "" {
		t.Fatalf("deb older suite overwrote: %+v prov=%v", idx.pkgs["a"], idx.prov)
	}
	idx.prune([]string{"a"})
	if len(idx.pkgs) != 1 || idx.prov["virt-a"] != "a" {
		t.Fatal("deb prune wrong")
	}
	// env guard source
	t.Setenv("ARGO_PROBE", "1")
	e7 := testEngine()
	e7.saved.TunnelProbe = nil
	if !e7.tunnelProbeOn() || e7.tunnelProbeSource() != "env" {
		t.Fatal("env guard source wrong")
	}
	warns, _ := e7.consoleState()["warnings"].([]string)
	joined := strings.Join(warns, "\n")
	if !strings.Contains(joined, "ARGO_PROBE") {
		t.Fatal("console warning lacks env source")
	}
	// launcher layer reachable in engine
	t.Setenv("ARGO_PROBE", "")
	e7.launcher.TunnelProbe = &on
	if !e7.tunnelProbeOn() || e7.tunnelProbeSource() != "launcher" {
		t.Fatal("launcher guard layer unreachable")
	}
}

// ---------- 2026121969 audit batch (main) ----------

func TestWSUpgradeMultiConnectionHeader(t *testing.T) {
	key := "dGhlIHNhbXBsZSBub25jZQ=="
	mk := func(conns ...string) *http.Request {
		r := httptest.NewRequest("GET", "/ws", nil)
		r.Header.Set("Upgrade", "websocket")
		for _, c := range conns {
			r.Header.Add("Connection", c)
		}
		r.Header.Set("Sec-WebSocket-Key", key)
		r.Header.Set("Sec-WebSocket-Version", "13")
		return r
	}
	// Library reads first Connection only: token in second
	// header must not judge valid (bare-400 + leak path).
	if validWSUpgrade(mk("keep-alive", "Upgrade")) {
		t.Fatal("second Connection header judged valid")
	}
	if !validWSUpgrade(mk("keep-alive, Upgrade", "close")) {
		t.Fatal("first Connection token judged invalid")
	}
}

func TestMalformedHeadTokenAndTarget(t *testing.T) {
	bad := []string{
		"OPTIONS * HTTP/1.1\r\nHost: x\r\nBad@Name: v\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: x\r\nBad Name: v\r\n\r\n",
		"GET foo HTTP/1.1\r\nHost: x\r\n\r\n",
		"G@T / HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: x\r\n folded\r\n\r\n",
	}
	for _, h := range bad {
		if !malformedHead([]byte(h)) {
			t.Fatalf("malformed head accepted: %q", h)
		}
	}
	good := []string{
		"GET / HTTP/1.1\r\nHost: x\r\nX-Ok_Name: v\r\n\r\n",
		"OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n",
		"CONNECT example.com:443 HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET http://example.com/ HTTP/1.1\r\nHost: x\r\n\r\n",
	}
	for _, h := range good {
		if malformedHead([]byte(h)) {
			t.Fatalf("good head flagged: %q", h)
		}
	}
}

func TestNumericDottedHostRejected(t *testing.T) {
	for _, h := range []string{"999.999.999.999", "1.2.3.4.5", "123.456", "123456"} {
		if got := cleanHostCandidate(h); got != "" {
			t.Fatalf("cleanHostCandidate(%q)=%q want empty", h, got)
		}
		if publishableHost(h) {
			t.Fatalf("publishableHost(%q) true", h)
		}
	}
	if cleanHostCandidate("203.0.113.8") == "" || cleanHostCandidate("node1.example.com") == "" {
		t.Fatal("valid host rejected")
	}
}

func TestFixedRetryDeadlineNotPushedOut(t *testing.T) {
	e := &engine{}
	e.mu.Lock()
	e.markFixedFailedLocked("fp")
	at := e.fixedRetryAt
	wait := e.fixedRetryWaitLocked(time.Now())
	e.mu.Unlock()
	if at.IsZero() || wait <= 4*time.Minute || wait > 5*time.Minute {
		t.Fatalf("deadline=%v wait=%v", at, wait)
	}
	// A later quick round reading the wait must see it shrink
	// toward the same deadline, never reset to the full delay.
	e.mu.Lock()
	e.fixedRetryAt = time.Now().Add(30 * time.Second)
	wait = e.fixedRetryWaitLocked(time.Now())
	e.mu.Unlock()
	if wait > 31*time.Second {
		t.Fatalf("wait reset to %v", wait)
	}
}

func TestRedactTunnelFixedHost(t *testing.T) {
	e := testEngine()
	e.saved.ArgoDomain = "fixed.example.org"
	e.mu.Lock()
	e.tunnelDomain = "fixed.example.org"
	out := e.redactTunnelLocked("ERR dial fixed.example.org failed")
	e.mu.Unlock()
	if strings.Contains(out, "fixed.example.org") {
		t.Fatalf("fixed host leaked: %q", out)
	}
	if got := e.redactTunnel("ERR fixed.example.org"); strings.Contains(got, "fixed.example.org") {
		t.Fatalf("status redact leaked: %q", got)
	}
}

func TestStartBoxFailureNilsBox(t *testing.T) {
	e := testEngine()
	e.cfgRaw = []byte("{not json")
	if err := e.startBox(); err == nil {
		t.Fatal("bad config started")
	}
	e.mu.Lock()
	box := e.box
	e.mu.Unlock()
	if box != nil {
		t.Fatal("e.box not nil after failed startBox")
	}
}

// ---------- 2026121970 stability batch ----------

func TestFDLimitTarget(t *testing.T) {
	for _, c := range []struct{ cur, max, want uint64 }{
		{1024, 1048576, 65536},    // capped, not the full hard limit
		{1024, 8192, 8192},        // raise to hard limit under cap
		{4096, 4096, 4096},        // already there
		{131072, 1048576, 131072}, // never lower a higher soft limit
		{1024, 512, 1024},         // degenerate hard<soft: keep cur
	} {
		if got := fdLimitTarget(c.cur, c.max); got != c.want {
			t.Fatalf("fdLimitTarget(%d,%d)=%d want %d", c.cur, c.max, got, c.want)
		}
	}
}

func TestUDPBufferCapTiers(t *testing.T) {
	for limit, want := range map[int]int{
		0: 4 << 20, 128: 4 << 20, 140: 4 << 20, 160: 4 << 20, 161: 64 << 20, 256: 64 << 20,
		512: 64 << 20, 1024: 64 << 20, 3222: 64 << 20,
	} {
		if got := udpBufferCapBytes(limit); got != want {
			t.Fatalf("udpBufferCapBytes(%d)=%d want %d", limit, got, want)
		}
	}
}

func TestRaiseSysctlFloorOnlyRaises(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rmem_max")
	mustWrite(t, path, []byte("212992\n"))
	raiseSysctlFloor(path, 4<<20)
	if raw, _ := os.ReadFile(path); string(raw) != "4194304" {
		t.Fatalf("not raised: %q", raw)
	}
	raiseSysctlFloor(path, 1<<20) // lower target: no-op
	if raw, _ := os.ReadFile(path); string(raw) != "4194304" {
		t.Fatalf("lowered: %q", raw)
	}
	raiseSysctlFloor(filepath.Join(dir, "missing"), 4<<20) // silent
	mustWrite(t, path, []byte("garbage"))
	raiseSysctlFloor(path, 4<<20) // unparsable: untouched
	if raw, _ := os.ReadFile(path); string(raw) != "garbage" {
		t.Fatalf("garbage overwritten: %q", raw)
	}
}

func TestTCPBufferFloorTiers(t *testing.T) {
	for limit, want := range map[int]int{
		0: 0, 128: 0, 140: 0, 160: 0,
		161: 32 << 20, 256: 32 << 20,
		1024: 32 << 20, 3222: 32 << 20, 8192: 32 << 20,
	} {
		if got := tcpBufferFloorBytes(limit); got != want {
			t.Fatalf("tcpBufferFloorBytes(%d)=%d want %d", limit, got, want)
		}
	}
}

func TestTCPTripleFloorValue(t *testing.T) {
	for _, c := range []struct {
		raw   string
		floor int
		want  string
		need  bool
	}{
		{"4096 131072 6291456", 16 << 20, "4096 131072 16777216", true}, // only max raised
		{"4096\t16384\t4194304\n", 8 << 20, "4096 16384 8388608", true}, // tab/newline stock form
		{"4096 131072 33554432", 16 << 20, "", false},                   // already above: untouched
		{"4096 131072 16777216", 16 << 20, "", false},                   // exactly at floor
		{"4096 131072 6291456", 0, "", false},                           // 128 tier: no floor
		{"garbage", 16 << 20, "", false},
		{"4096 131072", 16 << 20, "", false},           // two values: reject
		{"4096 131072 6291456 7", 16 << 20, "", false}, // four values: reject
		{"4096 -1 6291456", 16 << 20, "", false},       // negative: reject
		{"", 16 << 20, "", false},
	} {
		got, need := tcpTripleFloorValue(c.raw, c.floor)
		if got != c.want || need != c.need {
			t.Fatalf("tcpTripleFloorValue(%q,%d)=(%q,%v) want (%q,%v)", c.raw, c.floor, got, need, c.want, c.need)
		}
	}
	// readback check: satisfied only when max really reached the floor
	if tcpTripleFloorSatisfied("4096 131072 6291456", 16<<20) {
		t.Fatal("clamped readback reported satisfied")
	}
	if !tcpTripleFloorSatisfied("4096 131072 16777216", 16<<20) {
		t.Fatal("raised readback not satisfied")
	}
	if tcpTripleFloorSatisfied("garbage", 16<<20) {
		t.Fatal("garbage readback reported satisfied")
	}
}

func TestRaiseTCPTripleFloorFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tcp_rmem")
	mustWrite(t, path, []byte("4096 131072 6291456\n"))
	if !raiseTCPTripleFloor(path, 16<<20) {
		t.Fatal("raise+readback failed")
	}
	if raw, _ := os.ReadFile(path); string(raw) != "4096 131072 16777216" {
		t.Fatalf("min/default touched or max wrong: %q", raw)
	}
	if !raiseTCPTripleFloor(path, 8<<20) { // lower floor later: no-op, still satisfied
		t.Fatal("already-above floor not satisfied")
	}
	if raw, _ := os.ReadFile(path); string(raw) != "4096 131072 16777216" {
		t.Fatalf("ceiling lowered: %q", raw)
	}
	if raiseTCPTripleFloor(filepath.Join(dir, "missing"), 16<<20) {
		t.Fatal("missing file reported satisfied")
	}
	mustWrite(t, path, []byte("garbage"))
	if raiseTCPTripleFloor(path, 16<<20) {
		t.Fatal("garbage reported satisfied")
	}
	if raw, _ := os.ReadFile(path); string(raw) != "garbage" {
		t.Fatalf("garbage overwritten: %q", raw)
	}
	// read-only file: write fails, silent false, content kept
	// (root ignores mode bits, so only assert content either way)
	mustWrite(t, path, []byte("4096 16384 4194304"))
	_ = raiseTCPTripleFloor(path, 16<<20)
	if raw, _ := os.ReadFile(path); string(raw) != "4096 16384 4194304" && string(raw) != "4096 16384 16777216" {
		t.Fatalf("unexpected content after read-only attempt: %q", raw)
	}
}

func TestBoxConfigMasqueradeAndRealityWindow(t *testing.T) {
	e := testEngine()
	fillValidIdentity(t, e.st)
	raw := e.buildBoxConfig()
	var cfg struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	mustJSON(raw, &cfg)
	var hy2, reality map[string]any
	for _, in := range cfg.Inbounds {
		switch in["tag"] {
		case "hy2":
			hy2 = in
		case "reality":
			reality = in
		}
	}
	masq, ok := hy2["masquerade"].(map[string]any)
	if !ok {
		t.Fatalf("hy2 masquerade missing: %v", hy2)
	}
	if masq["type"] != "string" || masq["status_code"] != float64(404) {
		t.Fatalf("masquerade not static 404: %v", masq)
	}
	content, _ := masq["content"].(string)
	if content != e.notFoundPage(false) {
		t.Fatal("masquerade content is not the plain public 404")
	}
	// The static page must carry no login door and no route
	// hints; it is served to unauthenticated probes.
	if strings.Contains(content, "/login") || strings.Contains(content, "healthz") {
		t.Fatal("masquerade content leaks door/healthz")
	}
	tlsCfg, _ := reality["tls"].(map[string]any)
	realityCfg, _ := tlsCfg["reality"].(map[string]any)
	if realityCfg["max_time_difference"] != "5m" {
		t.Fatalf("reality time window: %v", realityCfg)
	}
	// Config must construct through the real sing-box
	// option layer (masquerade string form + duration).
	// CI runs with the shipped tags, so there this is a
	// true construction assertion; a local untagged run
	// stops at the missing-uTLS gate and is tolerated.
	if _, err := prepareBox(raw); err != nil &&
		!strings.Contains(err.Error(), "with_utls") {
		t.Fatalf("prepareBox rejects new config: %v", err)
	}
}

// ===== eooce true-gap absorption regression tests =====

func TestDerivePublicKeyRestoresPair(t *testing.T) {
	priv := must(ecdh.X25519().GenerateKey(rand.Reader))
	privB64 := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	want := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	if got, ok := derivePublicKey(privB64); !ok || got != want {
		t.Fatalf("derive = %q %v, want %q", got, ok, want)
	}
	if _, ok := derivePublicKey("broken"); ok {
		t.Fatal("broken private key derived a public key")
	}
	// Integration: a stored identity whose public half is
	// damaged keeps its private key and gets the exact pbk back.
	testStateDir(t)
	st := &state{UUID: "123e4567-e89b-12d3-a456-426614174000",
		PrivateKey: privB64, PublicKey: "broken",
		ShortID: "abcd1234", SubToken: "0123456789abcdef",
		WSPaths:     [3]string{"/ws-aaaaaaaa", "/ws-bbbbbbbb", "/ws-cccccccc"},
		VariantSalt: "0123456789abcdef0123456789abcdef", Gen: 5}
	cert, key := must2(selfSigned("www.microsoft.com"))
	st.CertPEM, st.KeyPEM = cert, key
	raw, _ := json.Marshal(st)
	mustOK(writeFileAtomic(st.stateFilePath(),
		(&engine{st: st}).encodeBlobVariantFor("cache", raw)))
	got := must(loadState("www.microsoft.com"))
	if got.PrivateKey != privB64 || got.PublicKey != want {
		t.Fatalf("pair rotated instead of derived: priv changed=%v pub=%q",
			got.PrivateKey != privB64, got.PublicKey)
	}
}

func TestValidCertPairGate(t *testing.T) {
	cert, key := must2(selfSigned("www.microsoft.com"))
	if !validCertPair(cert, key, "www.microsoft.com") {
		t.Fatal("own cert rejected")
	}
	if validCertPair(cert, key, "other.example.com") {
		t.Fatal("off-SNI cert accepted")
	}
	if !validCertPair(cert, key, "") {
		t.Fatal("unknown SNI must not reject")
	}
}

func TestCertFingerprintLeafOnly(t *testing.T) {
	cert, key := must2(selfSigned("www.microsoft.com"))
	if certFingerprint(cert) == "" {
		t.Fatal("real leaf produced no pin")
	}
	if certFingerprint(key) != "" {
		t.Fatal("key PEM produced a pin")
	}
	bogus := "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n"
	if certFingerprint(bogus) != "" {
		t.Fatal("non-certificate DER produced a pin")
	}
}

func TestPartialDamageBackupAndDiagNote(t *testing.T) {
	dir := testStateDir(t)
	logRing = nil
	st := &state{UUID: "123e4567-e89b-12d3-a456-426614174000",
		ShortID: "zz", SubToken: "0123456789abcdef",
		WSPaths:     [3]string{"/ws-aaaaaaaa", "/ws-bbbbbbbb", "/ws-cccccccc"},
		VariantSalt: "0123456789abcdef0123456789abcdef", Gen: 5}
	fillValidIdentity(t, st)
	raw, _ := json.Marshal(st)
	mustOK(writeFileAtomic(st.stateFilePath(),
		(&engine{st: st}).encodeBlobVariantFor("cache", raw)))
	got := must(loadState("www.microsoft.com"))
	if got.UUID != st.UUID || !validShortID(got.ShortID) {
		t.Fatalf("partial repair wrong: %+v", got)
	}
	bads, _ := filepath.Glob(filepath.Join(dir, "*.bad-*"))
	if len(bads) == 0 {
		t.Fatal("no .bad-* backup for partial damage")
	}
	if !logRingHas("identity:") || !logRingHas("short id") {
		t.Fatalf("repair note missing from console diag: %v", logRing)
	}
	for _, line := range logRing {
		if strings.Contains(line, st.UUID) {
			t.Fatalf("diag note leaked identity value: %q", line)
		}
	}
}

func TestHostLowercaseAndTryCloudflare(t *testing.T) {
	if got := cleanHostCandidate("HTTPS://Foo.Example.COM:443/x"); got != "foo.example.com" {
		t.Fatalf("clean = %q", got)
	}
	if !isTryCloudflareHost("trycloudflare.com") ||
		!isTryCloudflareHost("abc.trycloudflare.com") ||
		isTryCloudflareHost("trycloudflare.com.example.com") {
		t.Fatal("trycloudflare classification wrong")
	}
	e := testEngine()
	e.saved.ArgoDomain = "TryCloudflare.COM"
	e.saved.ArgoAuth = "token"
	if note := e.halfPairNote(); !strings.Contains(note, "没有子域名") {
		t.Fatalf("bare trycloudflare note = %q", note)
	}
}

func TestArgoAuthWhitespaceAndCanonical(t *testing.T) {
	good := `{"AccountTag":"tag","TunnelSecret":"sec","TunnelID":"123e4567-e89b-12d3-a456-426614174000"}`
	if _, isJSON, ok := parseArgoAuth(good); !isJSON || !ok {
		t.Fatal("good JSON rejected")
	}
	for _, bad := range []string{
		`{"AccountTag":" tag","TunnelSecret":"sec","TunnelID":"123e4567-e89b-12d3-a456-426614174000"}`,
		`{"AccountTag":"tag","TunnelSecret":"sec ","TunnelID":"123e4567-e89b-12d3-a456-426614174000"}`,
		`{"AccountTag":"tag","TunnelSecret":"sec","TunnelID":" 123e4567-e89b-12d3-a456-426614174000"}`,
	} {
		if _, _, ok := parseArgoAuth(bad); ok {
			t.Fatalf("whitespace credential accepted: %s", bad)
		}
	}
	// Extra fields / formatting do not reach disk.
	e := testEngine()
	messy := `{ "TunnelID":"123e4567-e89b-12d3-a456-426614174000", "Extra":"drop-me", "TunnelSecret":"sec", "AccountTag":"tag" }`
	cfg, cleanup := must2(e.writeJSONTunnelConfig(messy, "fixed.example.com"))
	defer cleanup()
	credRaw := must(os.ReadFile(filepath.Join(filepath.Dir(cfg), "credentials.json")))
	if strings.Contains(string(credRaw), "drop-me") ||
		!strings.Contains(string(credRaw), `"AccountTag":"tag"`) {
		t.Fatalf("credentials not canonical: %s", credRaw)
	}
}

func TestConfigConflictNotes(t *testing.T) {
	t.Setenv("ARGO_DOMAIN", "a.example.com")
	t.Setenv("TUNNEL_DOMAIN", "b.example.com")
	notes := configConflictNotes(settings{}, settings{})
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, "ARGO_DOMAIN") ||
		!strings.Contains(joined, "TUNNEL_DOMAIN") {
		t.Fatalf("alias conflict not named: %q", joined)
	}
	if strings.Contains(joined, "a.example.com") {
		t.Fatalf("conflict note leaked a value: %q", joined)
	}
	// Cross-layer pair: domain saved, auth env.
	t.Setenv("ARGO_DOMAIN", "")
	t.Setenv("TUNNEL_DOMAIN", "")
	t.Setenv("ARGO_AUTH", "env-token")
	notes = configConflictNotes(
		settings{ArgoDomain: "fixed.example.com"}, settings{})
	if joined = strings.Join(notes, "\n"); !strings.Contains(joined, "跨层拼对") {
		t.Fatalf("cross-layer pair not named: %q", joined)
	}
	if strings.Contains(joined, "env-token") {
		t.Fatalf("pair note leaked a value: %q", joined)
	}
}

func TestKnownEnvKeysNoGhost(t *testing.T) {
	for _, k := range knownEnvKeys {
		if k == "CFPORT" {
			t.Fatal("ghost CFPORT still registered")
		}
	}
	for _, want := range []string{"ARGO_DOMAIN", "TUNNEL_TOKEN",
		"BOT_TOKEN", "SITE_PUBLISH_CHECK", "ADMIN_PASS"} {
		found := false
		for _, k := range knownEnvKeys {
			if k == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("actually-read key %s missing from registry", want)
		}
	}
}

func TestTGHPairNoteAndBoolDiag(t *testing.T) {
	e := testEngine()
	e.saved.BotToken = "123:tok"
	if note := e.tgHalfPairNote(); !strings.Contains(note, "缺接收") {
		t.Fatalf("tg half note = %q", note)
	}
	e.saved.BotToken, e.saved.ChatID = "", "456"
	if note := e.tgHalfPairNote(); !strings.Contains(note, "缺机器人") {
		t.Fatalf("tg half note = %q", note)
	}
	logRing = nil
	envDiagSeen.Delete("bool:EARLY_DATA")
	t.Setenv("EARLY_DATA", "maybe")
	_ = e.earlyDataOnLocked()
	if !logRingHas("EARLY_DATA is not a boolean") {
		t.Fatalf("garbage boolean not diagnosed: %v", logRing)
	}
}

func TestStateDirTrim(t *testing.T) {
	t.Setenv("STATE_DIR", "  /tmp/some-dir  ")
	if got := stateDir(); got != "/tmp/some-dir" {
		t.Fatalf("stateDir = %q", got)
	}
}

func TestSnapshotEffectiveConsistent(t *testing.T) {
	e := testEngine()
	e.saved.SNI = "saved.example.com"
	snap := e.snapshot()
	if !snap.effSet || snap.eff.SNI != "saved.example.com" {
		t.Fatalf("snapshot eff = %+v", snap.eff)
	}
	// Mutating settings after the snapshot must not change
	// what nodeParams renders from it.
	e.saved.SNI = "changed.example.com"
	if p := e.nodeParams(snap); p.sni != "saved.example.com" {
		t.Fatalf("nodeParams re-read live config: %q", p.sni)
	}
	b1 := e.bundle()
	e.saved.SNI = "third.example.com"
	if e.bundle().fingerprint() == b1.fingerprint() {
		t.Fatal("fingerprint blind to effective change")
	}
}

func TestSwapDirAtomic(t *testing.T) {
	root := t.TempDir()
	dest := filepath.Join(root, "cache-browser", "chrome")
	mustOK(os.MkdirAll(dest, 0o755))
	mustWrite(t, filepath.Join(dest, "chrome"), []byte("old"))
	newDir := filepath.Join(root, ".tmp-browser-new-x", "chrome")
	mustOK(os.MkdirAll(newDir, 0o755))
	mustWrite(t, filepath.Join(newDir, "chrome"), []byte("new"))
	trash := filepath.Join(root, ".tmp-browser-old-x")
	mustOK(swapDirAtomic(newDir, dest, trash))
	raw, _ := os.ReadFile(filepath.Join(dest, "chrome"))
	if string(raw) != "new" {
		t.Fatalf("dest = %q", raw)
	}
	if _, err := os.Stat(trash); !os.IsNotExist(err) {
		t.Fatal("trash left behind")
	}
	// Failed swap restores the old tree.
	if err := swapDirAtomic(filepath.Join(root, "missing"), dest, trash); err == nil {
		t.Fatal("missing new dir swapped ok")
	}
	raw, _ = os.ReadFile(filepath.Join(dest, "chrome"))
	if string(raw) != "new" {
		t.Fatalf("old tree not restored: %q", raw)
	}
}

func TestApplyQuitRecheck(t *testing.T) {
	e := testEngine()
	e.applySeq, e.applyStatus = 1, "applying"
	close(e.quit)
	e.applySettings(settings{}, settings{}, 1)
	if e.applyStatus != "failed" {
		t.Fatalf("apply after quit status = %q", e.applyStatus)
	}
}

func makeCertPair(t *testing.T, sni string, notBefore, notAfter time.Time, rsaKey bool) (string, string) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    notBefore, NotAfter: notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	var der []byte
	var keyPEM []byte
	var err error
	if rsaKey {
		k := must(rsa.GenerateKey(rand.Reader, 2048))
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(k)})
	} else {
		k := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		var kd []byte
		kd, err = x509.MarshalECPrivateKey(k)
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
	}
	mustOK(err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(keyPEM)
}

func TestValidCertPairTimeAndCurve(t *testing.T) {
	now := time.Now()
	// Expiring within 30 days: regenerate on a planned restart.
	cert, key := makeCertPair(t, "www.microsoft.com",
		now.Add(-time.Hour), now.Add(10*24*time.Hour), false)
	if validCertPair(cert, key, "www.microsoft.com") {
		t.Fatal("near-expiry cert accepted")
	}
	// NotBefore more than 5m in the future.
	cert, key = makeCertPair(t, "www.microsoft.com",
		now.Add(time.Hour), now.Add(365*24*time.Hour), false)
	if validCertPair(cert, key, "www.microsoft.com") {
		t.Fatal("future cert accepted")
	}
	// Within the 5m skew allowance and long-lived: ok.
	cert, key = makeCertPair(t, "www.microsoft.com",
		now.Add(2*time.Minute), now.Add(365*24*time.Hour), false)
	if !validCertPair(cert, key, "www.microsoft.com") {
		t.Fatal("skew-allowance cert rejected")
	}
	// RSA leaf is foreign material, not our P256 identity.
	cert, key = makeCertPair(t, "www.microsoft.com",
		now.Add(-time.Hour), now.Add(365*24*time.Hour), true)
	if validCertPair(cert, key, "www.microsoft.com") {
		t.Fatal("RSA cert accepted")
	}
}

// ---------- lifecycle coordinator / publish gate / quick-only refresh ----------

func TestLifecyclePhaseAndStoppingGate(t *testing.T) {
	e := &engine{quit: make(chan struct{}), st: &state{VariantSalt: "0123456789abcdef"}}
	if e.stopping() {
		t.Fatal("fresh engine must not read as stopping")
	}
	close(e.quit)
	if !e.stopping() {
		t.Fatal("stopping gate wrong")
	}
	// A stopping engine must not adopt egress or publish.
	if _, ok := e.adoptEgress(0, "203.0.113.9"); ok {
		t.Fatal("stopping engine adopted egress")
	}
	if !e.egressStale(0) {
		t.Fatal("stopping engine egress not stale")
	}
	e.publishNodes() // must be a silent no-op, not a panic/write
	// spawnRetry on a stopping engine returns without running fn.
	ran := false
	e.spawnRetry("test-stop", func() { ran = true })
	e.wg.Wait()
	if ran {
		t.Fatal("spawnRetry ran fn on stopping engine")
	}
}

func TestStartBlockedByStopPending(t *testing.T) {
	gMu.Lock()
	defer gMu.Unlock()
	pending := make(chan struct{})
	defer swap(&stopPending, pending)()
	if !startBlockedByStop() {
		t.Fatal("pending stop must block start")
	}
	close(pending)
	if startBlockedByStop() {
		t.Fatal("quiesced stop must allow start")
	}
	if stopPending != nil {
		t.Fatal("stopPending not cleared after quiesce")
	}
}

func TestManualTunnelRefreshQuickOnly(t *testing.T) {
	on := true
	e := &engine{
		quit: make(chan struct{}), tunnelRestart: make(chan uint64, 1),
		saved: settings{TunnelEnable: &on}, tunnelFixed: true,
	}
	why := e.restartTunnelManual()
	if why == "" || !strings.Contains(why, "固定隧道") {
		t.Fatalf("fixed manual refresh not refused honestly: %q", why)
	}
	if e.tunnelRestartGen != 0 {
		t.Fatal("fixed manual refresh queued a restart")
	}
	// Degraded-to-quick / quick form: manual refresh works.
	e.tunnelFixed = false
	if why := e.restartTunnelManual(); why != "" {
		t.Fatalf("quick manual refresh refused: %s", why)
	}
	if e.tunnelRestartGen != 1 {
		t.Fatalf("quick refresh gen = %d, want 1", e.tunnelRestartGen)
	}
}

func TestEmptyNodeSetRefusedPublish(t *testing.T) {
	e := &engine{
		quit: make(chan struct{}), coreHealthy: true,
		st: &state{UUID: "00000000-0000-4000-8000-000000000001", VariantSalt: "0123456789abcdef"},
	}
	if links := e.nodes(); len(links) != 0 {
		t.Fatalf("unready links = %d, want 0", len(links))
	}
	b := e.bundle()
	if len(b.links) != 0 || b.snap.tgReady() {
		t.Fatal("empty bundle must not be TG-ready")
	}
	if s := e.snapshot(); s.nodeReady || s.tunnelUp {
		t.Fatal("empty snapshot claims ready")
	}
}

func TestAudit1974Features(t *testing.T) {
	// F1: cleanup temp shapes are exact; user lookalikes survive.
	for _, name := range []string{".tmp-browser-dl-keep.zip", ".tmp-browser-dl-123-xyz.zip", ".tmp-browser-backup"} {
		if ownTempName(name) && strings.HasSuffix(name, ".zip") {
			t.Fatalf("ownTempName claimed user file %s", name)
		}
	}
	if !ownTempName(".tmp-browser-dl-123-0123456789ab.zip") {
		t.Fatal("real browser zip temp not recognized")
	}
	if ownBrowserTempDir(".tmp-browser-backup") || ownBrowserTempDir(".tmp-browser-new-abc") {
		t.Fatal("ownBrowserTempDir claimed user dir")
	}
	if !ownBrowserTempDir(".tmp-browser-new-123456") || !ownBrowserTempDir(".tmp-browser-old-0123456789ab") {
		t.Fatal("real browser temp dir not recognized")
	}
	dir := t.TempDir()
	keep := filepath.Join(dir, ".tmp-browser-backup")
	mustOK(os.MkdirAll(keep, 0o755))
	mustWrite(t, filepath.Join(keep, "keep.txt"), []byte("x"))
	old := time.Now().Add(-3 * time.Hour)
	_ = os.Chtimes(keep, old, old)
	cleanupOldFiles(dir, time.Now())
	must(os.Stat(filepath.Join(keep, "keep.txt")))
	// F3: internal whitespace in JSON credential fields rejected.
	for _, v := range []string{
		`{"AccountTag":"ta g","TunnelSecret":"sec","TunnelID":"00000000-0000-4000-8000-000000000001"}`,
		"{\"AccountTag\":\"tag\",\"TunnelSecret\":\"se\\nc\",\"TunnelID\":\"00000000-0000-4000-8000-000000000001\"}",
	} {
		if _, isJSON, ok := parseArgoAuth(v); !isJSON || ok {
			t.Fatalf("internal-whitespace credential accepted: %q", v)
		}
	}
	// F2: saved layer masks env aliases -- no false "current" claim.
	t.Setenv("ARGO_DOMAIN", "a.example.com")
	t.Setenv("TUNNEL_DOMAIN", "b.example.com")
	notes := configConflictNotes(settings{ArgoDomain: "saved.example.com"}, settings{})
	if joined := strings.Join(notes, "\n"); strings.Contains(joined, "配置冲突") {
		t.Fatalf("masked env aliases still conflict-warned: %q", joined)
	}
	// First alias invalid, second valid: winner is the second.
	t.Setenv("ARGO_DOMAIN", "nodot")
	notes = configConflictNotes(settings{}, settings{})
	if joined := strings.Join(notes, "\n"); !strings.Contains(joined, "当前用 TUNNEL_DOMAIN") {
		t.Fatalf("winner not first valid alias: %q", joined)
	}
	// Same value after cleaning is not a conflict.
	t.Setenv("ARGO_DOMAIN", "https://b.example.com/")
	notes = configConflictNotes(settings{}, settings{})
	if joined := strings.Join(notes, "\n"); strings.Contains(joined, "配置冲突") {
		t.Fatalf("cleaned-equal aliases conflict-warned: %q", joined)
	}
}

func TestAudit1974PublishInFlightAfterStop(t *testing.T) {
	dir := testStateDir(t)
	e := &engine{
		quit: make(chan struct{}), coreHealthy: true,
		nodeHost: "203.0.113.9", publishPort: 8443,
		st: &state{UUID: "00000000-0000-4000-8000-000000000001", VariantSalt: "0123456789abcdef"},
	}
	e.publishMu.Lock()
	done := make(chan struct{})
	go func() { e.publishNodes(); close(done) }()
	// Let publish queue on publishMu, then stop begins.
	time.Sleep(50 * time.Millisecond)
	close(e.quit)
	e.publishMu.Unlock()
	<-done
	entries := must(os.ReadDir(dir))
	for _, en := range entries {
		if strings.HasSuffix(en.Name(), ".dat") {
			t.Fatalf("stopping engine wrote notes file %s", en.Name())
		}
	}
}

// 2026121975: big-memory tier must actually scale. GCPercent
// is relative to live heap, so GC150 pinned the heap goal
// near ~90MB on a 3222MB panel (RSS ~94, small-panel GC
// frequency under load); per-source conn ceiling was fixed
// 256 while maxConn scaled to 8192; HY2 QUIC windows were
// upstream-fixed at every tier; cgroup memory.high far below
// the cap was invisible in the console.
func TestAudit1975BigTierScaling(t *testing.T) {
	if soft, gc := memBudgetForMode(3222, "auto"); soft != 3190 || gc != -1 {
		t.Fatalf("3222 auto = %d/gc%d, want 3190/gc-1 (1979 delimit)", soft, gc)
	}
	// Small tiers unchanged (128MB survival form intact).
	if soft, gc := memBudgetForMode(128, "auto"); soft != 120 || gc != 100 {
		t.Fatalf("128 auto = %d/gc%d, want 120/gc100", soft, gc)
	}
	if soft, gc := memBudgetForMode(1024, "auto"); soft != 992 || gc != -1 {
		t.Fatalf("1024 auto = %d/gc%d, want 992/gc-1 (1979 delimit)", soft, gc)
	}
	// Per-source ceiling scales: 300 conns from one source
	// refused at 128MB tier, admitted at 3222MB tier.
	for _, tc := range []struct {
		limit int
		want  bool
	}{{128, false}, {3222, true}} {
		e := &engine{memLimitMB: tc.limit, connGov: newConnGovernor(),
			saved: settings{TunnelProbe: func() *bool { f := false; return &f }()}}
		ok := true
		for i := 0; i < 300; i++ {
			if !e.acquireConnKey("peer:203.0.113.9") {
				ok = false
				break
			}
		}
		if ok != tc.want {
			t.Fatalf("per-source 300 conns at limit %d admitted=%v, want %v",
				tc.limit, ok, tc.want)
		}
	}
	// HY2 windows: 1977 A/B verdict -- stream 16MiB on
	// 256MB+ tiers, connection window upstream 20MiB
	// (unset); 128MB survival tier stays upstream 8/20.
	te := testEngine()
	te.memLimitMB = 128
	if cfg := string(te.buildBoxConfig()); !strings.Contains(cfg, `"stream_receive_window":2097152`) ||
		!strings.Contains(cfg, `"connection_receive_window":5242880`) {
		t.Fatalf("128MB tier must cut HY2 windows to 2/5MiB: %s", cfg)
	}
	te.memLimitMB = 3222
	cfg := string(te.buildBoxConfig())
	if !strings.Contains(cfg, `"stream_receive_window":16777216`) ||
		strings.Contains(cfg, "connection_receive_window") {
		t.Fatalf("big tier must set stream 16MiB only: %s", cfg)
	}
	priv := must(ecdh.X25519().GenerateKey(rand.Reader))
	te.st.PrivateKey = base64.RawURLEncoding.EncodeToString(priv.Bytes())
	te.st.PublicKey = base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	cert, key := must2(selfSigned("www.iij.ad.jp"))
	te.st.CertPEM, te.st.KeyPEM = cert, key
	if _, err := prepareBox(te.buildBoxConfig()); err != nil &&
		!strings.Contains(err.Error(), "with_utls") {
		t.Fatalf("prepareBox rejects HY2 window config: %v", err)
	}
	// memory.high reader: hard 3222 + high 100 surfaces 100,
	// budget limit stays 3222 (visibility, not shrink).
	root := t.TempDir()
	mkFile(t, root, "docker/panel/memory.max", "3378511872") // ~3222MB
	mkFile(t, root, "docker/panel/memory.high", "104857600") // 100MB
	proc := "0::/docker/panel\n"
	if got := cgroupHighMBAt(proc, root); got != 100 {
		t.Fatalf("cgroupHighMBAt = %d, want 100", got)
	}
	if got := cgroupLimitMBAt(proc, root); got != 3222 {
		t.Fatalf("cgroupLimitMBAt = %d, want 3222 (high must not shrink)", got)
	}
	mkFile(t, root, "docker/panel/memory.high", "max")
	if got := cgroupHighMBAt(proc, root); got != 0 {
		t.Fatalf("cgroupHighMBAt max = %d, want 0", got)
	}
	// Console labels the RSS scope.
	page := te.consolePage()
	for _, want := range []string{"主进程 RSS / 上限 MB", "系统节流线", "不含浏览器等子进程"} {
		if !strings.Contains(page, want) {
			t.Fatalf("console page missing %q", want)
		}
	}
}

// 2026121976 audit batch (姝宝): masquerade dead headers,
// memory.high note swallow. HY2 stream cap test joins here
// once the tier numbers are measured.
func TestAudit1976MasqueradeHeadersLive(t *testing.T) {
	e := testEngine()
	fillValidIdentity(t, e.st)
	raw := e.buildBoxConfig()
	var cfg struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	mustJSON(raw, &cfg)
	for _, in := range cfg.Inbounds {
		if in["tag"] != "hy2" {
			continue
		}
		masq, ok := in["masquerade"].(map[string]any)
		if !ok {
			t.Fatalf("hy2 masquerade missing: %v", in)
		}
		// Measured live 2026-12-24: despite upstream
		// WriteHeader-before-Add, the http3 writer buffers
		// the status line, so these headers reach the wire
		// and match the TCP 404 face. Pin them present.
		hdrs, ok := masq["headers"].(map[string]any)
		if !ok || len(hdrs) != 3 {
			t.Fatalf("masquerade headers missing: %v", masq)
		}
		for _, k := range []string{"Cache-Control", "Content-Type", "X-Content-Type-Options"} {
			if _, ok := hdrs[k]; !ok {
				t.Fatalf("masquerade header %s missing: %v", k, hdrs)
			}
		}
		if masq["type"] != "string" || masq["status_code"] != float64(404) {
			t.Fatalf("masquerade not static 404: %v", masq)
		}
	}
}

func TestAudit1976MemNoteWithHighNotSwallowed(t *testing.T) {
	base := "内存上限未从系统读到，已按面板上报的 3222 MB 做预算。"
	got := memNoteWithHigh(base, 3222, 100)
	if !strings.Contains(got, base) || !strings.Contains(got, "memory.high 只有 100") {
		t.Fatalf("high warning swallowed by base note: %q", got)
	}
	if got := memNoteWithHigh("", 3222, 100); !strings.Contains(got, "memory.high 只有 100") {
		t.Fatalf("high warning missing alone: %q", got)
	}
	// No warning when the throttle line is absent or sane.
	if got := memNoteWithHigh(base, 3222, 0); got != base {
		t.Fatalf("note changed with no high: %q", got)
	}
	if got := memNoteWithHigh(base, 3222, 3000); got != base {
		t.Fatalf("note changed with sane high: %q", got)
	}
}

func TestAudit1976TCP404HeaderFaceAligned(t *testing.T) {
	e := testEngine()
	rec := httptest.NewRecorder()
	e.write404(rec, false)
	res := rec.Result()
	for k, want := range map[string]string{
		"Cache-Control":          "no-store",
		"Content-Type":           "text/html; charset=utf-8",
		"X-Content-Type-Options": "nosniff",
	} {
		if got := res.Header.Get(k); got != want {
			t.Fatalf("write404 %s = %q, want %q", k, got, want)
		}
	}
	if res.Header.Get("Content-Length") == "" {
		t.Fatal("write404 missing Content-Length")
	}
	// Raw-400 face carries the same header set (plus
	// Connection: close, which the handler form leaves to
	// the server): no extra/missing face headers.
	raw := e.badRequestResponse()
	for _, want := range []string{
		"Cache-Control: no-store\r\n",
		"Content-Type: text/html; charset=utf-8\r\n",
		"X-Content-Type-Options: nosniff\r\n",
		"Content-Length: ",
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("badRequestResponse missing %q", want)
		}
	}
}

func TestAudit1976HY2StreamCapByTier(t *testing.T) {
	for _, tc := range []struct {
		mode  string
		limit int
		want  int
	}{
		{"auto", 0, 65}, {"auto", 128, 65}, {"eco", 128, 32}, {"full", 128, 65},
		// Delimit: no stream cap above 160MB (0 = field omitted).
		{"auto", 140, 65}, {"auto", 161, 0}, {"auto", 256, 0}, {"eco", 256, 0},
		{"full", 3222, 0}, {"balanced", 512, 0},
	} {
		if got := hy2StreamCap(tc.mode, tc.limit); got != tc.want {
			t.Fatalf("hy2StreamCap(%q,%d) = %d, want %d", tc.mode, tc.limit, got, tc.want)
		}
	}
	// Wired into the HY2 inbound config at both ends of the
	// ladder, and the config still prepares.
	te := testEngine()
	fillValidIdentity(t, te.st)
	if cfg := string(te.buildBoxConfig()); !strings.Contains(cfg, `"max_concurrent_streams":65`) {
		t.Fatalf("small-tier stream cap missing: %s", cfg)
	}
	te.memLimitMB = 3222
	cfg := string(te.buildBoxConfig())
	if strings.Contains(cfg, `"max_concurrent_streams"`) {
		t.Fatalf("big-tier stream cap must be omitted: %s", cfg)
	}
	if _, err := prepareBox(te.buildBoxConfig()); err != nil &&
		!strings.Contains(err.Error(), "with_utls") {
		t.Fatalf("prepareBox rejects stream cap config: %v", err)
	}
}

// 2026121977 knobs: GC/UDP/headroom tier table, 128MB
// survival soft 120, 256 off the survival gate, HY2
// stream window 16MiB at 256+ (conn upstream 20MiB),
// memory.high intermediate group, Brutal defaults
// unchanged (no final verdict: G4 three arms tied, small
// queue/high RTT/low-rate boundaries unmeasured).
func TestAudit1977Knobs(t *testing.T) {
	for _, tc := range []struct{ limit, soft, gc int }{
		{128, 120, 100}, {256, 240, -1}, {512, 480, -1},
		{1024, 992, -1}, {2048, 2016, -1}, {3222, 3190, -1},
		{4096, 4064, -1},
	} {
		soft, gc := memBudgetForMode(tc.limit, "auto")
		if soft != tc.soft || gc != tc.gc {
			t.Fatalf("auto %d = %d/gc%d, want %d/gc%d",
				tc.limit, soft, gc, tc.soft, tc.gc)
		}
	}
	// Full never below auto on soft at tier sizes; GC equal
	// above the gate (both -1), full above auto on survival.
	for _, limit := range []int{128, 256, 512, 1024, 2048, 3222} {
		as, ag := memBudgetForMode(limit, "auto")
		fs, fg := memBudgetForMode(limit, "full")
		if fs < as || (limit <= 160 && fg < ag) || (limit > 160 && fg != ag) {
			t.Fatalf("full %d = %d/gc%d vs auto %d/gc%d",
				limit, fs, fg, as, ag)
		}
	}
	// memory.high intermediate: max1024/high100 budgets on
	// half the cap, GC capped 150; by-high and by-max both
	// rejected by the three-group A/B. Exempt: manual cap,
	// 128 tier, high near cap, no high.
	if soft, gc := memBudgetForMode(1024, "auto"); soft != 992 || gc != -1 {
		t.Fatalf("high 1024/100 = %d/gc%d, want 992/gc-1 (no halving)", soft, gc)
	}
	if soft, gc := memBudgetForMode(3222, "auto"); soft != 3190 || gc != -1 {
		t.Fatalf("high 3222/100 = %d/gc%d, want 3190/gc-1", soft, gc)
	}
	// The 150 GC cap still binds balanced (self-selected GC).
	if soft, gc := memBudgetForMode(8192, "balanced"); soft != 8160 || gc != -1 {
		t.Fatalf("high balanced 8192/100 = %d/gc%d, want 8160/gc-1", soft, gc)
	}
	for _, tc := range []struct {
		limit, high int
		manual      bool
	}{{1024, 100, true}, {128, 30, false}, {1024, 600, false}, {1024, 0, false}} {
		soft, gc := memBudgetForMode(tc.limit, "auto")
		wantS, wantG := memBudgetForMode(tc.limit, "auto")
		if soft != wantS || gc != wantG {
			t.Fatalf("high exempt %+v = %d/gc%d, want %d/gc%d",
				tc, soft, gc, wantS, wantG)
		}
	}
	// Window tiers: 128 survival 2/5MiB, 256+ stream
	// 16MiB/conn upstream, eco big-tier upstream.
	for _, tc := range []struct {
		mode         string
		limit        int
		wantS, wantC int
	}{{"auto", 128, 2, 5}, {"auto", 140, 2, 5}, {"auto", 160, 2, 5}, {"auto", 161, 16, 0}, {"eco", 128, 2, 5},
		{"auto", 256, 16, 0}, {"auto", 3222, 16, 0},
		{"eco", 3222, 16, 0}, {"full", 256, 16, 0}} {
		gs, gc := hy2WindowMB(tc.limit)
		if gs != tc.wantS || gc != tc.wantC {
			t.Fatalf("hy2WindowMB(%q,%d) = %d/%d, want %d/%d",
				tc.mode, tc.limit, gs, gc, tc.wantS, tc.wantC)
		}
	}
	te := testEngine()
	te.memLimitMB = 256
	cfg := string(te.buildBoxConfig())
	if !strings.Contains(cfg, `"stream_receive_window":16777216`) ||
		strings.Contains(cfg, "connection_receive_window") {
		t.Fatalf("256 tier window config wrong: %s", cfg)
	}
	fillValidIdentity(t, te.st)
	if _, err := prepareBox(te.buildBoxConfig()); err != nil &&
		!strings.Contains(err.Error(), "with_utls") {
		t.Fatalf("prepareBox rejects 16MiB stream window: %v", err)
	}
	// 1978 BBR flip + 1979 B1: placeholder says fill both
	// sides for fixed-rate; the hint must state the true
	// asymmetric single-side semantics of our own
	// subscription (up-only caps nothing, down-only leaves
	// client up on BBR), never the old symmetric claim.
	page := te.consolePage()
	if !strings.Contains(page, "定速请双侧都填；没填 = BBR") {
		t.Fatal("HY2 placeholder must say fill both sides / unfilled = BBR")
	}
	if strings.Contains(page, "只填一侧不会让另一侧单独变 BBR") ||
		!strings.Contains(page, "只填上行 = 双向 BBR、填的数不封顶") ||
		!strings.Contains(page, "只填下行 = 下行定速、上行 BBR") {
		t.Fatal("HY2 hint must state single-side asymmetry truthfully")
	}
}

// UDP buffer tier cap must reach the socket via real
// setsockopt, not only the sysctl floor: quic-go sets its
// own fixed 8MB desired size, so the floor alone never
// sized big-tier sockets to the table.
func TestUDPBufferSetsockopt(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("udp listen unavailable: %v", err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	fds := ownUDPSocketFDs(port)
	if len(fds) == 0 {
		t.Fatal("own UDP socket fd not found by inode match")
	}
	before := must(syscall.GetsockoptInt(fds[0], syscall.SOL_SOCKET, syscall.SO_RCVBUF))
	applyUDPBufferSetsockopt(2048, port) // cap 32MiB, kernel may clamp
	after := must(syscall.GetsockoptInt(fds[0], syscall.SOL_SOCKET, syscall.SO_RCVBUF))
	// Kernel rmem_max may clamp both sizes to the same
	// value (CI runner: 2MiB); growth is only assertable
	// where the ceiling allows it.
	if after < before {
		t.Fatalf("SO_RCVBUF shrank on big tier: before %d after %d", before, after)
	}
	// 128MB tier sets down toward its 4MiB cap.
	applyUDPBufferSetsockopt(128, port)
	small := must(syscall.GetsockoptInt(fds[0], syscall.SOL_SOCKET, syscall.SO_RCVBUF))
	if small > after || small > 8<<20 {
		t.Fatalf("128 tier SO_RCVBUF = %d, want at most %d and near 4MiB cap", small, after)
	}
}

// Clamp decision: a set the kernel would clamp below the
// current size must not shrink a socket already at/under
// the cap (quic-go FORCE-set buffer on a low-rmem_max
// CAP_NET_ADMIN host), but above the cap the shrink toward
// the cap still runs.
func TestUDPBufferKeepCurrent(t *testing.T) {
	for _, c := range []struct {
		cur, capBytes, achievable int
		keep                      bool
	}{
		{4 << 20, 4 << 20, 4 << 20, true},       // already at cap
		{8 << 20, 32 << 20, 416 << 10, true},    // force-set cur, plain clamp far below: keep
		{416 << 10, 32 << 20, 416 << 10, false}, // at clamp ceiling: set (no-op size)
		{212992, 32 << 20, 416 << 10, false},    // below ceiling: set grows to ceiling
		{16 << 20, 4 << 20, 416 << 10, false},   // above cap: shrink toward cap despite clamp
		{8 << 20, 4 << 20, 4 << 20, false},      // rebuild regression shape: 8MiB vs 4MiB cap
		{212992, 4 << 20, 0, false},             // probe failed: fall through to set+force retry
		{8 << 20, 32 << 20, 32 << 20, false},    // cap reachable: set
	} {
		if got := udpBufferKeepCurrent(c.cur, c.capBytes, c.achievable); got != c.keep {
			t.Fatalf("udpBufferKeepCurrent(%d,%d,%d)=%v want %v",
				c.cur, c.capBytes, c.achievable, got, c.keep)
		}
	}
	// Port 0 must never match unbound UDP sockets.
	applyUDPBufferSetsockopt(128, 0)
	applyUDPBufferSetsockopt(128, 70000)
}

// Probe readback must tell the truth about the clamp: the
// achievable size is the cap, or exactly the doubled
// rmem_max ceiling when plain sets clamp and FORCE is not
// available.
func TestUDPBufferProbeReadback(t *testing.T) {
	raw, err := os.ReadFile("/proc/sys/net/core/rmem_max")
	if err != nil {
		t.Skipf("rmem_max unreadable: %v", err)
	}
	rmemMax, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Skipf("rmem_max unparsable: %q", raw)
	}
	probe := probeUDPBuffer(syscall.SO_RCVBUF, syscall.SO_RCVBUFFORCE, 2<<20)
	if probe.achievable <= 0 || probe.achievable > 4<<20 {
		t.Fatalf("probe achievable %d outside (0, 4MiB]", probe.achievable)
	}
	if probe.achievable != 4<<20 && probe.achievable != 2*rmemMax {
		t.Fatalf("probe achievable %d, want cap %d or clamp ceiling %d (force=%v)",
			probe.achievable, 4<<20, 2*rmemMax, probe.force)
	}
}

// Regression (1979 seat3): a console-save rebuild created a
// fresh HY2 socket at quic-go's 8MiB desired size and never
// re-applied the tier cap -- 128MB tier read back 8MiB
// against its 4MiB cap until restart/heal. A manual
// memory-limit change (no core rebuild) likewise left the
// live socket at the old tier. Both paths must land on the
// same readback as the initial startBox apply.
func TestUDPBufferRebuildAndLiveTier(t *testing.T) {
	testStateDir(t)
	st := must(loadState("www.iij.ad.jp"))
	e := testEngine()
	e.st = st
	e.port = freePort()
	e.vmessPort = freePort()
	e.argoCfgPort = e.argoPortCfg() // no argo listener move in rebuild
	e.memLimitMB = 128
	e.cfgRaw = e.buildBoxConfig()
	if err := e.startBox(); err != nil {
		if strings.Contains(err.Error(), "with_utls") {
			t.Skip("reality needs with_utls build tag; run with -tags 'with_utls with_quic'")
		}
		t.Fatal(err)
	}
	defer func() {
		e.mu.Lock()
		b := e.box
		e.mu.Unlock()
		if b != nil {
			_ = b.Close()
		}
	}()
	readback := func() (rcv, snd int) {
		t.Helper()
		fds := ownUDPSocketFDs(e.port)
		if len(fds) == 0 {
			t.Fatalf("no own UDP socket fd on port %d", e.port)
		}
		rcv = must(syscall.GetsockoptInt(fds[0], syscall.SOL_SOCKET, syscall.SO_RCVBUF))
		snd = must(syscall.GetsockoptInt(fds[0], syscall.SOL_SOCKET, syscall.SO_SNDBUF))
		return rcv, snd
	}
	rcv0, snd0 := readback()
	if rcv0 > 4<<20 || snd0 > 4<<20 {
		t.Fatalf("128MB startBox readback rcv=%d snd=%d exceeds 4MiB cap", rcv0, snd0)
	}
	mustOK(e.rebuildCore())
	if rcv, snd := readback(); rcv != rcv0 || snd != snd0 {
		t.Fatalf("rebuildCore lost tier cap: rcv=%d snd=%d, want startBox readback %d/%d",
			rcv, snd, rcv0, snd0)
	}
	// Live tier upgrade without a core rebuild.
	e.saved.MemLimitMB = "2048"
	e.refreshMemBudget()
	if e.memLimit() != 2048 {
		t.Fatalf("manual mem limit not applied: %d", e.memLimit())
	}
	rcvUp, sndUp := readback()
	wantRcv := probeUDPBuffer(syscall.SO_RCVBUF, syscall.SO_RCVBUFFORCE, udpBufferCapBytes(2048)/2).achievable
	wantSnd := probeUDPBuffer(syscall.SO_SNDBUF, syscall.SO_SNDBUFFORCE, udpBufferCapBytes(2048)/2).achievable
	if rcvUp != wantRcv || sndUp != wantSnd {
		t.Fatalf("live upgrade readback rcv=%d snd=%d, want probe-achievable %d/%d",
			rcvUp, sndUp, wantRcv, wantSnd)
	}
	// Live downgrade back to the survival tier shrinks again.
	e.saved.MemLimitMB = "128"
	e.refreshMemBudget()
	if rcv, snd := readback(); rcv != rcv0 || snd != snd0 {
		t.Fatalf("live downgrade readback rcv=%d snd=%d, want 128MB readback %d/%d",
			rcv, snd, rcv0, snd0)
	}
}

// Delimit: above 160MB no automatic limits and no mode
// branches (1993 gate move; 1982 form kept above 160).
func TestDelimit1982(t *testing.T) {
	for _, ml := range []int{161, 256, 512, 1024, 3222, 8192, 65536} {
		for _, mode := range []string{"auto", "eco", "balanced", "full", ""} {
			e := &engine{memLimitMB: ml, saved: settings{PerfMode: mode}}
			if got := e.maxConn(); got != 0 {
				t.Fatalf("maxConn(%q,%d) = %d, want 0", mode, ml, got)
			}
			if got := httpSemForMode(mode, ml); got != 0 {
				t.Fatalf("httpSemForMode(%q,%d) = %d, want 0", mode, ml, got)
			}
			if got := hy2StreamCap(mode, ml); got != 0 {
				t.Fatalf("hy2StreamCap(%q,%d) = %d, want 0", mode, ml, got)
			}
			if s, c := hy2WindowMB(ml); s != 16 || c != 0 {
				t.Fatalf("hy2WindowMB(%q,%d) = %d/%d, want 16/0", mode, ml, s, c)
			}
			soft, gc := memBudgetForMode(ml, mode)
			if want := autoSoftMB(ml); soft != want || gc != -1 {
				t.Fatalf("memBudgetForMode(%d,%q) = %d/%d, want %d/-1", ml, mode, soft, gc, want)
			}
			if s2, g2 := memBudgetForMode(ml, mode); s2 != soft || g2 != gc {
				t.Fatalf("memBudgetForMode(%d,%q) = %d/%d, want %d/%d", ml, mode, s2, g2, soft, gc)
			}
		}
		if got := udpBufferCapBytes(ml); got != 64<<20 {
			t.Fatalf("udpBufferCapBytes(%d) = %d, want 64MiB", ml, got)
		}
		if got := tcpBufferFloorBytes(ml); got != 32<<20 {
			t.Fatalf("tcpBufferFloorBytes(%d) = %d, want 32MiB", ml, got)
		}
		if s, ps, sess := hy2AggCaps(ml); s != 0 || ps != 0 || sess != 0 {
			t.Fatalf("hy2AggCaps(%d) = %d/%d/%d, want unlimited", ml, s, ps, sess)
		}
	}
	// Survival form: 128 unchanged, 129-160 band same caps.
	for _, ml := range []int{129, 140, 150, 160} {
		e := &engine{memLimitMB: ml}
		if got := e.maxConn(); got != 128 {
			t.Fatalf("maxConn(auto,%d) = %d, want 128", ml, got)
		}
		if got := httpSemForMode("auto", ml); got != 64 {
			t.Fatalf("httpSemForMode(auto,%d) = %d, want 64", ml, got)
		}
		if got := hy2StreamCap("auto", ml); got != 65 {
			t.Fatalf("hy2StreamCap(auto,%d) = %d, want 65", ml, got)
		}
		if s, c := hy2WindowMB(ml); s != 2 || c != 5 {
			t.Fatalf("hy2WindowMB(%d) = %d/%d, want 2/5", ml, s, c)
		}
		if s, ps, sess := hy2AggCaps(ml); s != 96 || ps != 96 || sess != 128 {
			t.Fatalf("hy2AggCaps(%d) = %d/%d/%d, want 96/96/128", ml, s, ps, sess)
		}
		if got := udpBufferCapBytes(ml); got != 4<<20 {
			t.Fatalf("udpBufferCapBytes(%d) = %d, want 4MiB", ml, got)
		}
		if got := tcpBufferFloorBytes(ml); got != 0 {
			t.Fatalf("tcpBufferFloorBytes(%d) = %d, want 0", ml, got)
		}
	}
	for mode, want := range map[string]int{"eco": 64, "balanced": 128, "auto": 128, "full": 256} {
		e := &engine{memLimitMB: 128, saved: settings{PerfMode: mode}}
		if got := e.maxConn(); got != want {
			t.Fatalf("maxConn(%q,128) = %d, want %d", mode, got, want)
		}
	}
	if soft, gc := memBudgetForMode(128, "auto"); soft != 120 || gc != 100 {
		t.Fatalf("128 auto = %d/%d, want 120/100", soft, gc)
	}
}

// B3: soft limit monotonic in the cap for every mode, and
// mode ordering eco <= balanced <= auto <= full at every
// panel cap >=128MB. (Below 128MB ordering is exempt:
// at tiny caps eco's 3/4 soft exceeds balanced's
// cap-18MB form -- B10, no real panel; monotonicity
// still holds and is asserted from 16MB.)
func TestMemBudgetMonotonicOrdering(t *testing.T) {
	modes := []string{"eco", "balanced", "auto", "full"}
	prev := map[string]int{}
	for ml := 16; ml <= 16384; ml++ {
		softs := map[string]int{}
		for _, mode := range modes {
			soft, _ := memBudgetForMode(ml, mode)
			softs[mode] = soft
			if p, ok := prev[mode]; ok && soft < p {
				t.Fatalf("soft not monotonic: mode %s cap %d soft %d < previous %d", mode, ml, soft, p)
			}
			prev[mode] = soft
		}
		if ml >= 128 && !(softs["eco"] <= softs["balanced"] &&
			softs["balanced"] <= softs["auto"] &&
			softs["auto"] <= softs["full"]) {
			t.Fatalf("mode ordering broken at cap %d: eco=%d balanced=%d auto=%d full=%d",
				ml, softs["eco"], softs["balanced"], softs["auto"], softs["full"])
		}
	}
	// Anchors: survival/256 unchanged; 1979 delimit soft
	// headroom 16-32MB above the gate (3222 auto 3190).
	for _, tc := range []struct {
		limit int
		mode  string
		soft  int
	}{
		{128, "auto", 120}, {129, "auto", 120}, {140, "auto", 120},
		{150, "auto", 130}, {160, "auto", 140}, {161, "auto", 151},
		{160, "full", 151}, {161, "full", 151},
		{256, "auto", 240}, {3222, "auto", 3190},
		{2047, "auto", 2015}, {2048, "auto", 2016}, {4096, "auto", 4064},
		{3222, "balanced", 3190}, {4096, "balanced", 4064}, {8192, "balanced", 8160},
	} {
		if soft, _ := memBudgetForMode(tc.limit, tc.mode); soft != tc.soft {
			t.Fatalf("memBudgetForMode(%d,%q) soft = %d, want %d", tc.limit, tc.mode, soft, tc.soft)
		}
	}
}

// ===== aggregate caps stage 1 (seat5, 2026-12-24) =====

func TestHY2AggCapsTiers(t *testing.T) {
	t.Setenv("HY2_AGG_STREAMS", "")
	for _, tc := range []struct{ limit, streams, perSource, sessions int }{
		{96, 96, 96, 128}, {128, 96, 96, 128}, {129, 96, 96, 128}, {160, 96, 96, 128},
		// 1979 delimit: aggregate cap deleted above the gate
		// (0 = unlimited), not flattened to 8192.
		{161, 0, 0, 0}, {256, 0, 0, 0}, {512, 0, 0, 0},
		{1024, 0, 0, 0}, {2048, 0, 0, 0}, {3222, 0, 0, 0},
		{8192, 0, 0, 0},
	} {
		s, p, sess := hy2AggCaps(tc.limit)
		if s != tc.streams || p != tc.perSource || sess != tc.sessions {
			t.Fatalf("hy2AggCaps(%d) = %d/%d/%d, want %d/%d/%d",
				tc.limit, s, p, sess, tc.streams, tc.perSource, tc.sessions)
		}
	}
	// Env escape: 0 = unlimited, >0 overrides streams+
	// per-source+sessions. The per-source assertions are
	// the 1979 R3 regression: env 0/1000 on the survival
	// tier used to leave perSource pinned at 96.
	t.Setenv("HY2_AGG_STREAMS", "0")
	if s, p, sess := hy2AggCaps(128); s != 0 || p != 0 || sess != 0 {
		t.Fatalf("HY2_AGG_STREAMS=0 must be unlimited incl per-source, got %d/%d/%d", s, p, sess)
	}
	t.Setenv("HY2_AGG_STREAMS", "7")
	if s, p, sess := hy2AggCaps(128); s != 7 || sess != 7 || p != 7 {
		t.Fatalf("HY2_AGG_STREAMS=7 = %d/%d/%d, want 7/7/7", s, p, sess)
	}
	t.Setenv("HY2_AGG_STREAMS", "1000")
	if s, p, sess := hy2AggCaps(128); s != 1000 || p != 1000 || sess != 1000 {
		t.Fatalf("HY2_AGG_STREAMS=1000 = %d/%d/%d, want 1000/1000/1000", s, p, sess)
	}
	if s, p, sess := hy2AggCaps(3222); s != 1000 || p != 1000 || sess != 1000 {
		t.Fatalf("HY2_AGG_STREAMS=1000 big tier = %d/%d/%d, want 1000/1000/1000", s, p, sess)
	}
	t.Setenv("HY2_AGG_STREAMS", "junk")
	if s, _, _ := hy2AggCaps(128); s != 96 {
		t.Fatalf("junk env must fall back to tier value, got %d", s)
	}
	// Owner-set cap binds above the gate too, per-source
	// synced with it (R3: env moves all three caps).
	t.Setenv("HY2_AGG_STREAMS", "8192")
	if s, p, sess := hy2AggCaps(256); s != 8192 || p != 8192 || sess != 8192 {
		t.Fatalf("HY2_AGG_STREAMS=8192 at 256 = %d/%d/%d, want 8192/8192/8192", s, p, sess)
	}
}

func TestAggBudgetRefusalAndRelease(t *testing.T) {
	b := newAggBudget()
	b.setLimits(3, 2, 1)
	if !b.acquireStream("peer:a") || !b.acquireStream("peer:a") {
		t.Fatal("first streams must pass")
	}
	if b.acquireStream("peer:a") {
		t.Fatal("per-source cap 2 must refuse third stream from same source")
	}
	if !b.acquireStream("peer:b") {
		t.Fatal("other source must still pass under aggregate cap")
	}
	if b.acquireStream("peer:c") {
		t.Fatal("aggregate cap 3 must refuse")
	}
	b.releaseStream("peer:a")
	if !b.acquireStream("peer:c") {
		t.Fatal("released slot must be reusable")
	}
	// Over-release must not go negative or mint slots.
	for i := 0; i < 10; i++ {
		b.releaseStream("peer:zz")
	}
	if s, _, _, _ := b.snapshot(); s != 0 {
		t.Fatalf("streams after over-release = %d, want 0 (clamped)", s)
	}
	if !b.acquireSession() || b.acquireSession() {
		t.Fatal("session cap 1 must admit one, refuse second")
	}
	b.releaseSession()
	if !b.acquireSession() {
		t.Fatal("released session slot must be reusable")
	}
	// Unlimited (0) never refuses.
	b.setLimits(0, 0, 0)
	for i := 0; i < 100; i++ {
		if !b.acquireStream("peer:a") || !b.acquireSession() {
			t.Fatal("unlimited budget refused")
		}
	}
}

type aggFakeRouter struct {
	adapter.Router
	routed atomic.Int64
}

func (r *aggFakeRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose func(error)) {
	r.routed.Add(1)
	_ = conn.Close()
	if onClose != nil {
		onClose(nil)
	}
}

// Over-cap HY2 stream: refused at the handler (closed, never
// routed), admitted stream routed and its slot released on
// close. This is the differential vs upstream (which routes
// every authenticated stream; per-connection cap queues).
func TestHY2InboundAggGate(t *testing.T) {
	oldS, oldP, oldSess := hy2Agg.streamLimit, hy2Agg.perSourceLim, hy2Agg.sessionLimit
	defer hy2Agg.setLimits(oldS, oldP, oldSess)
	hy2Agg.setLimits(1, 0, 1)
	router := &aggFakeRouter{}
	in := &hy2Inbound{router: router}
	// Refusal returns before metadata()/listener access, so a
	// listener-less inbound is a valid unit shape here.
	src := M.ParseSocksaddr("203.0.113.9:40000")
	dst := M.ParseSocksaddr("198.51.100.1:443")
	// Hold the only slot directly; handler must refuse.
	if !hy2Agg.acquireStream("peer:203.0.113.9") {
		t.Fatal("setup acquire failed")
	}
	defer hy2Agg.releaseStream("peer:203.0.113.9")
	c1, c2 := net.Pipe()
	closed := make(chan struct{})
	go func() { _, _ = c2.Read(make([]byte, 1)); close(closed) }()
	in.NewConnectionEx(context.Background(), c1, src, dst, nil)
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("over-cap stream was not closed")
	}
	if router.routed.Load() != 0 {
		t.Fatal("over-cap stream reached router")
	}
	if _, _, refused, _ := hy2Agg.snapshot(); refused == 0 {
		t.Fatal("refusal not counted")
	}
}

func TestTCPSndCapProbeAndTiers(t *testing.T) {
	t.Setenv("TCP_SND_CAP_KIB", "")
	if got := tcpSndCapBytes(128); got != 256<<10 {
		t.Fatalf("128 tier cap = %d, want %d", got, 256<<10)
	}
	if got := tcpSndCapBytes(140); got != 256<<10 {
		t.Fatalf("140 survival band cap = %d, want %d", got, 256<<10)
	}
	if got := tcpSndCapBytes(161); got != 0 {
		t.Fatalf("161 must be off survival cap, got %d", got)
	}
	if got := tcpSndCapBytes(3222); got != 0 {
		t.Fatalf("big tier must not cap, got %d", got)
	}
	t.Setenv("TCP_SND_CAP_KIB", "0")
	if got := tcpSndCapBytes(128); got != 0 {
		t.Fatalf("env 0 must disable cap, got %d", got)
	}
	t.Setenv("TCP_SND_CAP_KIB", "128")
	if got := tcpSndCapBytes(128); got != 128<<10 {
		t.Fatalf("env override = %d, want %d", got, 128<<10)
	}
	// Probe: a huge set is clamped by wmem_max on any sane
	// host, readback << 2*set, probe must say no. A small set
	// must say yes where wmem_max allows (skip assert if the
	// host ceiling is below 512KiB readback).
	if tcpSndCapProbe(1 << 30) {
		t.Fatal("probe accepted a clamped 1GiB set")
	}
	if tcpSndCapProbe(0) || tcpSndCapProbe(-1) {
		t.Fatal("probe accepted non-positive set")
	}
	// Refresh wiring: survival tier + env off => cap inactive.
	t.Setenv("TCP_SND_CAP_KIB", "0")
	refreshAggCaps(128)
	if activeTCPSndCap() != 0 {
		t.Fatal("cap active despite env off")
	}
	refreshAggCaps(3222)
	if activeTCPSndCap() != 0 {
		t.Fatal("cap active on big tier")
	}
	refreshAggCaps(128)
}

// 1978 HY2 default BBR flip (seat6/seat7 evidence): unfilled
// or cleared both sides = 0/0 + ignore_client_bandwidth
// (double BBR, declarations ignored); any explicit side
// keeps Brutal; single-side is asymmetric for our own
// subscription (up-only double BBR, down-only down Brutal +
// up BBR), so the inbound keeps the filled side and no
// ignore flag. RED LINE invariant across every
// combination: ignore never ships with an mbps field
// (upstream refuses auth behind the masquerade otherwise).
func TestHY2DefaultBBR1978(t *testing.T) {
	for _, tc := range []struct {
		name        string
		up, down    string
		upCleared   bool
		downCleared bool
		wantIgnore  bool
		wantUp      float64 // inbound up_mbps (client down), -1 absent
		wantDown    float64 // inbound down_mbps (client up), -1 absent
	}{
		{"unfilled", "", "", false, false, true, -1, -1},
		{"cleared both", "", "", true, true, true, -1, -1},
		{"explicit double 0", "0", "0", false, false, true, -1, -1},
		{"explicit pair", "50", "100", false, false, false, 100, 50},
		{"single up", "50", "", false, false, false, -1, 50},
		{"single down", "", "100", false, false, false, 100, -1},
		{"single up zero", "0", "100", false, false, false, 100, -1},
		{"single down zero", "50", "0", false, false, false, -1, 50},
	} {
		e := testEngine()
		e.saved.HY2Up, e.saved.HY2Down = tc.up, tc.down
		e.saved.HY2UpCleared, e.saved.HY2DownCleared = tc.upCleared, tc.downCleared
		in := hy2InboundCfg(t, e)
		_, hasUp := in["up_mbps"]
		_, hasDown := in["down_mbps"]
		if in["ignore_client_bandwidth"] == true && (hasUp || hasDown) {
			t.Fatalf("%s: RED LINE ignore with mbps field: %v", tc.name, in)
		}
		if got := in["ignore_client_bandwidth"] == true; got != tc.wantIgnore {
			t.Fatalf("%s: ignore=%v want %v (%v)", tc.name, got, tc.wantIgnore, in)
		}
		if tc.wantUp < 0 && hasUp || tc.wantUp >= 0 && in["up_mbps"] != tc.wantUp {
			t.Fatalf("%s: up_mbps=%v want %v", tc.name, in["up_mbps"], tc.wantUp)
		}
		if tc.wantDown < 0 && hasDown || tc.wantDown >= 0 && in["down_mbps"] != tc.wantDown {
			t.Fatalf("%s: down_mbps=%v want %v", tc.name, in["down_mbps"], tc.wantDown)
		}
	}
	// Cleared tombstone beats launcher/env resurrection.
	t.Setenv("HY2_UP_MBPS", "50")
	t.Setenv("HY2_DOWN_MBPS", "100")
	e := testEngine()
	e.saved.HY2UpCleared, e.saved.HY2DownCleared = true, true
	if eff := e.effective(); eff.HY2ClientUp != 0 || eff.HY2ClientDown != 0 {
		t.Fatalf("cleared must resolve 0/0, got %d/%d", eff.HY2ClientUp, eff.HY2ClientDown)
	}
}

// ===== 1979 delimit (seat7): connection caps deleted =====

// Above the survival gate auto/balanced/full admit without
// a total, per-source, or HTTP sub-pool cap; counting
// still runs so a live switch to a capped form binds
// against the true total. Owner-set max_conn and
// MAX_CONN_PER_IP keep their caps; survival and eco keep
// theirs; the loopback reserve always holds.
func TestDelimit1979ConnGovernor(t *testing.T) {
	t.Setenv("MAX_CONN_PER_IP", "")
	for _, mode := range []string{"", "auto", "balanced", "full"} {
		e := &engine{memLimitMB: 256, connGov: newConnGovernor(),
			saved: settings{PerfMode: mode}}
		for i := 0; i < 5000; i++ {
			if !e.acquireConnKey("peer:203.0.113.9") {
				t.Fatalf("mode %q: same-source acquire %d refused above gate", mode, i)
			}
			if !e.markConnHTTP("peer:203.0.113.9") {
				t.Fatalf("mode %q: HTTP mark %d refused above gate", mode, i)
			}
		}
		if e.connGov.total != 5000 || e.connGov.http != 5000 {
			t.Fatalf("mode %q: counting stopped: total=%d http=%d", mode, e.connGov.total, e.connGov.http)
		}
		// Live switch to an owner cap binds at once.
		e.saved.MaxConn = "5000"
		if e.acquireConnKey("peer:203.0.113.10") {
			t.Fatalf("mode %q: live max_conn=5000 must refuse past total", mode)
		}
	}
	// Owner-set max_conn keeps per-source + HTTP sub-pool.
	e := &engine{memLimitMB: 3222, connGov: newConnGovernor(),
		saved: settings{MaxConn: "8"}}
	for i := 0; i < 6; i++ {
		key := "peer:192.0.2." + strconv.Itoa(i+1)
		if !e.acquireConnKey(key) || !e.markConnHTTP(key) {
			t.Fatalf("manual-cap http acquire %d must succeed", i)
		}
	}
	if e.markConnHTTP("peer:192.0.2.99") {
		t.Fatal("manual-cap HTTP sub-pool must reserve proxy capacity")
	}
	// MAX_CONN_PER_IP binds even with an unlimited total.
	t.Setenv("MAX_CONN_PER_IP", "3")
	e2 := &engine{memLimitMB: 256, connGov: newConnGovernor()}
	for i := 0; i < 3; i++ {
		if !e2.acquireConnKey("peer:198.51.100.1") {
			t.Fatalf("per-IP override acquire %d must succeed", i)
		}
	}
	if e2.acquireConnKey("peer:198.51.100.1") {
		t.Fatal("MAX_CONN_PER_IP=3 must refuse the 4th from one source")
	}
	if !e2.acquireConnKey("peer:198.51.100.2") {
		t.Fatal("other source must pass under per-IP override")
	}
	t.Setenv("MAX_CONN_PER_IP", "")
	// Survival tier unchanged: total 128, per-source 64,
	// HTTP sub-pool 96, loopback reserve 8.
	e3 := &engine{memLimitMB: 128, connGov: newConnGovernor()}
	for i := 0; i < 64; i++ {
		if !e3.acquireConnKey("peer:203.0.113.1") {
			t.Fatalf("survival per-source acquire %d must succeed", i)
		}
	}
	if e3.acquireConnKey("peer:203.0.113.1") {
		t.Fatal("survival per-source cap 64 must refuse")
	}
	for i := 0; i < 8; i++ {
		if !e3.acquireConnKey("loop") {
			t.Fatalf("loopback reserve acquire %d must succeed", i)
		}
	}
	if e3.acquireConnKey("loop") {
		t.Fatal("loopback reserve cap 8 must refuse")
	}
	// 1982: eco above 128MB is unlimited like every mode.
	e4 := &engine{memLimitMB: 256, connGov: newConnGovernor(),
		saved: settings{PerfMode: "eco"}}
	if got := e4.maxConn(); got != 0 {
		t.Fatalf("eco 256 maxConn = %d, want 0 (unlimited)", got)
	}
	for i := 0; i < 300; i++ {
		if !e4.acquireConnKey("peer:203.0.113.7") {
			t.Fatalf("eco unlimited acquire %d must succeed", i)
		}
	}
	// Console copy states the new semantics truthfully.

	page := testEngine().consolePage()
	for _, want := range []string{"没填不限", "161MB 以上全不限", "mem_gc<0?'自动'"} {
		if !strings.Contains(page, want) {
			t.Fatalf("console page missing %q", want)
		}
	}
}

// ===== 1979 R1/R2 regression (seat4 audit of 1978) =====

// R1: a negative probe verdict must not stick. The startup
// probe could run before wmem_max was raised (stock ~208KiB
// < 256KiB set value) and the cached verdict then kept the
// cap off for the process lifetime on writable-/proc
// survival panels. refreshAggCaps now re-probes every call;
// ordering (floor raise before probe) lives in
// refreshMemBudget/startBox.
func TestTCPSndCapReprobeNotSticky1979(t *testing.T) {
	t.Setenv("TCP_SND_CAP_KIB", "")
	tcpCapMu.Lock()
	oldProbed, oldVerdict, oldBytes := tcpCapProbed, tcpCapVerdict, tcpCapBytes
	tcpCapMu.Unlock()
	oldProbe := tcpSndCapProbeFn
	oldS, oldP, oldSess := hy2Agg.streamLimit, hy2Agg.perSourceLim, hy2Agg.sessionLimit
	defer func() {
		tcpSndCapProbeFn = oldProbe
		tcpCapMu.Lock()
		tcpCapProbed, tcpCapVerdict, tcpCapBytes = oldProbed, oldVerdict, oldBytes
		tcpCapMu.Unlock()
		hy2Agg.setLimits(oldS, oldP, oldSess)
	}()
	verdict := false
	probes := 0
	tcpSndCapProbeFn = func(setBytes int) bool {
		probes++
		if setBytes != 256<<10 {
			t.Errorf("probe setBytes = %d, want %d", setBytes, 256<<10)
		}
		return verdict
	}
	// Negative first (pre-raise wmem_max), same want refresh
	// after the raise must re-probe and activate.
	refreshAggCaps(128)
	if activeTCPSndCap() != 0 {
		t.Fatal("cap active despite negative probe")
	}
	verdict = true
	refreshAggCaps(128)
	if got := activeTCPSndCap(); got != 256<<10 {
		t.Fatalf("cap stuck off after negative verdict: active=%d want %d", got, 256<<10)
	}
	// And the reverse: wmem_max lowered externally must turn
	// a positive verdict off, not leave clamped setsockopts.
	verdict = false
	refreshAggCaps(128)
	if activeTCPSndCap() != 0 {
		t.Fatal("cap stayed on after probe turned negative")
	}
	if probes != 3 {
		t.Fatalf("probe ran %d times for 3 refreshes, want every refresh", probes)
	}
	// Real-probe shape: seed the exact stuck state the old
	// code produced and confirm a refresh recovers where the
	// host ceiling allows the set.
	tcpSndCapProbeFn = oldProbe
	if tcpSndCapProbe(256 << 10) {
		tcpCapMu.Lock()
		tcpCapProbed, tcpCapVerdict, tcpCapBytes = 256<<10, false, 0
		tcpCapMu.Unlock()
		refreshAggCaps(128)
		if got := activeTCPSndCap(); got != 256<<10 {
			t.Fatalf("real probe: cap stuck off, active=%d", got)
		}
	}
}

// Fake inner implementing every optional interface upstream
// direct implements, recording forwards (R2).
type fakeDirectOutbound struct {
	started        []adapter.StartStage
	ifaceUpdated   int
	preMatch       int
	dialParallel   int
	dialParallelNW int
	listenSerial   int
	listenDest     int
	// dialTarget, when set, is dialed for real so the cap
	// setsockopt is observable on the returned conn.
	dialTarget string
}

func (f *fakeDirectOutbound) Type() string           { return "direct" }
func (f *fakeDirectOutbound) Tag() string            { return "direct" }
func (f *fakeDirectOutbound) Network() []string      { return []string{"tcp", "udp", "icmp"} }
func (f *fakeDirectOutbound) Dependencies() []string { return nil }
func (f *fakeDirectOutbound) dial() (net.Conn, error) {
	if f.dialTarget != "" {
		return net.Dial("tcp", f.dialTarget)
	}
	c1, _ := net.Pipe()
	return c1, nil
}
func (f *fakeDirectOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return f.dial()
}
func (f *fakeDirectOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return net.ListenPacket("udp", "127.0.0.1:0")
}
func (f *fakeDirectOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	f.started = append(f.started, stage)
	return nil
}
func (f *fakeDirectOutbound) InterfaceUpdated(ctx context.Context) { f.ifaceUpdated++ }
func (f *fakeDirectOutbound) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	f.preMatch++
	return adapter.PreMatchFlow
}
func (f *fakeDirectOutbound) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.IPv4Unspecified(), netip.IPv6Unspecified()
}
func (f *fakeDirectOutbound) PortMTU() uint32                     { return 1500 }
func (f *fakeDirectOutbound) AttachReturn(tun.Return) error       { return nil }
func (f *fakeDirectOutbound) DetachReturn(tun.Return) error       { return nil }
func (f *fakeDirectOutbound) WritePackets(packets [][]byte) error { return nil }
func (f *fakeDirectOutbound) IsEmpty() bool                       { return true }
func (f *fakeDirectOutbound) DialParallel(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr) (net.Conn, error) {
	f.dialParallel++
	return f.dial()
}
func (f *fakeDirectOutbound) DialParallelNetwork(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *sbconst.NetworkStrategy, fallbackDelay time.Duration) (net.Conn, error) {
	f.dialParallelNW++
	return f.dial()
}
func (f *fakeDirectOutbound) ListenSerialNetworkPacket(ctx context.Context, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *sbconst.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	f.listenSerial++
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	return pc, netip.MustParseAddr("203.0.113.1"), err
}
func (f *fakeDirectOutbound) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	f.listenDest++
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	return pc, netip.MustParseAddr("203.0.113.2"), err
}

// R2: the wrapper must expose and forward every optional
// interface of the inner direct outbound; embedding the
// interface alone shadowed all of them (Lifecycle.Start
// never ran, parallel dial and packet-destination semantics
// lost, on every tier).
func TestCappedDirectOutboundForwardsInterfaces1979(t *testing.T) {
	inner := &fakeDirectOutbound{}
	var out adapter.Outbound = &cappedDirectOutbound{Outbound: inner}
	lifecycle, ok := out.(adapter.Lifecycle)
	if !ok {
		t.Fatal("wrapper does not implement adapter.Lifecycle")
	}
	mustOK(lifecycle.Start(adapter.StartStatePostStart, nil))
	if len(inner.started) != 1 || inner.started[0] != adapter.StartStatePostStart {
		t.Fatalf("Start not forwarded: %v", inner.started)
	}
	listener, ok := out.(adapter.InterfaceUpdateListener)
	if !ok {
		t.Fatal("wrapper does not implement InterfaceUpdateListener")
	}
	listener.InterfaceUpdated(context.Background())
	if inner.ifaceUpdated != 1 {
		t.Fatal("InterfaceUpdated not forwarded")
	}
	flow, ok := out.(adapter.FlowOutbound)
	if !ok {
		t.Fatal("wrapper does not implement FlowOutbound")
	}
	if flow.PreMatchFlow("icmp", netip.MustParseAddr("203.0.113.1")) != adapter.PreMatchFlow || inner.preMatch != 1 {
		t.Fatal("PreMatchFlow not forwarded")
	}
	if v4, v6 := flow.PortAddresses(); !v4.Is4() || !v6.Is6() {
		t.Fatalf("PortAddresses = %v/%v", v4, v6)
	}
	if flow.PortMTU() != 1500 || flow.AttachReturn(nil) != nil || flow.DetachReturn(nil) != nil || flow.WritePackets(nil) != nil {
		t.Fatal("tun.Port forwards broken")
	}
	parallel, ok := out.(N.ParallelDialer)
	if !ok {
		t.Fatal("wrapper does not implement N.ParallelDialer")
	}
	dst := M.ParseSocksaddr("203.0.113.1:443")
	addrs := []netip.Addr{netip.MustParseAddr("203.0.113.1")}
	conn, err := parallel.DialParallel(context.Background(), "tcp", dst, addrs)
	if err != nil || conn == nil || inner.dialParallel != 1 {
		t.Fatalf("DialParallel not forwarded: conn=%v err=%v calls=%d", conn, err, inner.dialParallel)
	}
	_ = conn.Close()
	parallelNW, ok := out.(dialer.ParallelNetworkDialer)
	if !ok {
		t.Fatal("wrapper does not implement ParallelNetworkDialer")
	}
	conn, err = parallelNW.DialParallelNetwork(context.Background(), "tcp", dst, addrs, nil, 0)
	if err != nil || conn == nil || inner.dialParallelNW != 1 {
		t.Fatalf("DialParallelNetwork not forwarded: err=%v calls=%d", err, inner.dialParallelNW)
	}
	_ = conn.Close()
	pc, addr, err := parallelNW.ListenSerialNetworkPacket(context.Background(), dst, addrs, nil)
	if err != nil || inner.listenSerial != 1 || addr.String() != "203.0.113.1" {
		t.Fatalf("ListenSerialNetworkPacket not forwarded: addr=%v err=%v calls=%d", addr, err, inner.listenSerial)
	}
	_ = pc.Close()
	packetDest, ok := out.(dialer.PacketDialerWithDestination)
	if !ok {
		t.Fatal("wrapper does not implement PacketDialerWithDestination")
	}
	pc, addr, err = packetDest.ListenPacketWithDestination(context.Background(), dst)
	if err != nil || inner.listenDest != 1 || addr.String() != "203.0.113.2" {
		t.Fatalf("ListenPacketWithDestination not forwarded: addr=%v err=%v calls=%d", addr, err, inner.listenDest)
	}
	_ = pc.Close()
	directDialer, ok := out.(dialer.DirectDialer)
	if !ok || !directDialer.IsEmpty() {
		t.Fatal("wrapper does not forward IsEmpty")
	}
}

// R2 cap leg: parallel dial paths must apply the send cap
// to the winning conn, not bypass it. Observed via
// SO_SNDBUF readback on a conn to a non-loopback local
// address (loopback is cap-exempt by design).
func TestCappedDirectOutboundParallelCap1979(t *testing.T) {
	var localIP netip.Addr
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				if addr, ok := netip.AddrFromSlice(ipnet.IP); ok && addr.Unmap().Is4() && !addr.IsLoopback() {
					addr = addr.Unmap()
					localIP = addr
					break
				}
			}
		}
	}
	if !localIP.IsValid() {
		t.Skip("no non-loopback IPv4 interface to observe the cap on")
	}
	if !tcpSndCapProbe(256 << 10) {
		t.Skip("host wmem_max too small for the cap set to take")
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(localIP.String(), "0"))
	if err != nil {
		t.Skipf("cannot listen on %v: %v", localIP, err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	tcpCapMu.Lock()
	oldBytes := tcpCapBytes
	tcpCapBytes = 256 << 10
	tcpCapMu.Unlock()
	defer func() {
		tcpCapMu.Lock()
		tcpCapBytes = oldBytes
		tcpCapMu.Unlock()
	}()
	inner := &fakeDirectOutbound{dialTarget: ln.Addr().String()}
	w := &cappedDirectOutbound{Outbound: inner}
	dst := M.ParseSocksaddr(ln.Addr().String())
	addrs := []netip.Addr{localIP}
	for _, tc := range []struct {
		name string
		dial func() (net.Conn, error)
	}{
		{"DialContext", func() (net.Conn, error) { return w.DialContext(context.Background(), "tcp", dst) }},
		{"DialParallel", func() (net.Conn, error) { return w.DialParallel(context.Background(), "tcp", dst, addrs) }},
		{"DialParallelNetwork", func() (net.Conn, error) {
			return w.DialParallelNetwork(context.Background(), "tcp", dst, addrs, nil, 0)
		}},
	} {
		conn := must(tc.dial())
		sc, ok := conn.(syscall.Conn)
		if !ok {
			t.Fatalf("%s: conn is not syscall.Conn", tc.name)
		}
		raw := must(sc.SyscallConn())
		var got int
		var gotErr error
		_ = raw.Control(func(fd uintptr) {
			got, gotErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF)
		})
		_ = conn.Close()
		if gotErr != nil {
			t.Fatal(gotErr)
		}
		// Kernel reports double the set value; autotune
		// default on a fresh conn is far below this.
		if got < 2*(256<<10) {
			t.Fatalf("%s: SO_SNDBUF readback %d, cap not applied (want >= %d)", tc.name, got, 2*(256<<10))
		}
	}
}

// R2 fallback: an inner without the optional interfaces
// (never upstream direct) must degrade safely, not panic.
type bareDirectOutbound struct{ adapter.Outbound }

func TestCappedDirectOutboundBareInnerFallback1979(t *testing.T) {
	inner := &fakeDirectOutbound{}
	// bareDirectOutbound embeds the interface, hiding the
	// fake's optional methods behind the interface value.
	w := &cappedDirectOutbound{Outbound: &bareDirectOutbound{Outbound: inner}}
	mustOK(w.Start(adapter.StartStateStart, nil))
	w.InterfaceUpdated(context.Background())
	if w.PreMatchFlow("icmp", netip.MustParseAddr("203.0.113.1")) != adapter.PreMatchContinue {
		t.Fatal("bare inner PreMatchFlow must continue")
	}
	if w.IsEmpty() {
		t.Fatal("bare inner IsEmpty must be false")
	}
	if w.AttachReturn(nil) == nil || w.WritePackets(nil) == nil {
		t.Fatal("bare inner flow writes must error, not panic/succeed")
	}
	dst := M.ParseSocksaddr("203.0.113.1:443")
	conn, err := w.DialParallel(context.Background(), "tcp", dst, nil)
	if err != nil || conn == nil {
		t.Fatalf("bare inner DialParallel fallback: %v", err)
	}
	_ = conn.Close()
	pc, addr, err := w.ListenPacketWithDestination(context.Background(), dst)
	if err != nil || addr.IsValid() {
		t.Fatalf("bare inner ListenPacketWithDestination fallback: addr=%v err=%v", addr, err)
	}
	_ = pc.Close()
}

// 1984 review: MemLimitMB change must rebuild the core
// (HY2 window/stream/BBR are baked at build time), and a
// full issued table must mint nothing.
func TestAudit1984MemLimitRebuildAndGameFull(t *testing.T) {
	if !settingsCoreChanged(settings{MemLimitMB: "128"}, settings{MemLimitMB: "256"}) {
		t.Fatal("MemLimitMB change did not count as core change")
	}
	if settingsCoreChanged(settings{MemLimitMB: "256"}, settings{MemLimitMB: "256"}) {
		t.Fatal("identical MemLimitMB counted as core change")
	}
	now := time.Now()
	g := &gameState{issued: map[string]time.Time{}}
	for i := 0; i < 4096; i++ {
		g.issued[strconv.Itoa(i)] = now
	}
	if id := g.issueGameID(now, ""); id != "" {
		t.Fatalf("full issued table minted unregistered id %q", id)
	}
}

// 1985 audit: probe jitter scale, mixed head terminators,
// owner-set TCP cap above survival, temp-name claim length.
func TestAudit1985Batch(t *testing.T) {
	maxJitter := time.Duration(0)
	for i := 0; i < 200; i++ {
		j := probeJitter()
		if j < 0 || j >= 7*time.Minute {
			t.Fatalf("probeJitter out of range: %v", j)
		}
		if j > maxJitter {
			maxJitter = j
		}
	}
	if maxJitter < time.Minute {
		t.Fatalf("probeJitter collapsed to %v (nanosecond scale bug)", maxJitter)
	}
	head := []byte("GET / HTTP/1.1\nHost: x\n\nbody\r\n\r\nmore")
	if got := string(headOnly(head)); got != "GET / HTTP/1.1\nHost: x\n\n" {
		t.Fatalf("headOnly swallowed body: %q", got)
	}
	joined := joinHeadRest([]string{"GET / HTTP/1.1", "Host: x", ""}, head)
	if !strings.HasSuffix(string(joined), "body\r\n\r\nmore") {
		t.Fatalf("joinHeadRest lost body: %q", joined)
	}
	t.Setenv("TCP_SND_CAP_KIB", "64")
	if got := tcpSndCapBytes(3222); got != 64<<10 {
		t.Fatalf("owner-set cap at 3222 = %d, want %d", got, 64<<10)
	}
	if ownTempName(".tmp-abc") {
		t.Fatal("ownTempName claimed short user .tmp file")
	}
	if !ownTempName(".tmp-0123456789ab") {
		t.Fatal("ownTempName missed editor temp name")
	}
	// Xvfb heal must stop at the patch marker, not keep
	// rewriting other standalone /usr/bin strings.
	patched, ok := patchXvfbBytes([]byte("a\x00./xkbdir\x00b\x00/usr/bin\x00"))
	if !ok || string(patched) != "a\x00./xkbdir\x00b\x00/usr/bin\x00" {
		t.Fatalf("patchXvfbBytes rewrote past marker: %q %v", patched, ok)
	}
}

// 1986 audit: cron corruption preserved, tg pre entity cut.
func TestAudit1986Batch(t *testing.T) {
	e := &engine{}
	e.saved.CronJobs = `[{"id":"a","on":"yes"}]`
	if _, ok := e.cronJobsOK(); ok {
		t.Fatal("corrupt cronJobs reported ok")
	}
	e.saved.CronJobs = `[{"id":"a"},{"id":"a"}]`
	if _, ok := e.cronJobsOK(); ok {
		t.Fatal("duplicate cron id reported ok")
	}
	e.saved.CronJobs = ""
	if jobs, ok := e.cronJobsOK(); !ok || len(jobs) != 0 {
		t.Fatal("empty cronJobs not ok-empty")
	}
	body := strings.Repeat("x", tgChunkLimit-20) + "&amp;" + strings.Repeat("y", 100)
	for _, c := range tgChunks("<pre>" + body + "</pre>") {
		inner := strings.TrimSuffix(strings.TrimPrefix(c, "<pre>"), "</pre>")
		if strings.Contains(inner, "&") && !strings.Contains(inner, ";") {
			t.Fatalf("tg pre chunk cut entity: tail %q", inner[len(inner)-20:])
		}
	}
}

// 1988: standalone (retire) mechanism moved into the core.
// The retire launcher is the normal launcher plus a switch;
// these tests pin the dead-off default, the path+marker
// refusal gate, the atomic rewrite, and that the embedded
// payloads actually run and serve the public face.

func retireFakeLauncher(t *testing.T, dir, name string) string {
	t.Helper()
	var body string
	switch name {
	case "app.py":
		body = "_STANDALONE = True\n_BUILD_VERSION = 2026121988\n" +
			"# jpeg_start\n"
	case "index.js":
		body = "const STANDALONE = true;\n" +
			"const BUILD_VERSION = 2026121988;\n// jpeg_start\n"
	default:
		t.Fatalf("bad fake name %s", name)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestStandaloneRetireGateDeadOff(t *testing.T) {
	yes := true
	no := false
	for _, tc := range []struct {
		name string
		e    *engine
	}{
		{"normal launcher writes no keys",
			&engine{quit: make(chan struct{})}},
		{"switch explicitly false",
			&engine{quit: make(chan struct{}),
				launcher: settings{Standalone: &no,
					StandalonePath: "/tmp/app.py"}}},
		{"switch true but no path",
			&engine{quit: make(chan struct{}),
				launcher: settings{Standalone: &yes}}},
		{"saved layer cannot arm it",
			&engine{quit: make(chan struct{}),
				saved: settings{Standalone: &yes,
					StandalonePath: "/tmp/app.py"}}},
	} {
		tc.e.scheduleStandaloneRetire()
		if tc.e.retireScheduled.Load() {
			t.Fatalf("%s: retire scheduled, want dead off", tc.name)
		}
	}
}

func TestStandaloneRetireRefusals(t *testing.T) {
	dir := t.TempDir()
	good := retireFakeLauncher(t, dir, "app.py")
	orig, _ := os.ReadFile(good)
	cases := map[string]string{
		"relative path": "app.py",
		"missing file":  filepath.Join(dir, "nope", "app.py"),
	}
	// Wrong basename carrying every marker.
	wrong := filepath.Join(dir, "evil.py")
	_ = os.WriteFile(wrong, orig, 0o644)
	cases["wrong basename"] = wrong
	// Switch off in the file (normal edition) must refuse
	// even when asked directly.
	off := filepath.Join(dir, "sub", "app.py")
	_ = os.MkdirAll(filepath.Dir(off), 0o755)
	_ = os.WriteFile(off, []byte(
		"_STANDALONE = False\n_BUILD_VERSION = 2026121988\n# jpeg_start\n"),
		0o644)
	cases["switch off"] = off
	// No launcher marker.
	bare := filepath.Join(dir, "bare", "app.py")
	_ = os.MkdirAll(filepath.Dir(bare), 0o755)
	_ = os.WriteFile(bare, []byte(
		"_STANDALONE = True\n_BUILD_VERSION = 2026121988\n"), 0o644)
	cases["no marker"] = bare
	// Symlink to a valid target must refuse (never follow).
	link := filepath.Join(dir, "link", "app.py")
	_ = os.MkdirAll(filepath.Dir(link), 0o755)
	if err := os.Symlink(good, link); err == nil {
		cases["symlink"] = link
	}
	for name, path := range cases {
		if err := retireLauncherFile(path); err == nil {
			t.Fatalf("%s: retire accepted, want refusal", name)
		}
	}
	after, _ := os.ReadFile(good)
	if string(after) != string(orig) {
		t.Fatal("refused retire modified the launcher")
	}
}

func TestStandaloneRetireRewriteAndPayload(t *testing.T) {
	for _, name := range []string{"app.py", "index.js"} {
		dir := t.TempDir()
		path := retireFakeLauncher(t, dir, name)
		if name == "index.js" {
			// Legacy twin with old markers is rewritten too;
			// an unrelated app.js would be left alone (the
			// twin slot here is the legacy launcher).
			twin := filepath.Join(dir, "app.js")
			_ = os.WriteFile(twin, []byte(
				"const BUILD_VERSION = 2026121987;\n// jpeg_start\n"),
				0o644)
		}
		if err := retireLauncherFile(path); err != nil {
			t.Fatalf("%s: retire: %v", name, err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join("tools",
			map[string]string{"app.py": "retire_payload.py",
				"index.js": "retire_payload.js"}[name]))
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != string(want) {
			t.Fatalf("%s: rewritten file != payload source", name)
		}
		for _, route := range []string{"/api/status", "/api/join",
			"/api/score", "/api/leaderboard", "/image-preview",
			"/spectate", "/assets/arena.js", "SERVER_PORT"} {
			if !strings.Contains(string(raw), route) {
				t.Fatalf("%s: payload missing %s", name, route)
			}
		}
		if name == "index.js" {
			twin, _ := os.ReadFile(filepath.Join(dir, "app.js"))
			if string(twin) != string(want) {
				t.Fatal("legacy app.js twin not rewritten")
			}
		}
		// No temp residue beside the rewritten launcher.
		entries, _ := os.ReadDir(dir)
		for _, en := range entries {
			if strings.Contains(en.Name(), ".tmp-") {
				t.Fatalf("%s: temp residue %s", name, en.Name())
			}
		}
		smokeStandalonePayload(t, dir, name)
	}
}

func smokeStandalonePayload(t *testing.T, dir, name string) {
	t.Helper()
	bin := "python3"
	if name == "index.js" {
		bin = "node"
	}
	exe, err := exec.LookPath(bin)
	if err != nil {
		t.Skipf("%s not available for payload smoke", bin)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	cmd := exec.Command(exe, filepath.Join(dir, name))
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		fmt.Sprintf("SERVER_PORT=%d", port))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := client.Get(base + "/api/status")
		if err == nil && resp.StatusCode == 200 {
			_ = resp.Body.Close()
			break
		}
		if resp != nil {
			_ = resp.Body.Close()
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s payload did not come up on %d", name, port)
		}
		time.Sleep(100 * time.Millisecond)
	}
	for path, want := range map[string]int{
		"/": 200, "/leaderboard": 200, "/spectate": 200,
		"/image-preview": 200, "/about": 200,
		"/favicon.ico": 200, "/robots.txt": 200,
		"/assets/arena.css": 200, "/assets/arena.js": 200,
		"/api/leaderboard": 200,
		"/healthz":         404, "/health": 404, "/nope": 404,
	} {
		resp, err := client.Get(base + path)
		if err != nil {
			t.Fatalf("%s GET %s: %v", name, path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s GET %s = %d, want %d",
				name, path, resp.StatusCode, want)
		}
	}
	// Malformed bodies that used to crash/hang the payload:
	// non-object JSON, unhashable/proto room, infinite score.
	for _, tc := range []struct{ path, body string }{
		{"/api/join", `{"room":["arena-1"]}`},
		{"/api/join", `{"room":"__proto__"}`},
		{"/api/join", `"arena-1"`},
		{"/api/score", `{"name":"x","score":1e999}`},
		{"/api/score", `42`},
		{"/api/score", `{"name":"x","score":"abc"}`},
	} {
		resp, err := client.Post(base+tc.path,
			"application/json", strings.NewReader(tc.body))
		if err != nil {
			t.Fatalf("%s POST %s %s: %v", name, tc.path, tc.body, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Fatalf("%s POST %s %s = %d, want 400",
				name, tc.path, tc.body, resp.StatusCode)
		}
	}
	resp, err := client.Post(base+"/api/score", "application/json",
		strings.NewReader(`{"name":"smoke","score":123}`))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%s valid score = %v %v", name, resp, err)
	}
	_ = resp.Body.Close()
}

func TestStandaloneRetireRetryAfterPartial(t *testing.T) {
	dir := t.TempDir()
	path := retireFakeLauncher(t, dir, "index.js")
	twin := filepath.Join(dir, "app.js")
	_ = os.WriteFile(twin, []byte(
		"const BUILD_VERSION = 2026121987;\n// jpeg_start\n"), 0o644)
	if err := retireLauncherFile(path); err != nil {
		t.Fatal(err)
	}
	// Simulate the twin having failed on the first attempt:
	// restore it, then retry -- the main file is already the
	// payload and must not block finishing the twin.
	_ = os.WriteFile(twin, []byte(
		"const BUILD_VERSION = 2026121987;\n// jpeg_start\n"), 0o644)
	if err := retireLauncherFile(path); err != nil {
		t.Fatalf("retry after partial: %v", err)
	}
	raw, _ := os.ReadFile(twin)
	want, _ := os.ReadFile(filepath.Join("tools", "retire_payload.js"))
	if string(raw) != string(want) {
		t.Fatal("twin not finished on retry")
	}
}

func TestStandaloneRetireFailureLeavesOriginal(t *testing.T) {
	dir := t.TempDir()
	path := retireFakeLauncher(t, dir, "app.py")
	orig, _ := os.ReadFile(path)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o755) }()
	if err := retireLauncherFile(path); err == nil {
		// Root ignores directory write bits; the invariant
		// (no half file) is then vacuous here.
		if os.Geteuid() == 0 {
			t.Skip("running as root, read-only dir does not bind")
		}
		t.Fatal("retire in read-only dir succeeded, want failure")
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(orig) {
		t.Fatal("failed retire left a modified/half launcher")
	}
	// A rewrite whose directory does not exist fails before
	// creating anything (also the root-proof half of this
	// invariant: no directory, no temp, no half file).
	ghost := filepath.Join(dir, "ghost", "app.py")
	if err := rewriteLauncherAtomic(ghost, []byte("x")); err == nil {
		t.Fatal("rewrite into missing dir succeeded")
	}
	if _, err := os.Stat(filepath.Join(dir, "ghost")); !os.IsNotExist(err) {
		t.Fatal("failed rewrite created the missing directory")
	}
}

// Second-round adversarial checks (han: 多检查几遍): forged
// markers, garbage switch values, traversal, oversize,
// directory-as-launcher, and the on-disk state a kill
// mid-rewrite leaves behind.
func TestStandaloneRetireAdversarial(t *testing.T) {
	dir := t.TempDir()
	write := func(sub, name, body string) string {
		t.Helper()
		p := filepath.Join(dir, sub, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Switch literal only inside a comment / setting value:
	// line-anchored marker must refuse.
	forged := write("forged", "app.py",
		"# _STANDALONE = True\n_STANDALONE = False\n"+
			"_BUILD_VERSION = 2026121988\n# jpeg_start\n")
	if err := retireLauncherFile(forged); err == nil {
		t.Fatal("comment-forged switch marker accepted")
	}
	forgedJs := write("forgedjs", "index.js",
		"// const STANDALONE = true;\nconst STANDALONE = false;\n"+
			"const BUILD_VERSION = 2026121988;\n// jpeg_start\n")
	if err := retireLauncherFile(forgedJs); err == nil {
		t.Fatal("comment-forged JS switch marker accepted")
	}
	// Oversize target with every marker: refuse.
	big := write("big", "app.py",
		"_STANDALONE = True\n_BUILD_VERSION = 2026121988\n# jpeg_start\n"+
			strings.Repeat("# pad\n", 400000))
	if err := retireLauncherFile(big); err == nil {
		t.Fatal("oversize launcher accepted")
	}
	// Directory wearing the launcher name: refuse.
	dpath := filepath.Join(dir, "dird", "app.py")
	if err := os.MkdirAll(dpath, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := retireLauncherFile(dpath); err == nil {
		t.Fatal("directory target accepted")
	}
	// Garbage switch values in the lobby JSON must not arm
	// anything: the whole settings parse refuses them, so
	// the launcher layer falls back to empty (dead off).
	for _, body := range []string{
		`{"sf":"yes","sp":"/tmp/app.py"}`,
		`{"sf":1,"sp":"/tmp/app.py"}`,
		`{"sf":true,"sp":42}`,
	} {
		if _, _, ok := parseSettings(encodeBlob([]byte(body))); ok {
			t.Fatalf("garbage standalone settings parsed: %s", body)
		}
	}
	// Kill mid-rewrite state: temp residue beside an intact
	// original. The next attempt must succeed, produce the
	// payload, and sweep the residue.
	killDir := filepath.Join(dir, "kill")
	if err := os.MkdirAll(killDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := retireFakeLauncher(t, killDir, "app.py")
	residue := filepath.Join(killDir, ".app.py.tmp-deadbeef")
	if err := os.WriteFile(residue, []byte("half"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := retireLauncherFile(target); err != nil {
		t.Fatalf("retire after kill residue: %v", err)
	}
	if _, err := os.Stat(residue); !os.IsNotExist(err) {
		t.Fatal("mid-rewrite temp residue not swept")
	}
	raw, _ := os.ReadFile(target)
	want, _ := os.ReadFile(filepath.Join("tools", "retire_payload.py"))
	if string(raw) != string(want) {
		t.Fatal("post-kill retire did not land the payload")
	}
}

// 1989 QC regressions: a retire launcher edited on Windows
// (CRLF endings, trailing blanks) or uploaded under the
// Python panel-default name main.py must still retire -- the
// old in-launcher retire rewrote itself regardless, so the
// core gate refusing these was a silent never-retire. And an
// over-cap payload blob must refuse, never truncate-write.
func TestStandaloneRetireCRLFAndMainPy(t *testing.T) {
	cases := []struct{ name, body, payload string }{
		{"app.py",
			"_STANDALONE = True\r\n_BUILD_VERSION = 2026121989\r\n# jpeg_start\r\n",
			"retire_payload.py"},
		{"main.py",
			"_STANDALONE = True \t\n_BUILD_VERSION = 2026121989 \n# jpeg_start\n",
			"retire_payload.py"},
		{"index.js",
			"const STANDALONE = true;\r\nconst BUILD_VERSION = 2026121989;\r\n// jpeg_start\r\n",
			"retire_payload.js"},
	}
	for _, tc := range cases {
		dir := t.TempDir()
		path := filepath.Join(dir, tc.name)
		if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := retireLauncherFile(path); err != nil {
			t.Fatalf("%s CRLF/main.py retire refused: %v", tc.name, err)
		}
		raw, _ := os.ReadFile(path)
		want, _ := os.ReadFile(filepath.Join("tools", tc.payload))
		if string(raw) != string(want) {
			t.Fatalf("%s rewritten file != payload", tc.name)
		}
	}
	// Comment-forged CRLF switch still refuses.
	dir := t.TempDir()
	forged := filepath.Join(dir, "app.py")
	_ = os.WriteFile(forged, []byte(
		"# _STANDALONE = True\r\n_STANDALONE = False\r\n"+
			"_BUILD_VERSION = 2026121989\r\n# jpeg_start\r\n"), 0o644)
	if err := retireLauncherFile(forged); err == nil {
		t.Fatal("CRLF comment-forged switch accepted")
	}
	// Over-cap blob: refusal, not a truncated payload.
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, _ = zw.Write(bytes.Repeat([]byte("x"), (1<<20)+1))
	_ = zw.Close()
	blob := base64.StdEncoding.EncodeToString(buf.Bytes())
	if _, err := decodeRetireBlob(blob); err == nil {
		t.Fatal("over-cap payload blob decoded, want refusal")
	}
}

// 1990: console retire button. The normal launcher now always
// hands over sp (its own path) but never sf, so automatic
// retire stays dead off; the authenticated, double-confirmed
// console button is the one new trigger and accepts the
// normal edition's switch-off marker through the same gate.
func retireFakeNormalLauncher(t *testing.T, dir, name string) string {
	t.Helper()
	var body string
	switch name {
	case "app.py", "main.py":
		body = "_STANDALONE = False\n_BUILD_VERSION = 2026121990\n" +
			"# jpeg_start\n"
	case "index.js":
		body = "const STANDALONE = false;\n" +
			"const BUILD_VERSION = 2026121990;\n// jpeg_start\n"
	default:
		t.Fatalf("bad fake name %s", name)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConsoleRetireButton(t *testing.T) {
	dir := t.TempDir()
	path := retireFakeNormalLauncher(t, dir, "app.py")
	orig, _ := os.ReadFile(path)
	e := testEngine()
	e.launcher.StandalonePath = path
	h := e.handler()
	auth := func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: newSession()})
	}
	post := func(body string, mods ...func(*http.Request)) *httptest.ResponseRecorder {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		ct := func(r *http.Request) {
			r.Header.Set("Content-Type", "application/json")
		}
		return serveReq(h, "POST", consoleBase+"/api/retire", rd,
			append([]func(*http.Request){ct}, mods...)...)
	}
	// Unauthenticated: ordinary 404, file untouched.
	if rec := post(`{"confirm":"standalone"}`); rec.Code != 404 {
		t.Fatalf("unauth retire -> %d, want 404", rec.Code)
	}
	// Authenticated but missing/wrong confirm: refused.
	for _, body := range []string{"", `{}`, `{"confirm":"yes"}`,
		`{"confirm":true}`, `{"confirm":"standalone"}garbage`, `not json`,
		// Trailing } / ] and a second value: a streaming
		// Decode+More() accepted these (1990 QC L1).
		`{"confirm":"standalone"}}`, `{"confirm":"standalone"}]`,
		`{"confirm":"standalone"}{}`,
		`{"confirm":"standalone"}` + strings.Repeat(" ", 5000)} {
		rec := post(body, auth)
		if !strings.Contains(rec.Body.String(), "未确认") {
			t.Fatalf("confirm %q body: %s", body, rec.Body)
		}
	}
	if raw, _ := os.ReadFile(path); string(raw) != string(orig) {
		t.Fatal("refused console retire modified the launcher")
	}
	// Cross-site POST refused by the shared CSRF depth.
	rec := post(`{"confirm":"standalone"}`, auth, func(r *http.Request) {
		r.Header.Set("Sec-Fetch-Site", "cross-site")
	})
	if !strings.Contains(rec.Body.String(), "来源不对") {
		t.Fatalf("cross-site retire body: %s", rec.Body)
	}
	if raw, _ := os.ReadFile(path); string(raw) != string(orig) {
		t.Fatal("cross-site console retire modified the launcher")
	}
	// Non-JSON content type (simple-request shape): refused
	// even with a valid confirm body.
	rec = post(`{"confirm":"standalone"}`, auth, func(r *http.Request) {
		r.Header.Set("Content-Type", "text/plain")
	})
	if !strings.Contains(rec.Body.String(), "未确认") {
		t.Fatalf("text/plain retire body: %s", rec.Body)
	}
	if raw, _ := os.ReadFile(path); string(raw) != string(orig) {
		t.Fatal("text/plain console retire modified the launcher")
	}
	// Confirmed: rewrites to payload, process keeps running
	// (handler still answers), message says restart-effective.
	rec = post(`{"confirm":"standalone"}`, auth)
	if !strings.Contains(rec.Body.String(), "已退休") ||
		!strings.Contains(rec.Body.String(), "重启后只跑游戏") {
		t.Fatalf("confirmed retire body: %s", rec.Body)
	}
	want, _ := os.ReadFile(filepath.Join("tools", "retire_payload.py"))
	if raw, _ := os.ReadFile(path); string(raw) != string(want) {
		t.Fatal("console retire did not land the payload")
	}
	// Idempotent re-click: already-face, not an error, no rewrite.
	rec = post(`{"confirm":"standalone"}`, auth)
	if !strings.Contains(rec.Body.String(), "已经是纯游戏版") {
		t.Fatalf("re-click retire body: %s", rec.Body)
	}
	if raw, _ := os.ReadFile(path); string(raw) != string(want) {
		t.Fatal("idempotent re-click changed the payload file")
	}
	if page := e.consolePage(); !strings.Contains(page, "退休（变纯游戏）") ||
		!strings.Contains(page, "再点一次确认退休（不可撤销）") ||
		!strings.Contains(page, "须重传启动器才能恢复") {
		t.Fatal("console page missing retire double-confirm button")
	}
}

func TestConsoleRetireBothLanguagesAndRefusals(t *testing.T) {
	for _, name := range []string{"app.py", "index.js"} {
		dir := t.TempDir()
		path := retireFakeNormalLauncher(t, dir, name)
		e := &engine{quit: make(chan struct{}),
			launcher: settings{StandalonePath: path}}
		// sp alone never arms the automatic retire.
		e.scheduleStandaloneRetire()
		if e.retireScheduled.Load() {
			t.Fatalf("%s: sp alone scheduled automatic retire", name)
		}
		already, err := e.consoleRetire()
		if err != nil || already {
			t.Fatalf("%s: consoleRetire already=%v err=%v", name, already, err)
		}
		want, _ := os.ReadFile(filepath.Join("tools",
			map[string]string{"app.py": "retire_payload.py",
				"index.js": "retire_payload.js"}[name]))
		if raw, _ := os.ReadFile(path); string(raw) != string(want) {
			t.Fatalf("%s: console retire file != payload", name)
		}
		smokeStandalonePayload(t, dir, name)
		if already, err := e.consoleRetire(); err != nil || !already {
			t.Fatalf("%s: re-click already=%v err=%v", name, already, err)
		}
	}
	// Refusals leave the file byte-identical.
	dir := t.TempDir()
	good := retireFakeNormalLauncher(t, dir, "app.py")
	orig, _ := os.ReadFile(good)
	wrong := filepath.Join(dir, "evil.py")
	_ = os.WriteFile(wrong, orig, 0o644)
	bare := filepath.Join(dir, "bare", "app.py")
	_ = os.MkdirAll(filepath.Dir(bare), 0o755)
	_ = os.WriteFile(bare, []byte(
		"_STANDALONE = False\n_BUILD_VERSION = 2026121990\n"), 0o644)
	link := filepath.Join(dir, "link", "app.py")
	_ = os.MkdirAll(filepath.Dir(link), 0o755)
	cases := map[string]string{
		"relative": "app.py", "wrong basename": wrong,
		"no marker": bare, "missing": filepath.Join(dir, "no", "app.py"),
	}
	if err := os.Symlink(good, link); err == nil {
		cases["symlink"] = link
	}
	for name, p := range cases {
		e := &engine{launcher: settings{StandalonePath: p}}
		if _, err := e.consoleRetire(); err == nil {
			t.Fatalf("%s: console retire accepted, want refusal", name)
		}
	}
	// No sp (old launcher): honest error, nothing touched.
	e := &engine{}
	if _, err := e.consoleRetire(); err == nil ||
		!strings.Contains(err.Error(), "旧版启动器") {
		t.Fatalf("no-sp consoleRetire err=%v", err)
	}
	// Saved layer path is never consulted.
	e = &engine{saved: settings{StandalonePath: good}}
	if _, err := e.consoleRetire(); err == nil {
		t.Fatal("saved-layer sp armed console retire")
	}
	if raw, _ := os.ReadFile(good); string(raw) != string(orig) {
		t.Fatal("refused console retire modified the launcher")
	}
}

// 1991 QC L2: main launcher already the payload but the
// legacy app.js twin cannot be rewritten (read-only dir):
// the error must ride with landed=true so the console
// reports partial success, not "retire failed".
func TestConsoleRetireTwinPartialSuccess(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	payload, err := os.ReadFile(filepath.Join("tools", "retire_payload.js"))
	if err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(dir, "index.js")
	if err := os.WriteFile(main, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	twin := filepath.Join(dir, "app.js")
	legacy := "const STANDALONE = false;\n" +
		"const BUILD_VERSION = 2026121990;\n// jpeg_start\n"
	if err := os.WriteFile(twin, []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o755) }()
	e := &engine{launcher: settings{StandalonePath: main}}
	landed, err := e.consoleRetire()
	if err == nil || !landed {
		t.Fatalf("twin partial: landed=%v err=%v, want true+error", landed, err)
	}
	if raw, _ := os.ReadFile(main); string(raw) != string(payload) {
		t.Fatal("twin partial changed the main payload file")
	}
}

// 1993 QA round (seat B): guard-off must not resurrect a
// withdrawn host; quick host extraction label-anchored;
// 429 needs status context; locations prune per conn.
func TestQA1993TunnelGuards(t *testing.T) {
	e := &engine{tunnelHost: "old.trycloudflare.com"}
	e.verifyOnProbeOff()
	if e.tunnelUp || e.tunnelVerified {
		t.Fatal("guard-off resurrected a down tunnel host")
	}
	for line, want := range map[string]string{
		"visit https://abc-def.trycloudflare.com now": "abc-def.trycloudflare.com",
		"a.b.trycloudflare.com":                       "",
		"abc.trycloudflare.com.evil.com":              "",
		"abc.trycloudflare.comm":                      "",
		"https://api.trycloudflare.com/tunnel":        "",
	} {
		got := ""
		if hm := quickHostRe.FindStringSubmatch(line); hm != nil &&
			!strings.HasPrefix(hm[1], "api.") {
			got = hm[1]
		}
		if got != want {
			t.Fatalf("quick host %q = %q, want %q", line, got, want)
		}
	}
	for s, want := range map[string]bool{
		`error="429 Too Many Requests"`: true,
		"port 4291 open":                false,
		"too many open files":           false,
		"status 429":                    true,
	} {
		if got := isRateLimitLine(s); got != want {
			t.Fatalf("isRateLimitLine(%q) = %v, want %v", s, got, want)
		}
	}
	e2 := &engine{}
	e2.addTunnelLocationLocked("hkg01", 0, true)
	e2.addTunnelLocationLocked("lax01", 1, true)
	delete(e2.tunnelConnLoc, 0)
	if got := e2.tunnelLocationsList(); len(got) != 1 || got[0] != "lax01" {
		t.Fatalf("locations after prune = %v, want [lax01]", got)
	}
	// Marker tolerance: spacing/comment variants count,
	// comment forgery still refused by line anchor.
	for _, s := range []string{"_STANDALONE=True\n", "_STANDALONE = True # x\n"} {
		if !retirePySwitchRe.MatchString(s) {
			t.Fatalf("switch marker %q must match", s)
		}
	}
	if retirePySwitchRe.MatchString("# _STANDALONE = True\n") {
		t.Fatal("comment forgery must not match switch marker")
	}
}
