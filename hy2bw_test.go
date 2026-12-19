package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// HY2 bandwidth is client-perspective end to end: console
// hy2_up (client upload) ships as link upmbps/up and
// hy2_down (client download) as downmbps/down, same
// direction NekoBox shows (its importer reads up/down only).
// Defaults 50/100 ship; explicit 0 turns a side off.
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
	// Defaults ship same-direction: client up 50, down 100.
	got := hy2(e)
	if !strings.Contains(got, "&upmbps=50") || !strings.Contains(got, "&downmbps=100") ||
		!strings.Contains(got, "&up=50") || !strings.Contains(got, "&down=100") {
		t.Fatalf("default bandwidth must ship client-direction both spellings: %s", got)
	}
	if !strings.Contains(got, "sni=www.iij.ad.jp") {
		t.Fatalf("default SNI must be www.iij.ad.jp: %s", got)
	}
	e.saved.HY2Down = "0"
	got = hy2(e)
	if !strings.Contains(got, "&upmbps=50") || !strings.Contains(got, "&up=50") ||
		strings.Contains(got, "downmbps") || strings.Contains(got, "&down=") {
		t.Fatalf("explicit 0 side must ship alone: %s", got)
	}
	e.saved.HY2Up = "junk"
	if got := hy2(e); strings.Contains(got, "mbps") || strings.Contains(got, "&up=") || strings.Contains(got, "&down=") {
		t.Fatalf("invalid value must ship nothing: %s", got)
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

	// Defaults: inbound up=100 (client down), down=50 (client up).
	e = testEngine()
	if in := inbound(e); in["up_mbps"] != float64(100) || in["down_mbps"] != float64(50) {
		t.Fatalf("default inbound wrong: up=%v down=%v", in["up_mbps"], in["down_mbps"])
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
		"proxies:\n",
		`name: "REALITY"`, "type: vless", "flow: xtls-rprx-vision",
		"reality-opts:", `public-key: "pubkey"`, `short-id: "abcd1234"`,
		`servername: "www.iij.ad.jp"`, `client-fingerprint: "chrome"`,
		`name: "Hysteria2"`, "type: hysteria2", "skip-cert-verify: true",
		"up: 50", "down: 100",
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
	if n := strings.Count(y, "\n  - name:"); n != 5 {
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
		if trim == "" || !strings.Contains(trim, ":") {
			t.Fatalf("suspicious yaml line %q in:\n%s", ln, y)
		}
	}
}

// Single-side off omits only that field; double 0 omits both
// (importers then use BBR), mirroring the link rules.
func TestClashHY2BandwidthOmit(t *testing.T) {
	e := testEngine()
	e.saved.HY2Down = "0"
	y := e.clashFrom(e.snapshot())
	if !strings.Contains(y, "up: 50") || strings.Contains(y, "down:") {
		t.Fatalf("down=0 must omit only down:\n%s", y)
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
	if code != 200 || !strings.Contains(ct, "yaml") || !strings.HasPrefix(body, "proxies:\n") {
		t.Fatalf("format=clash -> %d %q %.80q", code, ct, body)
	}
	_, _, plain := get("/zhkarc")
	if plain != e.subscription() {
		t.Fatal("plain subscription changed")
	}
	if _, _, bogus := get("/zhkarc?format=bogus"); bogus != plain {
		t.Fatal("unknown format must fall back to the default subscription")
	}
	// Console copy targets: both entrances, clash format.
	snap := e.snapshot()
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
}
