package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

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
