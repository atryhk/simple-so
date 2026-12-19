package main

import (
	"encoding/json"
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
