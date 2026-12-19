package main

import (
	"strings"
	"testing"
)

// HY2 bandwidth is client-perspective end to end: console
// hy2_up (client upload) ships as link upmbps and hy2_down
// (client download) as downmbps, same direction NekoBox
// shows. Defaults 50/100 ship; explicit 0 turns a side off.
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
	if !strings.Contains(got, "&upmbps=50") || !strings.Contains(got, "&downmbps=100") {
		t.Fatalf("default bandwidth must ship client-direction: %s", got)
	}
	if !strings.Contains(got, "sni=www.iij.ad.jp") {
		t.Fatalf("default SNI must be www.iij.ad.jp: %s", got)
	}
	e.saved.HY2Down = "0"
	got = hy2(e)
	if !strings.Contains(got, "&upmbps=50") || strings.Contains(got, "downmbps") {
		t.Fatalf("explicit 0 side must ship alone: %s", got)
	}
	e.saved.HY2Up = "junk"
	if got := hy2(e); strings.Contains(got, "mbps") {
		t.Fatalf("invalid value must ship nothing: %s", got)
	}
}
