package main

import (
	"strings"
	"testing"
)

// HY2 link bandwidth is client-perspective: directions swap
// against the server-side hy2_up/hy2_down settings, and an
// defaults 50/100 ship; explicit 0 turns a side off.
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
	// Defaults ship: server 50 up / 100 down, swapped for client.
	got := hy2(e)
	if !strings.Contains(got, "&downmbps=50") || !strings.Contains(got, "&upmbps=100") {
		t.Fatalf("default bandwidth must ship swapped: %s", got)
	}
	if !strings.Contains(got, "sni=www.iij.ad.jp") {
		t.Fatalf("default SNI must be www.iij.ad.jp: %s", got)
	}
	e.saved.HY2Down = "0"
	got = hy2(e)
	if !strings.Contains(got, "&downmbps=50") || strings.Contains(got, "upmbps") {
		t.Fatalf("explicit 0 side must ship alone: %s", got)
	}
	e.saved.HY2Up = "junk"
	if got := hy2(e); strings.Contains(got, "mbps") {
		t.Fatalf("invalid value must ship nothing: %s", got)
	}
}
