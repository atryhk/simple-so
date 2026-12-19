package main

import (
	"reflect"
	"testing"
	"time"
)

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
	// Disconnect clears: no stale registration point shown.
	e.handleTunnelLogLine("ERR Connection terminated error=\"connection closed\"")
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
