package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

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
