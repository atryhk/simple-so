package main

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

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
