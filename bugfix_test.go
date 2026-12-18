package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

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
		r := httptest.NewRequest("POST", "/api/score", nil)
		r.RemoteAddr = remote
		if cf != "" {
			r.Header.Set("Cf-Connecting-Ip", cf)
		}
		return clientAddrKey(r)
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
	if got := loginKey(func() *http.Request {
		r := httptest.NewRequest("POST", "/login", nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Cf-Connecting-Ip", "garbage-value")
		return r
	}()); got != "peer:127.0.0.1" {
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
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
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
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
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
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	st.PrivateKey = base64.RawURLEncoding.EncodeToString(priv.Bytes())
	st.PublicKey = base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	cert, key, err := selfSigned("www.microsoft.com")
	if err != nil {
		t.Fatal(err)
	}
	st.CertPEM, st.KeyPEM = cert, key
}
