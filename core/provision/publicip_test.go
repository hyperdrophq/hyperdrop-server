package provision

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The public-IPv4 predicate exists three times (here, server/main.go,
// PublicIPv4.swift) and can't share code — each copy runs the shared
// vectors in testdata/public-ipv4.json so a divergent edit fails its
// module's tests.
func TestIsPublicIPv4SharedVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "public-ipv4.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		IP     string `json:"ip"`
		Public bool   `json:"public"`
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("empty vector file")
	}
	for _, c := range cases {
		if got := IsPublicIPv4(c.IP); got != c.Public {
			t.Errorf("IsPublicIPv4(%q) = %v, want %v", c.IP, got, c.Public)
		}
	}
}

// IPv6 vectors, shared with server/publicip_test.go and the app's
// PublicIPTests so a divergent edit fails somewhere.
func TestIsPublicIPSharedVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "public-ip.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		IP     string `json:"ip"`
		Public bool   `json:"public"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) < 20 {
		t.Fatalf("only %d vectors — the shared file looks truncated", len(vectors))
	}
	for _, v := range vectors {
		if got := IsPublicIP(v.IP); got != v.Public {
			t.Errorf("IsPublicIP(%q) = %v, want %v", v.IP, got, v.Public)
		}
	}
}

// IsPublicIPv4 must stay v4-only even though it now shares the verdict.
func TestIsPublicIPv4RejectsIPv6(t *testing.T) {
	if IsPublicIPv4("2606:4700:4700::1111") {
		t.Error("IsPublicIPv4 accepted an IPv6 address")
	}
	if !IsPublicIPv4("8.8.8.8") {
		t.Error("IsPublicIPv4 rejected a public IPv4")
	}
	// An IPv4-mapped IPv6 literal is really a v4 address.
	if !IsPublicIPv4("::ffff:8.8.8.8") {
		t.Error("IsPublicIPv4 rejected an IPv4-mapped address")
	}
}

// A URL with a bare IPv6 literal is malformed — it must be bracketed.
func TestURLHostBracketsIPv6Only(t *testing.T) {
	cases := map[string]string{
		"2606:4700:4700::1111":   "[2606:4700:4700::1111]",
		"::1":                    "[::1]",
		"8.8.8.8":                "8.8.8.8",
		"::ffff:8.8.8.8":         "::ffff:8.8.8.8", // v4-mapped: no brackets needed
		"example.com":            "example.com",
		"[2606:4700:4700::1111]": "[2606:4700:4700::1111]", // already bracketed
	}
	for in, want := range cases {
		if got := URLHost(in); got != want {
			t.Errorf("URLHost(%q) = %q, want %q", in, got, want)
		}
	}
}

// A v6-only server works perfectly for its owner and fails silently for
// recipients on IPv4-only networks — that has to be said out loud.
func TestIPv6OnlyWarningOnlyForV6Only(t *testing.T) {
	if w := IPv6OnlyWarning("2001:db8:10:45e::1"); w == "" {
		t.Error("no warning for a v6-only server")
	} else if !strings.Contains(w, "IPv4-only") {
		t.Errorf("warning doesn't name the affected recipients: %q", w)
	}
	// Dual-stack and v4 servers are reachable by everyone — no warning.
	for _, host := range []string{"8.8.8.8", "203.0.113.10", "192.168.1.5", "example.com", ""} {
		if w := IPv6OnlyWarning(host); w != "" {
			t.Errorf("IPv6OnlyWarning(%q) = %q, want none", host, w)
		}
	}
}
