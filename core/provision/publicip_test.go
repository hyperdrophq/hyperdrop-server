package provision

import (
	"encoding/json"
	"os"
	"path/filepath"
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
