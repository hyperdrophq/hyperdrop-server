package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The public-IPv4 predicate exists three times (here, core/provision,
// PublicIPv4.swift) and can't share code — each copy runs the shared
// vectors in testdata/public-ipv4.json so a divergent edit fails its
// module's tests.
func TestIsPublicIPv4SharedVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "testdata", "public-ipv4.json"))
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
		if got := isPublicIPv4(c.IP); got != c.Public {
			t.Errorf("isPublicIPv4(%q) = %v, want %v", c.IP, got, c.Public)
		}
	}
}

// The v4+v6 predicate against the shared vectors — same file the client and
// the app are tested against.
func TestIsPublicIPSharedVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "testdata", "public-ip.json"))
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
	for _, v := range vectors {
		if got := isPublicIP(v.IP); got != v.Public {
			t.Errorf("isPublicIP(%q) = %v, want %v", v.IP, got, v.Public)
		}
	}
}

// A public IPv6 must now yield a TLS subject — that is the whole point.
func TestTLSSubjectAcceptsIPv6(t *testing.T) {
	if got := tlsSubject("2606:4700:4700::1111"); got != "2606:4700:4700::1111" {
		t.Errorf("tlsSubject(public IPv6) = %q, want the address", got)
	}
	if got := tlsSubject("fe80::1"); got != "" {
		t.Errorf("tlsSubject(link-local) = %q, want empty", got)
	}
	if got := tlsSubject("8.8.8.8"); got != "8.8.8.8" {
		t.Errorf("tlsSubject(public IPv4) = %q", got)
	}
}

func TestURLHostBracketsIPv6(t *testing.T) {
	if got := urlHost("2606:4700:4700::1111"); got != "[2606:4700:4700::1111]" {
		t.Errorf("urlHost = %q", got)
	}
	if got := urlHost("8.8.8.8"); got != "8.8.8.8" {
		t.Errorf("urlHost = %q", got)
	}
}
