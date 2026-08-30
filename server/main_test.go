package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunCheckSchema(t *testing.T) {
	// Fresh data dir (no stamp) → loadable.
	if code := runCheckSchema(t.TempDir()); code != 0 {
		t.Fatalf("fresh dir exit = %d, want 0", code)
	}
	// Stamp newer than this binary → 3 (app out of date).
	newer := t.TempDir()
	os.WriteFile(filepath.Join(newer, "schema"), []byte("999\n"), 0o644)
	if code := runCheckSchema(newer); code != 3 {
		t.Fatalf("newer stamp exit = %d, want 3", code)
	}
	// Corrupt stamp → 1 (unreadable).
	bad := t.TempDir()
	os.WriteFile(filepath.Join(bad, "schema"), []byte("not-a-number\n"), 0o644)
	if code := runCheckSchema(bad); code != 1 {
		t.Fatalf("corrupt stamp exit = %d, want 1", code)
	}
}

func TestResolveBoot(t *testing.T) {
	env := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	t.Run("defaults", func(t *testing.T) {
		bc, err := resolveBoot(env(map[string]string{
			"HYPERDROP_DOMAIN": "drop.example.com", "HYPERDROP_IP": "203.0.113.7"}))
		if err != nil {
			t.Fatal(err)
		}
		if bc.HTTPAddr != ":80" || bc.HTTPSAddr != ":443" {
			t.Fatalf("default addrs = %q %q", bc.HTTPAddr, bc.HTTPSAddr)
		}
	})
	t.Run("alternate ports", func(t *testing.T) {
		bc, err := resolveBoot(env(map[string]string{
			"HYPERDROP_DOMAIN": "drop.example.com", "HYPERDROP_IP": "203.0.113.7",
			"HYPERDROP_HTTP_ADDR": ":5080", "HYPERDROP_HTTPS_ADDR": ":5443"}))
		if err != nil {
			t.Fatal(err)
		}
		if bc.HTTPAddr != ":5080" || bc.HTTPSAddr != ":5443" {
			t.Fatalf("addrs = %q %q", bc.HTTPAddr, bc.HTTPSAddr)
		}
	})
	t.Run("behind NAT needs no IP", func(t *testing.T) {
		bc, err := resolveBoot(env(map[string]string{
			"HYPERDROP_DOMAIN": "drop.example.com", "HYPERDROP_BEHIND_NAT": "1"}))
		if err != nil {
			t.Fatal(err)
		}
		if bc.PublicIP != "" || bc.Domain != "drop.example.com" {
			t.Fatalf("bc = %+v", bc)
		}
	})
	t.Run("domain without IP and without NAT flag is refused", func(t *testing.T) {
		if _, err := resolveBoot(env(map[string]string{
			"HYPERDROP_DOMAIN": "drop.example.com"})); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("no domain and no allow-private is refused", func(t *testing.T) {
		if _, err := resolveBoot(env(map[string]string{})); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("invalid domain is refused even behind NAT", func(t *testing.T) {
		if _, err := resolveBoot(env(map[string]string{
			"HYPERDROP_DOMAIN": "not a domain", "HYPERDROP_BEHIND_NAT": "1"})); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("a private HYPERDROP_IP is refused with a domain", func(t *testing.T) {
		if _, err := resolveBoot(env(map[string]string{
			"HYPERDROP_DOMAIN": "drop.example.com", "HYPERDROP_IP": "192.168.1.5"})); err == nil {
			t.Fatal("want error")
		}
	})
}

func TestCertSubjects(t *testing.T) {
	got := certSubjects("drop.example.com", "203.0.113.7")
	want := []string{"drop.example.com", "files.drop.example.com", "203.0.113.7"}
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("got %v", got)
	}
	got = certSubjects("drop.example.com", "")
	if len(got) != 2 {
		t.Fatalf("behind NAT: got %v, want domain and file.domain only", got)
	}
}

func TestIsPublicIPv4Boundaries(t *testing.T) {
	for ip, want := range map[string]bool{
		"203.0.113.10":   true, // real VPS
		"8.8.8.8":         true,
		"100.63.255.255":  true,  // just below CGNAT
		"100.64.0.0":      false, // CGNAT start
		"100.127.255.255": false, // CGNAT end
		"100.128.0.0":     true,  // just above CGNAT
		"172.15.0.1":      true,  // below 172.16/12
		"172.16.0.1":      false,
		"172.31.255.255":  false,
		"172.32.0.1":      true, // above 172.16/12
		"0.0.0.0":         false,
		"0.1.2.3":         false, // 0/8 this-network
		"223.255.255.255": true,  // top of unicast space
		"240.0.0.1":       false, // class E reserved
		"255.255.255.255": false, // broadcast
	} {
		if got := isPublicIPv4(ip); got != want {
			t.Errorf("isPublicIPv4(%q) = %v, want %v", ip, got, want)
		}
	}
}

func TestAFreeNameSuppliesTheDomain(t *testing.T) {
	env := map[string]string{
		"HYPERDROP_DDNS_NAME":  "alice",
		"HYPERDROP_BEHIND_NAT": "1",
	}
	bc, err := resolveBoot(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("resolveBoot: %v", err)
	}
	if bc.DDNSName != "alice" {
		t.Errorf("DDNSName = %q, want alice", bc.DDNSName)
	}
	// Everything downstream reads Domain, so the free name has to supply it
	// rather than being a second source of truth beside it.
	if bc.Domain != "alice.hyperdrop.link" {
		t.Errorf("Domain = %q, want alice.hyperdrop.link", bc.Domain)
	}
}

// Two sources of truth for one domain is a configuration that cannot be
// obeyed, so it is refused rather than silently preferring one.
func TestAFreeNameAndADomainTogetherAreRefused(t *testing.T) {
	env := map[string]string{
		"HYPERDROP_DDNS_NAME":  "alice",
		"HYPERDROP_DOMAIN":     "drop.example.com",
		"HYPERDROP_BEHIND_NAT": "1",
	}
	_, err := resolveBoot(func(k string) string { return env[k] })
	if err == nil {
		t.Fatal("a name and a domain together were accepted")
	}
	if !strings.Contains(err.Error(), "HYPERDROP_DDNS_NAME") {
		t.Errorf("error does not name the conflicting variable: %v", err)
	}
}

func TestAMalformedFreeNameIsRefusedAtBoot(t *testing.T) {
	for _, name := range []string{"bob", "Alice", "al_ice", "-alice", "alice-", "al--ice",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		env := map[string]string{"HYPERDROP_DDNS_NAME": name, "HYPERDROP_BEHIND_NAT": "1"}
		if _, err := resolveBoot(func(k string) string { return env[k] }); err == nil {
			t.Errorf("name %q was accepted", name)
		}
	}
}

func TestNoFreeNameLeavesTheDomainAlone(t *testing.T) {
	env := map[string]string{"HYPERDROP_DOMAIN": "drop.example.com", "HYPERDROP_BEHIND_NAT": "1"}
	bc, err := resolveBoot(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("resolveBoot: %v", err)
	}
	if bc.DDNSName != "" || bc.Domain != "drop.example.com" {
		t.Fatalf("got DDNSName=%q Domain=%q", bc.DDNSName, bc.Domain)
	}
}

// A free name with no IP and no HYPERDROP_BEHIND_NAT is refused for needing
// HYPERDROP_IP, and the error must name the variable the operator actually
// set rather than the HYPERDROP_DOMAIN they never touched.
func TestAFreeNameNeedingIPNamesItselfNotDomain(t *testing.T) {
	env := map[string]string{"HYPERDROP_DDNS_NAME": "alice"}
	_, err := resolveBoot(func(k string) string { return env[k] })
	if err == nil {
		t.Fatal("want error")
	}
	if !strings.Contains(err.Error(), "HYPERDROP_DDNS_NAME=alice") {
		t.Errorf("error does not name HYPERDROP_DDNS_NAME: %v", err)
	}
	if strings.Contains(err.Error(), "HYPERDROP_DOMAIN=") {
		t.Errorf("error names HYPERDROP_DOMAIN, which this operator never set: %v", err)
	}
}
