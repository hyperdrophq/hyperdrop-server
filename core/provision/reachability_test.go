package provision

import (
	"strings"
	"testing"
)

// --public-address is the server's public IPv4 — the reference point for
// "does your DNS point here". The NAME people use is --domain, and the two
// are different things: a NAS is installed over 192.168.1.50, serves links at
// share.example.com, and that name resolves to the router's public IP.
// See domainrequired_test.go for the domain half.

const testDomain = "share.example.com"

func TestPublicSSHHostNeedsNoPublicAddress(t *testing.T) {
	v := ClassifyAddress("203.0.113.9", "", testDomain, false)
	if !v.OK {
		t.Fatalf("ClassifyAddress = %+v, want OK", v)
	}
	if v.PublicAddress != "203.0.113.9" {
		t.Fatalf("PublicAddress = %q, want the host itself", v.PublicAddress)
	}
}

func TestPrivateHostAloneIsRefused(t *testing.T) {
	v := ClassifyAddress("192.168.1.50", "", testDomain, false)
	if v.OK || v.Code != "no-public-address" {
		t.Fatalf("ClassifyAddress = %+v, want a no-public-address refusal", v)
	}
	// The message must name the consequence and the fix, not the mechanism.
	for _, want := range []string{"192.168.1.50", "--public-address"} {
		if !strings.Contains(v.Message, want) {
			t.Fatalf("message should mention %q: %s", want, v.Message)
		}
	}
}

// An explicit public address wins even when the host is already public: the
// operator may be installing over one interface and serving on another.
func TestExplicitPublicAddressWins(t *testing.T) {
	v := ClassifyAddress("203.0.113.9", "198.51.100.4", testDomain, false)
	if !v.OK || v.PublicAddress != "198.51.100.4" {
		t.Fatalf("ClassifyAddress = %+v", v)
	}
}

func TestPrivatePublicAddressIsRefused(t *testing.T) {
	// "10.0.0.5" as a PUBLIC address is a contradiction — catch it here rather
	// than after an ACME failure nobody can read.
	v := ClassifyAddress("192.168.1.50", "10.0.0.5", testDomain, false)
	if v.OK || v.Code != "public-address-private" {
		t.Fatalf("ClassifyAddress = %+v, want public-address-private", v)
	}
}

// A hostname as the SSH host is not an IPv4 literal, but it is still not a
// private address, so it is accepted as the public reference.
func TestHostnameSSHHostIsAccepted(t *testing.T) {
	v := ClassifyAddress("box.example.net", "", testDomain, false)
	if !v.OK {
		t.Fatalf("ClassifyAddress = %+v, want OK for a hostname", v)
	}
}
