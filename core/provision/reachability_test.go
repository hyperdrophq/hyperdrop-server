package provision

import (
	"strings"
	"testing"
)

func TestPublicHostNeedsNothingExtra(t *testing.T) {
	v := ClassifyAddress("203.0.113.9", "", false)
	if !v.OK {
		t.Fatalf("ClassifyAddress = %+v, want OK", v)
	}
	if v.PublicAddress != "203.0.113.9" {
		t.Fatalf("PublicAddress = %q, want the host itself", v.PublicAddress)
	}
}

// The NAS case: installed over the LAN, reachable at a public name. Refusing
// this would reject the exact setup the feature exists for.
func TestPrivateHostIsFineWithAPublicAddress(t *testing.T) {
	v := ClassifyAddress("192.168.1.50", "drop.example.com", false)
	if !v.OK {
		t.Fatalf("ClassifyAddress = %+v, want OK", v)
	}
	if v.PublicAddress != "drop.example.com" {
		t.Fatalf("PublicAddress = %q", v.PublicAddress)
	}
}

func TestPrivateHostAloneIsRefused(t *testing.T) {
	v := ClassifyAddress("192.168.1.50", "", false)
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

func TestAllowPrivateEscapeHatch(t *testing.T) {
	v := ClassifyAddress("127.0.0.1", "", true)
	if !v.OK {
		t.Fatalf("ClassifyAddress with allowPrivate = %+v, want OK", v)
	}
	if v.PublicAddress != "" {
		t.Fatalf("PublicAddress = %q, want empty — a private host has no public "+
			"identity, and pretending otherwise would ask ACME for an impossible cert",
			v.PublicAddress)
	}
}

// A hostname is not an IPv4 literal, so IsPublicIPv4 says false — but it is a
// perfectly good public address and must not be refused.
func TestHostnameCountsAsPublic(t *testing.T) {
	v := ClassifyAddress("drop.example.com", "", false)
	if !v.OK {
		t.Fatalf("ClassifyAddress = %+v, want OK for a hostname", v)
	}
	if v.PublicAddress != "drop.example.com" {
		t.Fatalf("PublicAddress = %q", v.PublicAddress)
	}
}

// An explicit public address wins even when the host is already public: the
// operator may be installing over one interface and serving on another.
func TestExplicitPublicAddressWins(t *testing.T) {
	v := ClassifyAddress("203.0.113.9", "drop.example.com", false)
	if !v.OK || v.PublicAddress != "drop.example.com" {
		t.Fatalf("ClassifyAddress = %+v", v)
	}
}

func TestPrivatePublicAddressIsRefused(t *testing.T) {
	// "10.0.0.5" as a PUBLIC address is a contradiction — catch it here rather
	// than after an ACME failure nobody can read.
	v := ClassifyAddress("192.168.1.50", "10.0.0.5", false)
	if v.OK || v.Code != "public-address-private" {
		t.Fatalf("ClassifyAddress = %+v, want public-address-private", v)
	}
}
