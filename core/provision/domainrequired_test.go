package provision

import "testing"

// A custom domain is required. Uploaded bytes are served from
// files.<domain>, a separate origin, which is what keeps an uploaded .html
// off the origin holding the listings and the password form — an IP address
// cannot be split that way. It is also what makes links survive a move.

func TestSetupNeedsADomain(t *testing.T) {
	v := ClassifyAddress("203.0.113.9", "", "", false)
	if v.OK {
		t.Fatalf("ClassifyAddress with no domain = %+v, want a refusal", v)
	}
	if v.Code != "no-domain" {
		t.Errorf("Code = %q, want no-domain", v.Code)
	}
}

func TestDomainMustBeANameNotAnAddress(t *testing.T) {
	for _, bad := range []string{"203.0.113.9", "192.168.1.50", "localhost", "not a domain"} {
		v := ClassifyAddress("203.0.113.9", "", bad, false)
		if v.OK {
			t.Errorf("ClassifyAddress(domain=%q) = %+v, want a refusal", bad, v)
		}
	}
}

func TestPublicIPComesFromTheSSHHostByDefault(t *testing.T) {
	v := ClassifyAddress("203.0.113.9", "", "share.example.com", false)
	if !v.OK {
		t.Fatalf("ClassifyAddress = %+v, want OK", v)
	}
	if v.PublicAddress != "203.0.113.9" {
		t.Errorf("PublicAddress = %q, want the SSH host", v.PublicAddress)
	}
	if v.Domain != "share.example.com" {
		t.Errorf("Domain = %q", v.Domain)
	}
}

// The NAS case: installed over a LAN address, reachable from outside at a
// public IP that the domain resolves to.
func TestPrivateSSHHostNeedsAnExplicitPublicIP(t *testing.T) {
	v := ClassifyAddress("192.168.1.50", "", "share.example.com", false)
	if v.OK {
		t.Fatalf("private SSH host with no public IP = %+v, want a refusal", v)
	}
	ok := ClassifyAddress("192.168.1.50", "203.0.113.9", "share.example.com", false)
	if !ok.OK || ok.PublicAddress != "203.0.113.9" {
		t.Fatalf("ClassifyAddress = %+v, want OK on the given public IP", ok)
	}
}

// A public address that is itself private cannot be what the outside world
// uses, whatever the domain says.
func TestPublicAddressMustBePublic(t *testing.T) {
	v := ClassifyAddress("192.168.1.50", "10.0.0.5", "share.example.com", false)
	if v.OK || v.Code != "public-address-private" {
		t.Fatalf("ClassifyAddress = %+v, want public-address-private", v)
	}
}

// The development escape hatch: no domain, no public identity, plain HTTP,
// one origin.
func TestAllowPrivateWaivesTheDomain(t *testing.T) {
	v := ClassifyAddress("127.0.0.1", "", "", true)
	if !v.OK {
		t.Fatalf("allowPrivate = %+v, want OK", v)
	}
	if v.Domain != "" || v.PublicAddress != "" {
		t.Errorf("escape hatch should have no public identity: %+v", v)
	}
	if !v.AllowPrivate {
		t.Error("AllowPrivate not reported, so the server would still demand a domain")
	}
}
