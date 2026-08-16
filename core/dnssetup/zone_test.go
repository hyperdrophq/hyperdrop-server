package dnssetup

import "testing"

func TestSplitZone(t *testing.T) {
	cases := []struct {
		fqdn, zone, host string
	}{
		{"drop.example.com", "example.com.", "drop"},
		{"example.com", "example.com.", "@"},
		{"Drop.Example.COM.", "example.com.", "drop"},
		{"a.b.example.co.uk", "example.co.uk.", "a.b"},
		{"bücher.example.com", "example.com.", "xn--bcher-kva"},
	}
	for _, c := range cases {
		zone, host, err := SplitZone(c.fqdn)
		if err != nil {
			t.Errorf("SplitZone(%q): %v", c.fqdn, err)
			continue
		}
		if zone != c.zone || host != c.host {
			t.Errorf("SplitZone(%q) = (%q,%q), want (%q,%q)",
				c.fqdn, zone, host, c.zone, c.host)
		}
	}
}

func TestSplitZoneErrors(t *testing.T) {
	bad := []string{
		"com", // public suffix only
		"",
	}
	for _, fqdn := range bad {
		if _, _, err := SplitZone(fqdn); err == nil {
			t.Errorf("SplitZone(%q): want error", fqdn)
		}
	}
}
