package dnsprov

import "testing"

func TestSplitZone(t *testing.T) {
	cases := []struct {
		fqdn, override, zone, host string
	}{
		{"drop.example.com", "", "example.com.", "drop"},
		{"example.com", "", "example.com.", "@"},
		{"Drop.Example.COM.", "", "example.com.", "drop"},
		{"a.b.example.co.uk", "", "example.co.uk.", "a.b"},
		{"x.dev.example.com", "dev.example.com", "dev.example.com.", "x"},
		{"dev.example.com", "dev.example.com", "dev.example.com.", "@"},
		{"bücher.example.com", "", "example.com.", "xn--bcher-kva"},
	}
	for _, c := range cases {
		zone, host, err := SplitZone(c.fqdn, c.override)
		if err != nil {
			t.Errorf("SplitZone(%q,%q): %v", c.fqdn, c.override, err)
			continue
		}
		if zone != c.zone || host != c.host {
			t.Errorf("SplitZone(%q,%q) = (%q,%q), want (%q,%q)",
				c.fqdn, c.override, zone, host, c.zone, c.host)
		}
	}
}

func TestSplitZoneErrors(t *testing.T) {
	bad := []struct{ fqdn, override string }{
		{"com", ""},                       // public suffix only
		{"", ""},                          //
		{"drop.example.com", "other.net"}, // override not a suffix
		{"xe.example.com", "e.example.com"} /* suffix but not a label boundary */}
	for _, c := range bad {
		if _, _, err := SplitZone(c.fqdn, c.override); err == nil {
			t.Errorf("SplitZone(%q,%q): want error", c.fqdn, c.override)
		}
	}
}

// JoinZone must undo SplitZone for every shape the adapters see, including
// Vultr's empty-string apex.
func TestJoinZoneInvertsSplitZone(t *testing.T) {
	for _, fqdn := range []string{"example.com", "drop.example.com", "a.b.example.co.uk"} {
		zone, host, err := SplitZone(fqdn, "")
		if err != nil {
			t.Fatalf("SplitZone(%q): %v", fqdn, err)
		}
		if got := JoinZone(zone, host); got != fqdn {
			t.Errorf("JoinZone(SplitZone(%q)) = %q", fqdn, got)
		}
	}
	if got := JoinZone("example.com.", ""); got != "example.com" {
		t.Errorf("empty host (Vultr's apex) = %q", got)
	}
}
