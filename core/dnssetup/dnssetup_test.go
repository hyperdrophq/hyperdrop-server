package dnssetup

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"hyperdrop/core/dnsprov"
)

// The relative file host: the apex's file record is "file", NOT "file.@".
// fileHost(host) in domaincmd used api.ShareHost on a RELATIVE label, so an
// apex domain got a literal "file.@" record.
func TestFileRelHost(t *testing.T) {
	cases := map[string]string{"@": "file", "drop": "file.drop", "file.drop": "file.drop"}
	for in, want := range cases {
		if got := FileRelHost(in); got != want {
			t.Errorf("FileRelHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFQDNs(t *testing.T) {
	links, file := FQDNs("example.com.", "drop")
	if links != "drop.example.com" || file != "file.drop.example.com" {
		t.Fatalf("%q %q", links, file)
	}
	links, file = FQDNs("example.com.", "@")
	if links != "example.com" || file != "file.example.com" {
		t.Fatalf("apex: %q %q", links, file)
	}
}

type recordingProvider struct{ sets [][2]string }

func (r *recordingProvider) ID() string { return "fake" }
func (r *recordingProvider) SetA(ctx context.Context, zone, host string, ip netip.Addr, ttl time.Duration) error {
	r.sets = append(r.sets, [2]string{zone, host})
	return nil
}

func TestEnsureRecordsSetsBothNames(t *testing.T) {
	p := &recordingProvider{}
	ip := netip.MustParseAddr("203.0.113.9")
	if err := EnsureRecords(context.Background(), p, "example.com.", "drop", ip, 0); err != nil {
		t.Fatal(err)
	}
	want := [][2]string{{"example.com.", "drop"}, {"example.com.", "file.drop"}}
	if len(p.sets) != 2 || p.sets[0] != want[0] || p.sets[1] != want[1] {
		t.Fatalf("sets %v", p.sets)
	}
}

var _ dnsprov.Provider = (*recordingProvider)(nil)
