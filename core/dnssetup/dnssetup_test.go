package dnssetup

import (
	"strings"
	"testing"
)

// The relative file host: the apex's file record is the bare label "files",
// never "files.@" ("@" is not a label).
func TestFileRelHost(t *testing.T) {
	cases := map[string]string{"@": "files", "share": "files.share", "files.share": "files.share"}
	for in, want := range cases {
		if got := FileRelHost(in); got != want {
			t.Errorf("FileRelHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFQDNs(t *testing.T) {
	links, file := FQDNs("example.com.", "share")
	if links != "share.example.com" || file != "files.share.example.com" {
		t.Fatalf("%q %q", links, file)
	}
	links, file = FQDNs("example.com.", "@")
	if links != "example.com" || file != "files.example.com" {
		t.Fatalf("apex: %q %q", links, file)
	}
}

func TestRecordsPlansBothOrigins(t *testing.T) {
	recs, err := Records("share.example.com", "203.0.113.9", 300)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("want 2 records, got %d", len(recs))
	}
	want := []Record{
		{Type: "A", Host: "share", Zone: "example.com", FQDN: "share.example.com", Value: "203.0.113.9", TTL: 300},
		{Type: "A", Host: "files.share", Zone: "example.com", FQDN: "files.share.example.com", Value: "203.0.113.9", TTL: 300},
	}
	for i, w := range want {
		if recs[i] != w {
			t.Fatalf("record %d = %+v, want %+v", i, recs[i], w)
		}
	}
}

func TestRecordsAtTheApex(t *testing.T) {
	recs, err := Records("example.com", "203.0.113.9", 60)
	if err != nil {
		t.Fatal(err)
	}
	// The links host at the apex is "@" (what registrar UIs expect); the file
	// origin is the bare label "files".
	if recs[0].Host != "@" || recs[0].FQDN != "example.com" {
		t.Fatalf("apex links record = %+v", recs[0])
	}
	if recs[1].Host != "files" || recs[1].FQDN != "files.example.com" || recs[1].TTL != 60 {
		t.Fatalf("apex file record = %+v", recs[1])
	}
}

func TestTargetOf(t *testing.T) {
	for _, c := range []struct {
		name   string
		in     Server
		ip     string
		behind bool
		refuse string
	}{
		{name: "a server with its own address", in: Server{IP: "203.0.113.7"}, ip: "203.0.113.7"},
		{name: "behind a router, the free name's address", in: Server{NAT: "layered", FreeNameIP: "198.51.100.4", Observed: "198.51.100.9"}, ip: "198.51.100.4", behind: true},
		{name: "behind a router, the observed address", in: Server{BehindRouter: true, Observed: "198.51.100.9"}, ip: "198.51.100.9", behind: true},
		{name: "a typed address wins", in: Server{BehindRouter: true, Observed: "198.51.100.9", Override: "198.51.100.20"}, ip: "198.51.100.20", behind: true},
		{name: "a typed address past the shared-address verdict", in: Server{NAT: "cgnat", Override: "198.51.100.20"}, ip: "198.51.100.20", behind: true},
		{name: "started without HTTPS", in: Server{}, refuse: "without HTTPS"},
		{name: "a shared address", in: Server{NAT: "cgnat", FreeNameIP: "198.51.100.4"}, refuse: "carrier-grade NAT"},
		{name: "behind a router, address unknown", in: Server{NAT: "unknown"}, refuse: "has not learned"},
		{name: "a private typed address", in: Server{BehindRouter: true, Override: "192.168.1.1"}, refuse: "not a public IPv4"},
		{name: "a typed address on a server with its own", in: Server{IP: "203.0.113.7", Override: "198.51.100.20"}, refuse: "only for a server behind a router"},
	} {
		got, err := TargetOf(c.in)
		if c.refuse != "" {
			if err == nil || !strings.Contains(err.Error(), c.refuse) {
				t.Errorf("%s: err = %v, want %q", c.name, err, c.refuse)
			}
			continue
		}
		if err != nil || got.IP != c.ip || got.BehindRouter != c.behind {
			t.Errorf("%s: got %+v, %v", c.name, got, err)
		}
	}
}
