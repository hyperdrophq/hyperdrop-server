package dnssetup

import "testing"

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
