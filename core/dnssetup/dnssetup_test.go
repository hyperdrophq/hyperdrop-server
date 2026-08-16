package dnssetup

import "testing"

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

func TestRecordsPlansBothOrigins(t *testing.T) {
	recs, err := Records("drop.example.com", "203.0.113.9", 300)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("want 2 records, got %d", len(recs))
	}
	want := []Record{
		{Type: "A", Host: "drop", Zone: "example.com", FQDN: "drop.example.com", Value: "203.0.113.9", TTL: 300},
		{Type: "A", Host: "file.drop", Zone: "example.com", FQDN: "file.drop.example.com", Value: "203.0.113.9", TTL: 300},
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
	// origin is the bare label "file".
	if recs[0].Host != "@" || recs[0].FQDN != "example.com" {
		t.Fatalf("apex links record = %+v", recs[0])
	}
	if recs[1].Host != "file" || recs[1].FQDN != "file.example.com" || recs[1].TTL != 60 {
		t.Fatalf("apex file record = %+v", recs[1])
	}
}
