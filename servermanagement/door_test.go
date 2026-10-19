package servermanagement

import "testing"

func TestParseDoor(t *testing.T) {
	d, err := ParseDoor("hyperdrop-server-management://recover?host=203.0.113.9&account=ops")
	if err != nil || d.Flow != "recover" || d.Launch["host"] != "203.0.113.9" || d.Launch["account"] != "ops" {
		t.Fatalf("%+v %v", d, err)
	}
	for _, raw := range []string{"hyperdrop-server-management://setup", "hyperdrop-server-management://synology", "hyperdrop-server-management://remove?host=h"} {
		if _, err := ParseDoor(raw); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
	for _, raw := range []string{"", "hyperdrop://join?code=x", "hyperdrop-server-management://add", "hyperdrop-server-management://", "not a url"} {
		if _, err := ParseDoor(raw); err == nil {
			t.Errorf("%q must be refused", raw)
		}
	}
	// Windows' shell hands the registered program the URL with a slash
	// before the query; the door is the same.
	d, err = ParseDoor("hyperdrop-server-management://remove/?host=203.0.113.9")
	if err != nil || d.Flow != "remove" || d.Launch["host"] != "203.0.113.9" {
		t.Fatalf("Windows' spelling: %+v %v", d, err)
	}
	d, err = ParseDoor("hyperdrop-server-management://recover/?host=h&account=a%2Bb")
	if err != nil || d.Flow != "recover" || d.Launch["host"] != "h" || d.Launch["account"] != "a+b" {
		t.Fatalf("Windows' spelling: %+v %v", d, err)
	}
	d, _ = ParseDoor("hyperdrop-server-management://setup?host=x&junk=y")
	if _, ok := d.Launch["junk"]; ok {
		t.Fatal("unknown query keys are dropped")
	}
}

func TestParseJobDoor(t *testing.T) {
	d, err := ParseDoor("hyperdrop-server-management://job/0123456789abcdef")
	if err != nil || d.Flow != "job" || d.Launch["id"] != "0123456789abcdef" {
		t.Fatalf("%+v %v", d, err)
	}
	for _, raw := range []string{
		"hyperdrop-server-management://job/0123456789ABCDEF",  // uppercase
		"hyperdrop-server-management://job/0123456789abcde",   // 15 chars
		"hyperdrop-server-management://job/0123456789abcdef0", // 17 chars
		"hyperdrop-server-management://job/0123456789abcdeg",  // not hex
		"hyperdrop-server-management://job/0123456789abcdef/extra",
		"hyperdrop-server-management://job",
		"hyperdrop-server-management://job/",
		"hyperdrop-server-management://job?id=0123456789abcdef",
	} {
		if _, err := ParseDoor(raw); err == nil {
			t.Errorf("%q must be refused", raw)
		}
	}
}
