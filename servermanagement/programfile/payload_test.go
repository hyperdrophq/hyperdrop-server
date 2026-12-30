package programfile

import (
	"bytes"
	"strings"
	"testing"

	"hyperdrop/servermanagement/programfile/fixture"
)

// A package is read to its end, and its compressed payload can unpack to any
// size. Past maxPayload the reader stops and says so, for the program and for
// the list of files alike.
func TestAPackageThatUnpacksPastTheBoundIsRefused(t *testing.T) {
	was := maxPayload
	maxPayload = 64 << 10
	t.Cleanup(func() { maxPayload = was })
	filler := fixture.File{Path: "./usr/share/doc/filler", Body: bytes.Repeat([]byte{0}, 256<<10)}
	program := fixture.File{Path: "./usr/bin/" + Name, Body: []byte("program")}
	for name, archive := range map[string][]byte{
		"big.deb": fixture.DebOf(program, filler),
		"big.rpm": fixture.RPMOf(program, filler),
	} {
		if len(archive) > 16<<10 {
			t.Fatalf("%s is %d bytes: the fixture no longer compresses", name, len(archive))
		}
		if _, err := Extract(name, archive); err == nil || !strings.Contains(err.Error(), "unpacks to over") {
			t.Errorf("%s: Extract answered %v", name, err)
		}
		if _, err := Files(name, archive); err == nil || !strings.Contains(err.Error(), "unpacks to over") {
			t.Errorf("%s: Files answered %v", name, err)
		}
	}
	small := fixture.DebOf(program, fixture.File{Path: "./usr/share/doc/readme", Body: []byte("r")})
	if got, err := Extract("small.deb", small); err != nil || string(got) != "program" {
		t.Errorf("a package within the bound: %q, %v", got, err)
	}
}
