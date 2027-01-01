package update

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"testing"

	"hyperdrop/core/pqsig"
	"hyperdrop/core/serversig"
)

// An update is held to the ML-DSA signature published beside its archive; a
// refusal leaves the disk as it was.
func TestApplyChecksTheMLDSASignature(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	saved := TrustedKeysMLDSA
	TrustedKeysMLDSA = []string{pqsig.PublicKey(key)}
	t.Cleanup(func() { TrustedKeysMLDSA = saved })
	const name = "setup-0.4.0-11.zip"
	data := archive(t, "new program")
	sign := func(build int) []byte {
		st, err := serversig.ManagementStatement(name, build, data)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := pqsig.Sign(key, pqsig.ManagementArchive, []byte(st))
		if err != nil {
			t.Fatal(err)
		}
		return pqsig.File(raw)
	}
	for _, c := range []struct {
		name, code string
		file       []byte
	}{
		{"missing", "", nil},
		{"good", "", sign(11)},
		{"another build's", "bad-signature", sign(12)},
		{"an HTML page", "bad-signature", []byte("<!doctype html>\n")},
		{"a huge page", "bad-signature", bytes.Repeat([]byte("x"), 100<<10)},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			p := f.publish(name, 11, data)
			if c.file != nil {
				f.files[name+pqsig.Suffix] = c.file
			}
			before := f.listing()
			err := Apply(context.Background(), f.srv.Client(), p, f.exe, nil)
			if codeOf(err) != c.code || (err == nil) != (c.code == "") {
				t.Fatalf("%v, want code %q", err, c.code)
			}
			if c.code != "" && !mapsEqual(before, f.listing()) {
				t.Fatal("a refused update changed the disk")
			}
		})
	}
}
