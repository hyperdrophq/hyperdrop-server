package saml

import (
	"os"
	"path/filepath"
	"testing"
)

// Arbitrary bytes never panic the parser, and a document it takes always
// answers an entity id, a sign-in address and at least one certificate.
func FuzzParseMetadata(f *testing.F) {
	entries, err := os.ReadDir(filepath.Join("testdata", "metadata"))
	if err != nil {
		f.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join("testdata", "metadata", e.Name()))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add(SPMetadata("https://h.example/login/abc/metadata", "https://h.example/login/abc/acs"))
	f.Add([]byte("\ufeff<EntitiesDescriptor/>"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		idp, err := ParseMetadata(raw)
		if err != nil {
			return
		}
		if idp.EntityID == "" || idp.SSOURL == "" || len(idp.Certificates) == 0 || len(idp.Certificates) > MaxCertificates {
			t.Fatalf("taken with entity id %q, sign-in address %q and %d certificates", idp.EntityID, idp.SSOURL, len(idp.Certificates))
		}
		if len(idp.EntityID) > EntityIDMax {
			t.Fatalf("taken with an entity id of %d bytes", len(idp.EntityID))
		}
	})
}
