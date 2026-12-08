package saml

import (
	"context"
	"encoding/base64"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/samltest"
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

// Arbitrary bytes posted as the answer never panic Finish, never sign anyone
// in and are judged within 2 s. The seeds are answers the fake gave to other
// starts than the one judged, good and tampered, in every signing shape.
func FuzzFinish(f *testing.F) {
	fake := samltest.New(f)
	p := newProvider(f, fake, nil)
	judged := newStart()
	seed := func(form url.Values) { f.Add(decoded(f, form)) }
	for _, mode := range []string{"assertion", "response", "both"} {
		fake.Sign(mode)
		for _, tamper := range []string{"", "two-assertions", "comment-in-nameid", "doctype", "pi", "status-denied", "encrypted"} {
			fake.Tamper(tamper)
			seed(answer(f, p, fake, newStart()))
		}
	}
	fake.Sign("response")
	good := answer(f, p, fake, newStart())
	seed(fake.Wrap(f, good, "XSW1"))
	fake.Sign("assertion")
	good = answer(f, p, fake, newStart())
	seed(fake.Wrap(f, good, "XSW3"))
	seed(fake.Wrap(f, good, "XSW8"))
	f.Add([]byte{})
	f.Add([]byte("<samlp:Response/>"))
	f.Fuzz(func(t *testing.T, doc []byte) {
		start := time.Now()
		idn, res := p.Finish(context.Background(), judged, url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(doc)}})
		if res == login.ResultOK {
			t.Fatalf("signed in %+v", idn)
		}
		if res != login.ResultOtherTenant && idn != (login.Identity{}) {
			t.Fatalf("%v naming %+v", res, idn)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Fatalf("judged in %v", took)
		}
	})
}

// Arbitrary bytes never panic the pre-scan.
func FuzzPrescan(f *testing.F) {
	f.Add([]byte(`<?xml version="1.0"?><samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>`))
	f.Add([]byte(`<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>`))
	f.Add([]byte(`<x><!-- c --><?p i?><ds:DigestMethod xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Algorithm="sha1"/></x>`))
	f.Fuzz(func(t *testing.T, doc []byte) {
		prescan(doc)
	})
}
