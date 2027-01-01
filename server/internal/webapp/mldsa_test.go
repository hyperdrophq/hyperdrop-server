package webapp

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"hyperdrop/core/pqsig"
	"hyperdrop/core/webbundle"
)

// signMLDSA is the raw ML-DSA signature of a bundle, over the statement the
// package comment of core/webbundle gives.
func signMLDSA(t *testing.T, key *mldsa.PrivateKey, version string, build int, contract string, archive []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(archive)
	raw, err := pqsig.Sign(key, pqsig.WebBundle, fmt.Appendf(nil, "%s\n%s\n%d\n%s\n%s\n%d\n",
		webbundle.Header, version, build, contract, hex.EncodeToString(sum[:]), len(archive)))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// What the fetcher makes of each answer the ML-DSA signature's address gives.
func TestFetcherChecksTheMLDSASignature(t *testing.T) {
	s := newSigner(t)
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	r, archive, sig := release(t, s, "1.0.1", 2, testContract, map[string]string{"index.html": "picked"})
	r.URL, r.Sig = "sub/"+r.URL, "sub/"+r.Sig
	for _, c := range []struct {
		name string
		file []byte
		want error
	}{
		{"missing", nil, nil},
		{"good", pqsig.File(signMLDSA(t, key, "1.0.1", 2, testContract, archive)), nil},
		{"another build's", pqsig.File(signMLDSA(t, key, "1.0.1", 1, testContract, archive)), pqsig.ErrUntrusted},
		{"an HTML page", []byte("<!doctype html>\n"), pqsig.ErrMalformed},
		{"a huge page", bytes.Repeat([]byte("x"), 100<<10), pqsig.ErrMalformed},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string][]byte{r.URL: archive, r.Sig: sig}
			if c.file != nil {
				files[r.URL+pqsig.Suffix] = c.file
			}
			site := newReleaseSite(t, []webbundle.Release{r}, files)
			st, err := Open(t.TempDir(), webbundle.Keys{Ed25519: []string{s.pub}, MLDSA: []string{pqsig.PublicKey(key)}}, testContract)
			if err != nil {
				t.Fatal(err)
			}
			err = automaticFetcher(st, site.base(), nil).Run(context.Background())
			if !errors.Is(err, c.want) {
				t.Fatalf("%v, want %v", err, c.want)
			}
			if _, ok := st.Current(); ok != (c.want == nil) {
				t.Fatalf("installed: %v", ok)
			}
		})
	}
}

// The bundled client is held to the ML-DSA signature its pin carries.
func TestBundledClientChecksTheMLDSASignature(t *testing.T) {
	s := newSigner(t)
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	r, archive, sig := release(t, s, "1.2.1", 2, testContract, map[string]string{"index.html": "included"})
	pin := webbundle.Pin{Version: r.Version, Build: r.Build, Contract: r.Contract, Signature: string(sig)}
	for _, c := range []struct {
		build int
		want  error
	}{{2, nil}, {3, pqsig.ErrUntrusted}} {
		pin.SignatureMLDSA = string(pqsig.File(signMLDSA(t, key, "1.2.1", c.build, testContract, archive)))
		st, err := Open(t.TempDir(), webbundle.Keys{Ed25519: []string{s.pub}, MLDSA: []string{pqsig.PublicKey(key)}}, testContract)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.loadBundled(pin, archive); !errors.Is(err, c.want) {
			t.Errorf("signed as build %d: %v, want %v", c.build, err, c.want)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
