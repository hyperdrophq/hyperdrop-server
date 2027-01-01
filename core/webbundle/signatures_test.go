package webbundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"hyperdrop/core/pqsig"
)

func TestCheckHoldsBothSignatures(t *testing.T) {
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize))
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	keys := Keys{Ed25519: []string{base64.StdEncoding.EncodeToString(ed.Public().(ed25519.PublicKey))}, MLDSA: []string{pqsig.PublicKey(pq)}}
	archive := []byte("archive")
	sign := func(build int) Signatures {
		file, err := Sign(ed, "1.20.0", build, "1.20.0", archive)
		if err != nil {
			t.Fatal(err)
		}
		st, err := statementFor("1.20.0", build, "1.20.0", archive)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := pqsig.Sign(pq, pqsig.WebBundle, []byte(st))
		if err != nil {
			t.Fatal(err)
		}
		return Signatures{File: file, MLDSA: raw}
	}
	good, other := sign(3), sign(4)
	for _, c := range []struct {
		name    string
		sigs    Signatures
		present bool
		want    error
	}{
		{"both", good, true, nil},
		{"no ML-DSA one", Signatures{File: good.File}, false, nil},
		{"an ML-DSA one of another build", Signatures{File: good.File, MLDSA: other.MLDSA}, true, pqsig.ErrUntrusted},
		{"a good ML-DSA one alone", Signatures{File: other.File, MLDSA: good.MLDSA}, false, ErrUntrusted},
	} {
		present, err := Check(keys, c.sigs, "1.20.0", 3, "1.20.0", archive)
		if present != c.present || !errors.Is(err, c.want) {
			t.Errorf("%s: %v, %v; want %v, %v", c.name, present, err, c.present, c.want)
		}
	}

	pin := Pin{Version: "1.20.0", Build: 3, Contract: "1.20.0", Signature: string(good.File), SignatureMLDSA: string(pqsig.File(good.MLDSA))}
	got, err := pin.Signatures()
	if err != nil || !bytes.Equal(got.File, good.File) || !bytes.Equal(got.MLDSA, good.MLDSA) {
		t.Errorf("the pin's signatures: %v", err)
	}
	pin.SignatureMLDSA = "bad"
	if _, err := pin.Signatures(); !errors.Is(err, pqsig.ErrMalformed) {
		t.Errorf("a malformed pin: %v", err)
	}
	pin.SignatureMLDSA = ""
	if b, err := json.Marshal(pin); err != nil || strings.Contains(string(b), "signatureMldsa") {
		t.Errorf("a pin without one: %s, %v", b, err)
	}
}
