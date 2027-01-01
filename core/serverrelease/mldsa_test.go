package serverrelease

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"testing"

	"hyperdrop/core/pqsig"
	"hyperdrop/core/serversig"
)

// What a download makes of each answer the ML-DSA signature's address can
// give: a missing one is accepted, and anything that came is held to the
// statement.
func TestBinaryChecksTheMLDSASignature(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	name := Name("1.0.1", "amd64")
	sign := func(statement []byte) []byte {
		raw, err := pqsig.Sign(key, pqsig.ServerBinary, statement)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	s, src := publish(t, newKey(t), "1.0.1")
	src.KeysMLDSA = []string{pqsig.PublicKey(key)}
	statement := serversig.SignedStatement(s.files[name+".sig"])
	good := sign(statement)
	r, err := src.Release(context.Background(), "1.0.1")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		file []byte
		want []byte
		err  error
	}{
		{"missing", nil, nil, nil},
		{"good", pqsig.File(good), good, nil},
		{"another release's", pqsig.File(sign(bytes.Replace(statement, []byte("1.0.1"), []byte("1.0.0"), 1))), nil, pqsig.ErrUntrusted},
		{"an HTML page", []byte("<!doctype html>\n"), nil, pqsig.ErrMalformed},
		{"a huge page", bytes.Repeat([]byte("x"), 100<<10), nil, pqsig.ErrMalformed},
	} {
		delete(s.files, name+pqsig.Suffix)
		if c.file != nil {
			s.files[name+pqsig.Suffix] = c.file
		}
		z, sigs, err := src.Binary(context.Background(), r, "amd64")
		if !errors.Is(err, c.err) || (err == nil) != (z != nil) || !bytes.Equal(sigs.MLDSA, c.want) {
			t.Errorf("%s: %d bytes, %v; want error %v", c.name, len(sigs.MLDSA), err, c.err)
		}
	}
}
