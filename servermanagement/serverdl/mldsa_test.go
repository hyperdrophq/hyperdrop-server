package serverdl

import (
	"context"
	"crypto/mldsa"
	"errors"
	"net/http/httptest"
	"testing"

	"hyperdrop/core/pqsig"
	"hyperdrop/core/serversig"
)

func TestBinaryChecksTheMLDSASignature(t *testing.T) {
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	k := key(t)
	s, _ := release(t, k, "4.2.0", 9)
	srv := httptest.NewServer(s)
	defer srv.Close()
	src := source(srv, k, 9)
	src.KeysMLDSA = []string{pqsig.PublicKey(pq)}
	r, err := src.Latest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	name := "hyperdrop-server-4.2.0-linux-amd64.gz"
	statement := serversig.SignedStatement(s.files[name+".sig"])
	for _, c := range []struct {
		ctx  pqsig.Context
		want error
	}{{pqsig.ServerBinary, nil}, {pqsig.WebBundle, pqsig.ErrUntrusted}} {
		raw, err := pqsig.Sign(pq, c.ctx, statement)
		if err != nil {
			t.Fatal(err)
		}
		s.files[name+pqsig.Suffix] = pqsig.File(raw)
		if _, err := src.Binary(context.Background(), r, "amd64"); !errors.Is(err, c.want) {
			t.Errorf("signed for %s: %v, want %v", c.ctx, err, c.want)
		}
	}
}
