package certpair

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"testing"
)

func TestTheLeafKeyIsECDSAP384(t *testing.T) {
	key, err := LeafKeyGenerator().GenerateKey()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("leaf key is %T, want *ecdsa.PrivateKey", key)
	}
	if ec.Curve != elliptic.P384() {
		t.Fatalf("leaf key curve is %s, want P-384", ec.Curve.Params().Name)
	}
}

// The pair issuer re-signs a widened CSR with the recorded key, so the
// production key type must survive that round trip and sign with SHA-384.
func TestAPairCSRIsWidenedWithTheLeafKeyType(t *testing.T) {
	rec := NewKeyRecorder(LeafKeyGenerator())
	generated, err := rec.GenerateKey()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	key := generated.(crypto.Signer)
	inner := &recordingIssuer{}
	iss := NewPairIssuer(inner, &recordingIssuer{}, rec, filesOrigin)

	csr := signedCSR(t, key, []string{"alice.hyperdrop.link"}, nil)
	if _, err := iss.Issue(context.Background(), csr); err != nil {
		t.Fatalf("issue: %v", err)
	}
	if len(inner.got.DNSNames) != 2 {
		t.Fatalf("delegated CSR carries %v, want both origins", inner.got.DNSNames)
	}
	if err := inner.got.CheckSignature(); err != nil {
		t.Fatalf("widened CSR does not verify: %v", err)
	}
	if inner.got.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Fatalf("widened CSR signed with %v, want ECDSA-SHA384", inner.got.SignatureAlgorithm)
	}
	if !inner.got.PublicKey.(*ecdsa.PublicKey).Equal(key.Public()) {
		t.Fatal("widened CSR is bound to a different key")
	}
}
