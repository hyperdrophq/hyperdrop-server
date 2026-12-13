package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"slices"
	"testing"

	"hyperdrop/core/serversig"
)

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestVerifyAcceptsWhatTheSignerWrites(t *testing.T) {
	k := newKey(t)
	archive := []byte("a Server Management archive")
	sig, err := serversig.SignManagement(k, "a.zip", 10, archive)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify([]string{serversig.PublicKey(k)}, sig, archive, "a.zip", 10); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestVerifyRefuses(t *testing.T) {
	k, other := newKey(t), newKey(t)
	archive := []byte("a Server Management archive")
	sig, _ := serversig.SignManagement(k, "a.zip", 10, archive)
	flipped := append([]byte(nil), archive...)
	flipped[3] ^= 1
	trusted := []string{serversig.PublicKey(k)}
	cases := map[string]struct {
		keys    []string
		sig     []byte
		archive []byte
		name    string
		build   int
	}{
		"a flipped archive byte": {trusted, sig, flipped, "a.zip", 10},
		"another name":           {trusted, sig, archive, "b.zip", 10},
		"another build":          {trusted, sig, archive, "a.zip", 9},
		"a key not trusted":      {[]string{serversig.PublicKey(other)}, sig, archive, "a.zip", 10},
		"no trusted keys":        {nil, sig, archive, "a.zip", 10},
		"no signature":           {trusted, nil, archive, "a.zip", 10},
		"garbage":                {trusted, []byte("not base64!\n"), archive, "a.zip", 10},
		"a short signature":      {trusted, []byte("AAAA\n"), archive, "a.zip", 10},
		"a malformed name":       {trusted, sig, archive, "../a.zip", 10},
	}
	for label, c := range cases {
		err := Verify(c.keys, c.sig, c.archive, c.name, c.build)
		if !errors.Is(err, ErrSignature) {
			t.Errorf("%s: err = %v, want ErrSignature", label, err)
		}
	}
}

// The core signer's test vector (serversig.TestTheManagementVectorIsStable)
// verifies here, so the two modules read one format.
func TestTheCoreManagementVectorVerifies(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = 7
	}
	pub := serversig.PublicKey(ed25519.NewKeyFromSeed(seed))
	archive := []byte("hyperdrop server management test archive\n")
	sig := []byte("kjRcz8jpzpGqX8kG9vF79Xda7MyP6u6VjEUp/8sGR1FxqZWjsRrqR9Z28rfIov9m5v/nVE53kzOy8lnLVON0Bg==\n")
	if err := Verify([]string{pub}, sig, archive, "HyperDropServerManagement-1.0.0-1-linux-amd64.tar.gz", 1); err != nil {
		t.Fatalf("the core vector does not verify: %v", err)
	}
}

func TestTrustedKeysAreEd25519PublicKeys(t *testing.T) {
	if len(TrustedKeys) == 0 {
		t.Fatal("no Server Management release key is trusted")
	}
	for _, k := range TrustedKeys {
		pub, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			t.Fatalf("%q is not a base64 Ed25519 public key", k)
		}
		if slices.Contains(serversig.TrustedKeys, k) {
			t.Fatalf("%q is the server release key; Server Management archives have their own", k)
		}
	}
}
