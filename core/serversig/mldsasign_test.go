package serversig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"hyperdrop/core/pqsig"
)

// keyPair writes an Ed25519 key, and its ML-DSA key when asked, and answers
// the Ed25519 key's path and both public halves.
func keyPair(t *testing.T, withMLDSA bool) (path string, ed ed25519.PrivateKey, edPub, pqPub string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "k-ed25519.key")
	_, ed, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if withMLDSA {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		pemBytes, err := MarshalMLDSAKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(MLDSAKeyPath(path), pemBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		pqPub = pqsig.PublicKey(key)
	}
	return path, ed, PublicKey(ed), pqPub
}

func TestSignMLDSA(t *testing.T) {
	st := []byte("a statement\n")
	path, ed, edPub, _ := keyPair(t, false)
	if raw, err := SignMLDSA(path, ed, nil, nil, pqsig.Extension, st); raw != nil || err != nil {
		t.Errorf("a throwaway key alone: %d bytes, %v; want nothing and no error", len(raw), err)
	}
	if _, err := SignMLDSA(path, ed, []string{edPub}, nil, pqsig.Extension, st); !errors.Is(err, ErrNoMLDSAKey) {
		t.Errorf("a release key alone: %v, want ErrNoMLDSAKey", err)
	}
	path, ed, edPub, pqPub := keyPair(t, true)
	if _, err := SignMLDSA(path, ed, []string{edPub}, []string{"another"}, pqsig.Extension, st); err == nil {
		t.Error("a release key signed with an ML-DSA key that is not a release key")
	}
	if _, err := SignMLDSA(path, ed, []string{"everyday", edPub}, []string{pqPub, "spare"}, pqsig.Extension, st); err == nil {
		t.Fatal("halves of two pairs signed together")
	}
	raw, err := SignMLDSA(path, ed, []string{edPub}, []string{pqPub}, pqsig.Extension, st)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pqsig.Check(pqsig.Required, []string{pqPub}, pqsig.Extension, st, raw); err != nil {
		t.Error(err)
	}
}

func TestWriteAndReadMLDSA(t *testing.T) {
	artifact := filepath.Join(t.TempDir(), "a.zip")
	if raw, err := ReadMLDSA(artifact); raw != nil || err != nil {
		t.Errorf("no file: %d bytes, %v", len(raw), err)
	}
	want := bytes.Repeat([]byte{9}, pqsig.SignatureSize)
	if err := WriteMLDSA(artifact, want); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadMLDSA(artifact); err != nil || !bytes.Equal(got, want) {
		t.Errorf("read back: %v", err)
	}
	if err := WriteMLDSA(artifact, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(artifact + pqsig.Suffix); !errors.Is(err, os.ErrNotExist) {
		t.Error("the earlier signature stayed beside an artifact signed without one")
	}
	for _, size := range []int{10, pqsig.MaxFile + 1} {
		if err := os.WriteFile(artifact+pqsig.Suffix, bytes.Repeat([]byte{'A'}, size), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadMLDSA(artifact); !errors.Is(err, pqsig.ErrMalformed) {
			t.Errorf("a %d byte file: %v, want ErrMalformed", size, err)
		}
	}
}
