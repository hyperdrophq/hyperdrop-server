package serversig

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestMLDSAKeyPath(t *testing.T) {
	for in, want := range map[string]string{
		"/r/server-update-ed25519.key": "/r/server-update-mldsa65.key",
		"/tmp/throwaway.pem":           "/tmp/throwaway.pem.mldsa65",
	} {
		if got := MLDSAKeyPath(in); got != want {
			t.Errorf("MLDSAKeyPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLoadMLDSASibling(t *testing.T) {
	ed := filepath.Join(t.TempDir(), "x-ed25519.key")
	if _, err := LoadMLDSASibling(ed); !errors.Is(err, ErrNoMLDSAKey) {
		t.Fatalf("no file: %v, want ErrNoMLDSAKey", err)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := MarshalMLDSAKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(MLDSAKeyPath(ed), pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadMLDSASibling(ed)
	if err != nil || !got.Equal(key) {
		t.Fatalf("the key did not come back: %v", err)
	}
}

func TestParseMLDSAKeyRefusesOtherKeys(t *testing.T) {
	_, ed, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	edPEM, err := MarshalKey(ed)
	if err != nil {
		t.Fatal(err)
	}
	small, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	smallPEM, err := MarshalMLDSAKey(small)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"Ed25519": edPEM, "ML-DSA-44": smallPEM, "nothing": nil, "text": []byte("key")} {
		if _, err := ParseMLDSAKey(data); err == nil || errors.Is(err, ErrNoMLDSAKey) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
}
