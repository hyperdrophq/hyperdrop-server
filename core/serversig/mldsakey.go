package serversig

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Every release key is a pair: the Ed25519 key each product's package loads,
// and the ML-DSA-65 key (core/pqsig) in the file beside it, named by
// MLDSAKeyPath. A key path in the environment names the Ed25519 file, and
// the other is found from it.

// ErrNoMLDSAKey reports that no ML-DSA key is beside an Ed25519 key.
var ErrNoMLDSAKey = errors.New("no ML-DSA signing key beside the Ed25519 one")

// MLDSAKeyPath is where the ML-DSA key of the Ed25519 key at ed25519Path is:
// <name>-ed25519.key has <name>-mldsa65.key beside it, and any other name
// gets .mldsa65 appended.
func MLDSAKeyPath(ed25519Path string) string {
	if name, ok := strings.CutSuffix(ed25519Path, "-ed25519.key"); ok {
		return name + "-mldsa65.key"
	}
	return ed25519Path + ".mldsa65"
}

// LoadMLDSASibling reads the ML-DSA key beside the Ed25519 key at
// ed25519Path; ErrNoMLDSAKey when there is none.
func LoadMLDSASibling(ed25519Path string) (*mldsa.PrivateKey, error) {
	path := MLDSAKeyPath(ed25519Path)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w (%s)", ErrNoMLDSAKey, path)
	}
	if err != nil {
		return nil, err
	}
	key, err := ParseMLDSAKey(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}

// ParseMLDSAKey reads a PEM "PRIVATE KEY" (PKCS #8) ML-DSA-65 key.
func ParseMLDSAKey(data []byte) (*mldsa.PrivateKey, error) {
	bad := errors.New("not a PEM PKCS #8 ML-DSA-65 private key")
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, bad
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, bad
	}
	key, ok := k.(*mldsa.PrivateKey)
	if !ok || key.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, bad
	}
	return key, nil
}

// MarshalMLDSAKey is ParseMLDSAKey's inverse.
func MarshalMLDSAKey(key *mldsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}
