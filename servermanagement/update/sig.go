package update

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"hyperdrop/core/serversig"
)

// TrustedKeys are the Server Management release public keys
// (serversig.ManagementKeys), base64 Ed25519. An archive installs only when one
// of them signed it. The private half lives on the release Mac
// (serversig.DefaultManagementKeyPath) and is separate from the server
// binaries' key.
var TrustedKeys = serversig.ManagementKeys

// TrustedKeysMLDSA are the keys an archive's ML-DSA signature is held to
// (serversig.ManagementKeysMLDSA).
var TrustedKeysMLDSA = serversig.ManagementKeysMLDSA

// ErrSignature is every refusal Verify answers.
var ErrSignature = errors.New("the Server Management archive's signature does not verify")

// maxSignature bounds a .sig file; a real one is 89 bytes.
const maxSignature = 1 << 10

// Verify checks sig, the content of an archive's .sig file
// (serversig.SignManagement), against archive, published as name for build. keys
// are base64 Ed25519 public keys (TrustedKeys in production); the signature
// must verify under one of them over serversig.ManagementStatement, so a changed
// byte, another name or another build is refused. Every refusal wraps
// ErrSignature.
func Verify(keys []string, sig, archive []byte, name string, build int) error {
	text := strings.TrimSpace(string(sig))
	if text == "" {
		return fmt.Errorf("%w: the archive is not signed", ErrSignature)
	}
	if len(sig) > maxSignature {
		return fmt.Errorf("%w: the signature file is malformed", ErrSignature)
	}
	raw, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return fmt.Errorf("%w: the signature file is malformed", ErrSignature)
	}
	st, err := serversig.ManagementStatement(name, build, archive)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}
	for _, k := range keys {
		pub, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(ed25519.PublicKey(pub), []byte(st), raw) {
			return nil
		}
	}
	return fmt.Errorf("%w: it is not %s build %d signed by a Server Management release key", ErrSignature, name, build)
}
