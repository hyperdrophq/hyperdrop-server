package serversig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// TrustedKeys are the release public keys a client accepts on a server
// binary it downloads, base64. They are server/internal/updatesig's list;
// TestTrustedKeysMatchTheServer pins the two together.
var TrustedKeys = []string{
	"NMALpCxNVOpka+DRQ0EZh4x3imohB1XaUrUAnE8Nph4=",
}

// TrustedKeysMLDSA are the ML-DSA-65 release public keys (core/pqsig),
// server/internal/updatesig's list; TestTrustedKeysMatchTheServer pins the
// two together.
var TrustedKeysMLDSA = []string{
	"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",
}

// maxSignature bounds a signature file; a real one is well under 300 bytes.
const maxSignature = 4 << 10

// Verified is what a valid signature vouches for.
type Verified struct {
	Version string
	Arch    string
}

// Verify checks sig, a signature file Sign wrote, against raw, the
// uncompressed binary, for arch. keys are base64 Ed25519 public keys
// (TrustedKeys in production).
func Verify(keys []string, sig, raw []byte, arch string) (Verified, error) {
	return VerifyReader(keys, sig, bytes.NewReader(raw), arch)
}

// VerifyReader is Verify over a binary read from raw as a stream, hashed as
// it is read and never held in memory. The signature file is checked before
// anything is read from raw, and an error reading raw is answered as is.
func VerifyReader(keys []string, sig []byte, raw io.Reader, arch string) (Verified, error) {
	if len(sig) == 0 {
		return Verified{}, errors.New("the server binary is not signed")
	}
	bad := errors.New("the server signature file is malformed")
	if len(sig) > maxSignature {
		return Verified{}, bad
	}
	lines := strings.Split(strings.TrimSuffix(string(sig), "\n"), "\n")
	if len(lines) != 5 || lines[0] != Header {
		return Verified{}, bad
	}
	fields := map[string]string{}
	for i, name := range []string{"version", "arch", "sha256"} {
		v, ok := strings.CutPrefix(lines[i+1], name+" ")
		if !ok || v == "" || strings.ContainsAny(v, " \r") {
			return Verified{}, bad
		}
		fields[name] = v
	}
	b64, ok := strings.CutPrefix(lines[4], "signature ")
	if !ok {
		return Verified{}, bad
	}
	// One signature has one spelling: a file whose last base64 character
	// carries stray bits, or whose base64 holds a CR or LF (which the decoder
	// skips), is not the file the release key signed.
	signature, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil || strings.ContainsAny(b64, "\r\n") || len(signature) != ed25519.SignatureSize {
		return Verified{}, bad
	}
	signed := []byte(strings.Join(lines[:4], "\n") + "\n")
	if !signedByAny(keys, signed, signature) {
		return Verified{}, errors.New("the server binary is not signed by a HyperDrop release key")
	}
	h := sha256.New()
	if _, err := io.Copy(h, raw); err != nil {
		return Verified{}, err
	}
	if hex.EncodeToString(h.Sum(nil)) != fields["sha256"] {
		return Verified{}, errors.New("the server binary is not the one its signature names")
	}
	if fields["arch"] != arch {
		return Verified{}, fmt.Errorf("the server binary is signed for %s, not %s", fields["arch"], arch)
	}
	return Verified{Version: fields["version"], Arch: arch}, nil
}

func signedByAny(keys []string, msg, sig []byte) bool {
	for _, k := range keys {
		pub, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
			return true
		}
	}
	return false
}
