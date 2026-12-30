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
