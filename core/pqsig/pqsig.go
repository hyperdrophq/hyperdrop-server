// Package pqsig is the second signature on everything HyperDrop signs with
// a release key of its own: ML-DSA-65 (FIPS 204), a post-quantum scheme,
// beside the Ed25519 signature each product's package makes and checks.
//
// Both signatures cover the same statement, the text that names the
// artifact's version, target and SHA-256. Each kind of statement is signed
// under its own Context, so a signature made for one never verifies for
// another. On disk and on the website the signature is a file of its own,
// <artifact>.mldsa.sig (File); the Ed25519 file, and the manifests, hold
// nothing about it, because their readers accept an Ed25519 signature alone.
//
// A Mode says what a missing signature means. One that is there must always
// verify.
package pqsig

import (
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
)

const (
	// Suffix names an artifact's ML-DSA signature file beside it.
	Suffix = ".mldsa.sig"
	// SignatureSize is a raw ML-DSA-65 signature's length in bytes.
	SignatureSize = 3309
	// PublicKeySize is an encoded ML-DSA-65 public key's length in bytes.
	PublicKeySize = 1952
	// MaxFile bounds a signature file read from disk or a server; a real one
	// is 4,413 bytes.
	MaxFile = 8 << 10
)

// Context names what a statement is about. It is part of what is signed, so
// a value here never changes.
type Context string

const (
	ServerBinary      Context = "hyperdrop-server-binary"
	WebBundle         Context = "hyperdrop-web-bundle"
	Extension         Context = "hyperdrop-extension"
	WindowsInstaller  Context = "hyperdrop-windows-installer"
	WindowsPrograms   Context = "hyperdrop-windows-programs"
	ManagementArchive Context = "hyperdrop-management-archive"
	ManagementProgram Context = "hyperdrop-management-program"
)

// Mode is what Check makes of a missing signature. The zero Mode is none of
// them and accepts nothing.
type Mode int

const (
	// Checked accepts a missing signature: the Ed25519 one alone decides.
	// The server logs it; the apps and Server Management say nothing.
	Checked Mode = iota + 1
	// Required refuses a missing signature with ErrMissing.
	Required
)

var (
	// ErrMissing is a signature that is required and was not there.
	ErrMissing = errors.New("the ML-DSA signature is missing")
	// ErrMalformed is a signature or file that is not one ML-DSA-65
	// signature in its one spelling.
	ErrMalformed = errors.New("the ML-DSA signature is malformed")
	// ErrUntrusted is a signature no trusted key made for this statement.
	ErrUntrusted = errors.New("the ML-DSA signature is not from a HyperDrop release key")
)

// Sign returns the raw signature of statement under ctx.
func Sign(key *mldsa.PrivateKey, ctx Context, statement []byte) ([]byte, error) {
	if ctx == "" {
		return nil, errors.New("pqsig: a signature needs a context")
	}
	if key.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, errors.New("pqsig: the key is not ML-DSA-65")
	}
	return key.Sign(nil, statement, &mldsa.Options{Context: string(ctx)})
}

// Check holds raw, an artifact's raw signature or nothing, to statement
// under ctx and keys (base64 public keys; one that is not a key is passed
// over). present is whether a signature was there at all: false with no
// error is a missing one that mode accepts.
func Check(mode Mode, keys []string, ctx Context, statement, raw []byte) (present bool, err error) {
	if mode != Checked && mode != Required {
		return false, fmt.Errorf("pqsig: unknown mode %d", mode)
	}
	if len(raw) == 0 {
		if mode == Required {
			return false, ErrMissing
		}
		return false, nil
	}
	if len(raw) != SignatureSize {
		return true, ErrMalformed
	}
	for _, k := range keys {
		enc, err := base64.StdEncoding.Strict().DecodeString(k)
		if err != nil {
			continue
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), enc)
		if err != nil {
			continue
		}
		if mldsa.Verify(pub, statement, raw, &mldsa.Options{Context: string(ctx)}) == nil {
			return true, nil
		}
	}
	return true, ErrUntrusted
}

// File is raw as a signature file: its base64 and a newline.
func File(raw []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(raw) + "\n")
}

// ParseFile reads a signature file. One signature has one spelling: anything
// but File's own output is ErrMalformed.
func ParseFile(file []byte) ([]byte, error) {
	if len(file) > MaxFile {
		return nil, ErrMalformed
	}
	n := len(file) - 1
	if n < 0 || file[n] != '\n' {
		return nil, ErrMalformed
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(string(file[:n]))
	if err != nil || len(raw) != SignatureSize || string(File(raw)) != string(file) {
		return nil, ErrMalformed
	}
	return raw, nil
}

// PublicKey is key's public half as the trusted lists spell it.
func PublicKey(key *mldsa.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
}
