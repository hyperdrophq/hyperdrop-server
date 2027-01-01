// Package serversig signs a server binary for the over-the-air update.
//
// A box installs a staged binary only when the binary ALREADY installed there
// (root-owned, the release public key compiled in) verifies its signature:
// server/internal/updatesig is the verifying half and must read exactly what
// this package writes. The two halves live in separate modules, so a shared
// test vector (TestTheVectorIsStable here, TestTheCoreVectorVerifies there)
// pins the format on both sides.
//
// A signature file is five text lines:
//
//	hyperdrop-server-signature 3
//	version 1.0.0
//	arch amd64
//	sha256 <64 hex digits of the RAW, uncompressed binary>
//	signature <base64 Ed25519 signature over the four lines above, newlines included>
package serversig

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Header is the first line of every signature file.
const Header = "hyperdrop-server-signature 3"

// KeyEnv names a signing key file other than DefaultKeyPath's.
const KeyEnv = "HYPERDROP_SERVER_SIGNING_KEY"

// DefaultKeyPath is where the release Mac keeps the private key, beside the
// Sparkle key: ~/.config/hyperdrop/release/server-update-ed25519.key.
func DefaultKeyPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "hyperdrop", "release", "server-update-ed25519.key")
}

// ErrNoKey reports that no signing key is on this machine. Only the release
// Mac holds one; everywhere else a server binary is signed already or not at
// all.
var ErrNoKey = errors.New("no server signing key on this machine")

var (
	versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	archRE    = regexp.MustCompile(`^[a-z0-9]+$`)
)

// Statement is the four lines a signature covers, newlines included.
func Statement(version, arch string, raw []byte) (string, error) {
	if !versionRE.MatchString(version) {
		return "", fmt.Errorf("version %q is not MAJOR.MINOR.PATCH", version)
	}
	if !archRE.MatchString(arch) {
		return "", fmt.Errorf("arch %q is not a GOARCH", arch)
	}
	sum := sha256.Sum256(raw)
	return Header + "\n" +
		"version " + version + "\n" +
		"arch " + arch + "\n" +
		"sha256 " + hex.EncodeToString(sum[:]) + "\n", nil
}

// Sign returns the signature file for a RAW server binary.
func Sign(key ed25519.PrivateKey, version, arch string, raw []byte) ([]byte, error) {
	st, err := Statement(version, arch, raw)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(key, []byte(st))
	return []byte(st + "signature " + base64.StdEncoding.EncodeToString(sig) + "\n"), nil
}

// Raw returns data uncompressed when it is gzip, as the bundled and released
// binaries are, and as is otherwise. The signature always covers the raw
// binary, the bytes the box receives and runs.
func Raw(data []byte) ([]byte, error) {
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		return data, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}

// LoadKey reads the private key from KeyEnv's path, else DefaultKeyPath.
// ErrNoKey when neither holds a file.
func LoadKey(getenv func(string) string) (ed25519.PrivateKey, error) {
	return loadKeyFile(KeyPath(getenv), ErrNoKey)
}

// KeyPath is where LoadKey reads the key: KeyEnv's path, else DefaultKeyPath.
func KeyPath(getenv func(string) string) string {
	if getenv == nil {
		getenv = os.Getenv
	}
	if path := getenv(KeyEnv); path != "" {
		return path
	}
	return DefaultKeyPath()
}

// loadKeyFile reads the PEM private key at path; missing when no file is
// there.
func loadKeyFile(path string, missing error) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, missing
	}
	if err != nil {
		return nil, err
	}
	return ParseKey(data)
}

// ParseKey reads a PEM "PRIVATE KEY" (PKCS #8) Ed25519 key.
func ParseKey(data []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("the server signing key is not a PEM PRIVATE KEY")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ed, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("the server signing key is not Ed25519")
	}
	return ed, nil
}

// MarshalKey is ParseKey's inverse.
func MarshalKey(key ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// PublicKey is the base64 form server/internal/updatesig lists as trusted.
func PublicKey(key ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
}

// SourceVersion reads `const version = "X.Y.Z"` from a server source tree's
// main.go: the version a binary built from that tree reports, which is what
// its signature has to name.
func SourceVersion(serverDir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(serverDir, "main.go"))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "const version = "); ok {
			v := strings.Trim(strings.TrimSpace(rest), `"`)
			if versionRE.MatchString(v) {
				return v, nil
			}
		}
	}
	return "", fmt.Errorf("no `const version` in %s/main.go", serverDir)
}
