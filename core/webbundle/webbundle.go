// Package webbundle is the web client's bundle contract: the statement a
// bundle's signature covers, signing and verifying it, the web release
// manifest and the rule for which bundle a server of a given contract takes.
// It is pure (no file, network or process access), so the server links it to
// verify a bundle it installs and the release signer links it to sign one.
//
// A bundle's detached Ed25519 signature covers six lines, newlines included:
//
//	hyperdrop-web
//	<version: MAJOR.MINOR.PATCH>
//	<build>
//	<contract: MAJOR.MINOR.PATCH of the server API the bundle speaks>
//	<64 lowercase hex digits of the archive's SHA-256>
//	<the archive's size in bytes>
//
// The signature file holds the base64 signature and a newline.
package webbundle

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"hyperdrop/core/pqsig"
)

// Header is the first line of the statement.
const Header = "hyperdrop-web"

// DevKeysEnv names the variable that lists extra trusted development public
// keys. Nothing in this package reads it: the server consults it only when it
// runs with private addresses allowed.
const DevKeysEnv = "HYPERDROP_WEB_DEV_KEYS"

// TrustedKeys are the web release keys' public halves, base64: the
// signatures a server accepts for a bundle. The owner's release key is made
// with `hyperdrop-sign-server -web -genkey`, its private half at
// ~/.config/hyperdrop/release/web-release-ed25519.key. A rotation adds the
// new key and keeps the old one for at least a release. A development key
// never belongs here; it is trusted only through DevKeysEnv.
var TrustedKeys = []string{
	"ZhR4KDPlsTTmc8VqgFOcB13EsJOcfW9YSE1X9ptSqqg=",
}

// TrustedKeysMLDSA are the ML-DSA-65 halves of the web release keys
// (core/pqsig), base64, rotated as TrustedKeys is.
var TrustedKeysMLDSA = []string{
	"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",
}

var (
	// ErrMalformed reports an input that cannot be read one way: a bad
	// version, contract, build, digest, size or signature encoding.
	ErrMalformed = errors.New("malformed web bundle input")
	// ErrUntrusted reports a well-formed signature no trusted key made for
	// this exact bundle.
	ErrUntrusted = errors.New("the web bundle is not signed by a trusted key")
)

// dotted splits a MAJOR.MINOR.PATCH string into its numbers; ok is false for
// anything else (signs, spaces, empty parts, leading zeros).
func dotted(s string) (n [3]int, ok bool) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return n, false
	}
	for i, p := range parts {
		if p == "" || (len(p) > 1 && p[0] == '0') || len(p) > 9 {
			return n, false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return n, false
			}
		}
		v, err := strconv.Atoi(p)
		if err != nil {
			return n, false
		}
		n[i] = v
	}
	return n, true
}

func validSum(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Statement is the six lines a bundle's signature covers. Anything that could
// be read two ways is refused with ErrMalformed.
func Statement(version string, build int, contract, sha256hex string, size int64) (string, error) {
	if _, ok := dotted(version); !ok {
		return "", fmt.Errorf("%w: version %q is not MAJOR.MINOR.PATCH", ErrMalformed, version)
	}
	if _, ok := dotted(contract); !ok {
		return "", fmt.Errorf("%w: contract %q is not MAJOR.MINOR.PATCH", ErrMalformed, contract)
	}
	if build < 1 {
		return "", fmt.Errorf("%w: build %d is not a positive build number", ErrMalformed, build)
	}
	if !validSum(sha256hex) {
		return "", fmt.Errorf("%w: %q is not a lowercase SHA-256", ErrMalformed, sha256hex)
	}
	if size < 1 {
		return "", fmt.Errorf("%w: size %d is not positive", ErrMalformed, size)
	}
	return Header + "\n" + version + "\n" + strconv.Itoa(build) + "\n" + contract + "\n" + sha256hex + "\n" + strconv.FormatInt(size, 10) + "\n", nil
}

func statementFor(version string, build int, contract string, archive []byte) (string, error) {
	sum := sha256.Sum256(archive)
	return Statement(version, build, contract, hex.EncodeToString(sum[:]), int64(len(archive)))
}

// Sign returns the signature file for archive: the base64 Ed25519 signature
// over its statement and a newline.
func Sign(key ed25519.PrivateKey, version string, build int, contract string, archive []byte) ([]byte, error) {
	st, err := statementFor(version, build, contract, archive)
	if err != nil {
		return nil, err
	}
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(st))) + "\n"), nil
}

// Verify accepts sig (base64, surrounding whitespace allowed) when one of
// keys signed the statement for this version, build, contract and archive,
// whose digest and size it computes itself.
func Verify(keys []string, sig []byte, version string, build int, contract string, archive []byte) error {
	st, err := statementFor(version, build, contract, archive)
	if err != nil {
		return err
	}
	text := strings.TrimSpace(string(sig))
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || strings.ContainsAny(text, "\r\n") || len(raw) != ed25519.SignatureSize {
		return fmt.Errorf("%w: the signature is missing or not base64 Ed25519", ErrMalformed)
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
	return fmt.Errorf("%w (%s build %d, contract %s)", ErrUntrusted, version, build, contract)
}

// mldsaMode is what a bundle with no ML-DSA signature means.
const mldsaMode = pqsig.Checked

// CheckMLDSA holds raw, the bundle's raw ML-DSA signature or nothing, to the
// statement Verify checks. present is false for a missing one that is
// accepted (pqsig.Check).
func CheckMLDSA(keys []string, raw []byte, version string, build int, contract string, archive []byte) (present bool, err error) {
	st, err := statementFor(version, build, contract, archive)
	if err != nil {
		return false, err
	}
	return pqsig.Check(mldsaMode, keys, pqsig.WebBundle, []byte(st), raw)
}
