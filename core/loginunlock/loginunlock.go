// Package loginunlock is the company login unlock code: the statement a code
// carries, minting one, checking one and the keys a server trusts for it. It
// is pure (no file, network or process access), so the server links it to
// check the code it holds and the signer links it to mint one.
//
// A code is one line of printable text:
//
//	hdcl1.<base64url of the statement>.<base64url of its Ed25519 signature>
//
// with no padding. The statement is four lines, each ending in a newline,
// signed as those bytes:
//
//	hyperdrop company login unlock
//	version 1
//	domain <the domain, lowercase, no trailing dot>
//	issued <YYYY-MM-DD>
//
// A code unlocks exactly the domain it names: no wildcard, no parent or child
// domain. A statement holding any other line is refused, so a line a later
// version adds is never read as absent.
package loginunlock

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Prefix opens every code and names its format version.
const Prefix = "hdcl1."

const (
	header      = "hyperdrop company login unlock"
	versionLine = "version 1"
	domainLabel = "domain "
	issuedLabel = "issued "
	dayLayout   = "2006-01-02"

	// maxCodeLen bounds what Open decodes. The code of the longest domain is
	// about half of it.
	maxCodeLen = 1024
	// maxDomainLen is the longest name DNS carries.
	maxDomainLen = 253
)

// TrustedKeys are the company login unlock keys' public halves, base64: the
// signatures a server accepts on a code. The owner's key is made with
// `hyperdrop-sign-server -company-login -genkey`, its private half at
// ~/.config/hyperdrop/release/company-login-unlock-ed25519.key. A rotation
// adds the new key and keeps the old one, since codes carry no expiry. A
// development key never belongs here.
var TrustedKeys = []string{
	"5THkMR/znwKsjJvimUYwXDnXItFxhu71yMbLmbeUKRs=",
}

var (
	// ErrMalformed reports an input that is not a code, a statement that is
	// not exactly the four lines, a domain a code cannot name, or a key that
	// is not a base64 Ed25519 public key.
	ErrMalformed = errors.New("malformed company login unlock code")
	// ErrUntrusted reports a well-formed code whose signature no trusted key
	// made over its statement.
	ErrUntrusted = errors.New("the company login unlock code is not signed by a trusted key")
)

// Statement is what a code states: the one domain it unlocks and the day it
// was made.
type Statement struct {
	// Domain is its own NormalDomain.
	Domain string
	// Issued is a calendar day, YYYY-MM-DD.
	Issued string
}

// codeEncoding refuses padding, the standard alphabet and trailing bits.
var codeEncoding = base64.RawURLEncoding.Strict()

// decodePart decodes one part of a code. The decoder skips line breaks, so
// any byte outside the base64url alphabet is refused first: a statement and a
// signature each have one spelling.
func decodePart(part string) ([]byte, bool) {
	for i := 0; i < len(part); i++ {
		c := part[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, false
		}
	}
	raw, err := codeEncoding.DecodeString(part)
	return raw, err == nil
}

// NormalDomain is d the way a code names a domain: ASCII letters lowercase,
// one trailing dot trimmed. A server compares the NormalDomain of the domain
// it serves with a code's domain for equality.
func NormalDomain(d string) string {
	b := []byte(strings.TrimSuffix(d, "."))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// validDomain reports whether a statement may name d: not empty, its own
// NormalDomain, at most maxDomainLen bytes of lowercase letters, digits, dots
// and hyphens.
func validDomain(d string) bool {
	if d == "" || len(d) > maxDomainLen || strings.HasSuffix(d, ".") {
		return false
	}
	named := false
	for i := 0; i < len(d); i++ {
		c := d[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			named = true
		case c == '.', c == '-':
		default:
			return false
		}
	}
	return named
}

// validDay reports whether s is a calendar day spelled YYYY-MM-DD.
func validDay(s string) bool {
	day, err := time.Parse(dayLayout, s)
	return err == nil && day.Format(dayLayout) == s
}

func (s Statement) valid() bool {
	return validDomain(s.Domain) && validDay(s.Issued)
}

// text is the four lines a signature covers.
func (s Statement) text() string {
	return header + "\n" + versionLine + "\n" + domainLabel + s.Domain + "\n" + issuedLabel + s.Issued + "\n"
}

func encode(statement, signature []byte) string {
	return Prefix + codeEncoding.EncodeToString(statement) + "." + codeEncoding.EncodeToString(signature)
}

// Mint returns the code priv signs for domain, which it normalizes, dated the
// calendar day of issued in issued's own time zone. It refuses with
// ErrMalformed whatever Open would refuse.
func Mint(priv ed25519.PrivateKey, domain string, issued time.Time) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("%w: the signing key is not an Ed25519 private key", ErrMalformed)
	}
	st := Statement{Domain: NormalDomain(domain), Issued: issued.Format(dayLayout)}
	if !validDomain(st.Domain) {
		return "", fmt.Errorf("%w: %q is not a domain name (letters, digits, dots and hyphens)", ErrMalformed, domain)
	}
	if !validDay(st.Issued) {
		return "", fmt.Errorf("%w: %q is not a YYYY-MM-DD day", ErrMalformed, st.Issued)
	}
	text := []byte(st.text())
	return encode(text, ed25519.Sign(priv, text)), nil
}

// Open answers the statement of a code one of keys signed. The code is taken
// byte for byte: surrounding whitespace is the caller's to trim. The
// signature is checked before a byte of the statement is interpreted; a
// statement that is not exactly the four lines is ErrMalformed even when a
// trusted key signed it.
func Open(code string, keys []ed25519.PublicKey) (Statement, error) {
	if len(code) > maxCodeLen {
		return Statement{}, fmt.Errorf("%w: longer than %d bytes", ErrMalformed, maxCodeLen)
	}
	rest, ok := strings.CutPrefix(code, Prefix)
	if !ok {
		return Statement{}, fmt.Errorf("%w: it does not start with %s", ErrMalformed, Prefix)
	}
	body, sig, ok := strings.Cut(rest, ".")
	if !ok {
		return Statement{}, fmt.Errorf("%w: it has no signature part", ErrMalformed)
	}
	text, ok := decodePart(body)
	if !ok {
		return Statement{}, fmt.Errorf("%w: the statement is not unpadded base64url", ErrMalformed)
	}
	signature, ok := decodePart(sig)
	if !ok || len(signature) != ed25519.SignatureSize {
		return Statement{}, fmt.Errorf("%w: the signature is not unpadded base64url Ed25519", ErrMalformed)
	}
	if !signedByOne(keys, text, signature) {
		return Statement{}, ErrUntrusted
	}
	st, ok := parse(string(text))
	if !ok {
		return Statement{}, fmt.Errorf("%w: the statement is not the four lines of version 1", ErrMalformed)
	}
	return st, nil
}

func signedByOne(keys []ed25519.PublicKey, text, signature []byte) bool {
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, text, signature) {
			return true
		}
	}
	return false
}

// parse reads a statement's text; ok is false unless the text is exactly what
// a valid Statement writes.
func parse(text string) (Statement, bool) {
	lines := strings.Split(text, "\n")
	if len(lines) != 5 || lines[0] != header || lines[1] != versionLine || lines[4] != "" {
		return Statement{}, false
	}
	domain, ok := strings.CutPrefix(lines[2], domainLabel)
	if !ok {
		return Statement{}, false
	}
	issued, ok := strings.CutPrefix(lines[3], issuedLabel)
	if !ok {
		return Statement{}, false
	}
	st := Statement{Domain: domain, Issued: issued}
	return st, st.valid()
}

// Keys decodes base64 Ed25519 public keys, TrustedKeys' encoding. One entry
// that is not such a key refuses the whole list with ErrMalformed.
func Keys(encoded []string) ([]ed25519.PublicKey, error) {
	keys := make([]ed25519.PublicKey, 0, len(encoded))
	for _, e := range encoded {
		raw, err := base64.StdEncoding.DecodeString(e)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: %q is not a base64 Ed25519 public key", ErrMalformed, e)
		}
		keys = append(keys, ed25519.PublicKey(raw))
	}
	return keys, nil
}
