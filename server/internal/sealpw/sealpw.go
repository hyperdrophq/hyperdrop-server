// Package sealpw keeps a share's password readable by its owner on every
// device (docs/api.md § Shares, the readable password). The server stores,
// beside the bcrypt hash the public form checks, the password sealed with
// AES-256-GCM under a key derived (HKDF-SHA256) from the volume's secret
// (<data>/secret), with the share id as associated data so a sealed copy
// cannot be moved onto another share.
//
// The bcrypt hash stored beside the copy is part of the associated data. An
// older server that changes the password rewrites the hash and not the copy,
// so a copy opens only while the password it holds is the share's password:
// the copy is an addition the previous release ignores, and it stays correct
// when that release has written the row since.
//
// The password gates files this same server stores as plain files, so
// whoever can read the sealed copy and the secret can read what it protects
// directly; the copy adds no access, only the convenience of reading back
// what was set.
package sealpw

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// format leads every sealed copy, so a later scheme can be told apart.
const format byte = 1

// info separates this key from every other use of the volume secret.
const info = "hyperdrop-share-password-v1"

// ErrUnreadable: the copy does not open under this secret for this share
// and hash (another volume's secret, another share, a changed password,
// damage). Callers read it as "no readable copy", never as a failure of the
// request.
var ErrUnreadable = errors.New("sealpw: the sealed password does not open")

func aead(secret []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, secret, nil, info, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// associated binds a copy to its share and to the hash stored beside it. A
// share id never holds a NUL, so the separator keeps the two fields apart.
func associated(shareID, hash string) []byte {
	return []byte(shareID + "\x00" + hash)
}

// Seal answers format || nonce || ciphertext for password, or nil when
// there is no password or no hash to bind it to.
func Seal(secret []byte, shareID, hash, password string) ([]byte, error) {
	if password == "" || hash == "" {
		return nil, nil
	}
	g, err := aead(secret)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte{format}, nonce...)
	return g.Seal(out, nonce, []byte(password), associated(shareID, hash)), nil
}

// Open answers the password sealed for shareID beside hash, or ErrUnreadable.
func Open(secret []byte, shareID, hash string, sealed []byte) (string, error) {
	g, err := aead(secret)
	if err != nil {
		return "", err
	}
	n := g.NonceSize()
	if hash == "" || len(sealed) < 1+n+g.Overhead() || sealed[0] != format {
		return "", ErrUnreadable
	}
	plain, err := g.Open(nil, sealed[1:1+n], sealed[1+n:], associated(shareID, hash))
	if err != nil {
		return "", ErrUnreadable
	}
	return string(plain), nil
}
