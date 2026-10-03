// Package randpass mints the random passwords the CLIENT generates: the admin
// password a provisioning run seeds into a fresh server, and the share password
// a composer suggests.
//
// Its own package, like core/relpath, because credential generation is worth
// isolating and testing on its own rather than hiding inline in the command
// that happens to need it.
//
// The server has its own copy of the same rule (users.GeneratePassword, for the
// passwords it generates for invited accounts). That duplication is deliberate:
// they are separate Go modules, and the shipped client must not link the server.
package randpass

import (
	"crypto/rand"
	"fmt"
)

// Alphabet is Bitcoin base58: no 0, O, I or l, because these get written down
// and read aloud. It is character-for-character the alphabet the server uses
// for invited users, so one rule covers every account in the system.
const Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// AdminLength is 22 characters, about 129 bits.
//
// Base58 spends 5.86 bits a character where hex spends 4, so 22 clears the
// 128-bit convention expected of a root-equivalent credential at a third of
// the length hex would need, and the password is generated into a password
// manager rather than typed.
const AdminLength = 22

// Admin returns a fresh admin password.
func Admin() (string, error) { return Base58(AdminLength) }

// ShareLength is a generated share password: 12 characters, about 70 bits.
// A share password gates files on a server that rate-limits its password
// form, and it is read off a phone's Large Type view or typed by a
// recipient, so it is kept short.
const ShareLength = 12

// Share returns a fresh share password, the one every client's composer
// suggests.
func Share() (string, error) { return Base58(ShareLength) }

// Base58 draws n characters UNIFORMLY from Alphabet.
//
// Rejection sampling, not `% 58`: a random byte is 0..255 and 256 % 58 = 24, so
// a plain modulo would make 24 of the symbols 1.25x likelier than the other 34.
func Base58(n int) (string, error) {
	if n <= 0 {
		return "", fmt.Errorf("password length must be positive, got %d", n)
	}
	// The largest multiple of the alphabet that fits in a byte: 232. Anything
	// at or above it would favour the low symbols, so it is redrawn.
	const limit = 256 - 256%len(Alphabet)
	out := make([]byte, 0, n)
	buf := make([]byte, n)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, v := range buf {
			if int(v) >= limit {
				continue
			}
			out = append(out, Alphabet[int(v)%len(Alphabet)])
			if len(out) == n {
				break
			}
		}
	}
	return string(out), nil
}
