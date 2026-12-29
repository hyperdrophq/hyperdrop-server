package certpair

import "github.com/caddyserver/certmagic"

// LeafKeyType is the key type of every certificate this server orders: its
// domain pair and its IP certificate. ECDSA P-384, the curve Let's Encrypt's
// own ECDSA intermediates and roots use, and the one CNSA 1.0 names; Chrome
// asks site operators to move their keys off P-256.
const LeafKeyType = certmagic.P384

// LeafKeyGenerator makes the private key of each certificate order. CertMagic
// asks for a new key at every obtain and renewal, so a certificate stored
// under another key type moves to this one at its next renewal.
func LeafKeyGenerator() certmagic.KeyGenerator {
	return certmagic.StandardKeyGenerator{KeyType: LeafKeyType}
}
