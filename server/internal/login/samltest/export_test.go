package samltest

import "crypto/rsa"

// EncryptionKey answers the key the encrypted tamper wraps its AES key for, so
// a test can open what it encrypted; nil before the first encrypted answer.
func (f *Fake) EncryptionKey() *rsa.PrivateKey {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.encKey
}
