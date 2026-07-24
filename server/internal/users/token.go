package users

import (
	"crypto/sha256"
	"encoding/hex"
)

// TokenHash is the storage form of a raw bearer token: hex SHA-256. Exported
// so tests can assert nothing else ever hits disk.
func TokenHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
