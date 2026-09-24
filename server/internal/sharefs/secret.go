package sharefs

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	"hyperdrop/server/internal/fsatomic"
)

// secretLen is the size loadOrCreateSecret mints; SetSecret enforces it too,
// so a migration source and destination agree on what a valid secret is.
const secretLen = 32

// loadOrCreateSecret reads <dataDir>/secret, creating a 32-byte random one
// on first run. Persisted so cookies survive restarts.
func loadOrCreateSecret(dataDir string) ([]byte, error) {
	path := filepath.Join(dataDir, secretFileName)
	if b, err := os.ReadFile(path); err == nil && len(b) >= secretLen {
		return b, nil
	}
	b := make([]byte, secretLen)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	if err := fsatomic.Write(path, b, 0o600); err != nil {
		return nil, err
	}
	return b, nil
}

// Secret is the per-server HMAC key that signs public-access cookies. A
// copy: a cutover can swap the key while a caller still holds what it was
// handed.
func (f *FS) Secret() []byte {
	f.secretMu.RLock()
	defer f.secretMu.RUnlock()
	return append([]byte(nil), f.secret...)
}

// SetSecret replaces the key on disk and in memory, which a migration
// cutover does so the destination signs exactly what the source signed.
func (f *FS) SetSecret(secret []byte) error {
	if len(secret) != secretLen {
		return fmt.Errorf("%w: secret must be %d bytes, got %d", ErrBadRequest, secretLen, len(secret))
	}
	if err := fsatomic.Write(filepath.Join(f.dataDir, secretFileName), secret, 0o600); err != nil {
		return err
	}
	f.secretMu.Lock()
	f.secret = append([]byte(nil), secret...)
	f.secretMu.Unlock()
	return nil
}

// ServerID is a stable, non-secret identifier for this install, derived
// from the per-volume secret: the same data volume gives the same id across
// restarts and address changes, a fresh volume a new one. A one-way,
// domain-separated HMAC of the secret, so publishing it never weakens the
// cookie key. Clients bind a registry entry to it to detect a swapped box.
func (f *FS) ServerID() string {
	mac := hmac.New(sha256.New, f.Secret())
	mac.Write([]byte("hyperdrop-server-id-v1"))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}
