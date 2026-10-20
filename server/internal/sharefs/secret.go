package sharefs

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"hyperdrop/server/internal/fsatomic"
)

// secretLen is the size loadOrCreateSecret mints and SetSecret enforces.
const secretLen = 32

// loadOrCreateSecret reads <dataDir>/secret, creating a 32-byte random one
// on first run. Persisted so cookies survive restarts. Only a missing file
// is a first run: the secret is the server's identity (ServerID), every
// access cookie's key and every sealed password's, so a file that is there
// but unreadable (a restore with the wrong owner, a disk error) or too short
// refuses the boot rather than being replaced, which would make every
// client refuse the server as a different one.
func loadOrCreateSecret(dataDir string) ([]byte, error) {
	path := filepath.Join(dataDir, secretFileName)
	b, err := os.ReadFile(path)
	switch {
	case err == nil && len(b) >= secretLen:
		return b, nil
	case err == nil:
		return nil, fmt.Errorf("%s holds %d bytes, not a %d-byte secret: restore it from a backup of this volume, or remove it to mint a new one, which every client will refuse as a different server", path, len(b), secretLen)
	case !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("reading the volume secret: %w", err)
	}
	b = make([]byte, secretLen)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	if err := fsatomic.Write(path, b, 0o600); err != nil {
		return nil, err
	}
	return b, nil
}

// Secret is the per-server HMAC key that signs public-access cookies. A
// copy: SetSecret can swap the key while a caller still holds what it was
// handed.
func (f *FS) Secret() []byte {
	f.secretMu.RLock()
	defer f.secretMu.RUnlock()
	return append([]byte(nil), f.secret...)
}

// SetSecret replaces the key on disk and in memory, so a volume can take
// over another server's cookie key and sign exactly what it signed.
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
