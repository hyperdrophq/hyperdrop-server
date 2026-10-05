package api

import (
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/sealpw"
)

// sealPassword answers the readable copy of a share password (sealpw), bound
// to the share id and to the bcrypt hash written beside it. id is a validated
// share id and hash the hash the same write stores.
func (h *handler) sealPassword(id, hash, password string) ([]byte, error) {
	return sealpw.Seal(h.fs.Secret(), id, hash, password)
}

// readablePassword answers the share's password for its owner, or "" when
// it has none, set it before the server kept a copy, or holds a copy that
// does not open beside the row's hash under this volume's secret: each of
// those reads as "Set" in the apps. Any failure to open is "", never an
// error and never another value.
func (h *handler) readablePassword(d metadb.Share) string {
	if d.PasswordHash == "" || len(d.PasswordSealed) == 0 {
		return ""
	}
	pw, err := sealpw.Open(h.fs.Secret(), d.ID, d.PasswordHash, d.PasswordSealed)
	if err != nil {
		return ""
	}
	return pw
}

// SweepSealed clears every stored copy that no longer opens beside its row's
// hash under secret: a hash the previous release changed or removed, a
// schedule it rewrote, a copy imported from another server. It runs once at
// boot and answers how many it cleared. A copy rewritten while it runs is
// left as it is (ClearSealed compares before clearing).
func SweepSealed(db *metadb.DB, secret []byte) (int, error) {
	copies, err := db.SealedCopies()
	if err != nil {
		return 0, err
	}
	cleared := 0
	for _, c := range copies {
		if c.Hash != "" {
			if _, err := sealpw.Open(secret, c.ShareID, c.Hash, c.Sealed); err == nil {
				continue
			}
		}
		if err := db.ClearSealed(c); err != nil {
			return cleared, err
		}
		cleared++
	}
	return cleared, nil
}
