package metadb

import (
	"database/sql"
	"fmt"

	"hyperdrop/server/internal/shareid"
)

// The tables a sealed password copy lives in.
const (
	SealedInShares    = "shares"
	SealedInScheduled = "scheduled"
)

// SealedCopy is one stored readable password copy and the hash stored beside
// it. Kind is the scheduled row's kind ("" in shares). Hash is "" when the
// row holds no password: an older server that removes a password writes the
// hash and leaves the copy.
type SealedCopy struct {
	Table, ShareID, Kind, Hash string
	Sealed                     []byte
}

// SealedCopies lists every stored copy in both tables, for the boot sweep
// that clears the ones that no longer open beside their row's hash.
func (db *DB) SealedCopies() (out []SealedCopy, err error) {
	err = db.read(func(tx *sql.Tx) error {
		out = nil
		rows, err := tx.Query(`SELECT 'shares', id, '', coalesce(password_hash, ''), password_sealed
			FROM shares WHERE password_sealed IS NOT NULL
			UNION ALL
			SELECT 'scheduled', share_id, kind, coalesce(password_hash, ''), password_sealed
			FROM scheduled WHERE password_sealed IS NOT NULL`)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var c SealedCopy
			if err := rows.Scan(&c.Table, &c.ShareID, &c.Kind, &c.Hash, &c.Sealed); err != nil {
				return err
			}
			out = append(out, c)
			return nil
		})
	})
	return
}

// ClearSealed sets c's copy to NULL only while the row still holds exactly
// c.Sealed, so a copy a request rewrote after SealedCopies read it survives.
// A copy is not a share edit: modified_at and the change journal stay as they
// are. A row that is gone or holds another copy is not an error.
func (db *DB) ClearSealed(c SealedCopy) error {
	if !shareid.ValidID(c.ShareID) || len(c.Sealed) == 0 {
		return fmt.Errorf("%w: sealed copy %q", ErrBadRequest, c.ShareID)
	}
	var q string
	args := []any{c.ShareID}
	switch c.Table {
	case SealedInShares:
		q = `UPDATE shares SET password_sealed = NULL WHERE id = ? AND password_sealed = ?`
	case SealedInScheduled:
		q = `UPDATE scheduled SET password_sealed = NULL WHERE share_id = ? AND kind = ? AND password_sealed = ?`
		args = append(args, c.Kind)
	default:
		return fmt.Errorf("%w: sealed copy table %q", ErrBadRequest, c.Table)
	}
	return db.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(q, append(args, c.Sealed)...)
		return err
	})
}
