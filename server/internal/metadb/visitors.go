package metadb

import (
	"database/sql"
	"errors"
	"time"

	"hyperdrop/server/internal/shareid"
)

// Visit is one visitor token seen on one share. Token is the HMAC the API
// derives from the visitor cookie or from the peer address and User-Agent;
// the raw cookie value never reaches this package.
type Visit struct {
	ShareID string
	Token   [32]byte
}

// RecordVisits writes the tokens that are new for their share, in one
// transaction, and journals each share that gained a row once, so the owner's
// replica picks the count up. A share the batch names that no longer exists is
// skipped, a share at MaxVisitorsPerShare takes no new row, and modified_at is
// left alone: a visit is a read, not an edit.
func (db *DB) RecordVisits(visits []Visit) error {
	if len(visits) == 0 {
		return nil
	}
	touched := map[string]bool{}
	now := time.Now()
	return db.commit(func(tx *sql.Tx) error {
		for _, v := range visits {
			if !shareid.ValidID(v.ShareID) {
				continue
			}
			res, err := tx.Exec(`INSERT OR IGNORE INTO visitors(share_id, token)
				SELECT ?, ? WHERE (SELECT visitors FROM shares WHERE id = ?) < ?`,
				v.ShareID, v.Token[:], v.ShareID, MaxVisitorsPerShare)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				touched[v.ShareID] = true
			}
		}
		for id := range touched {
			var owner string
			err := tx.QueryRow(`SELECT owner FROM shares WHERE id = ?`, id).Scan(&owner)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			if err := recordOwnerChange(tx, owner, id, false, now); err != nil {
				return err
			}
		}
		return nil
	})
}
