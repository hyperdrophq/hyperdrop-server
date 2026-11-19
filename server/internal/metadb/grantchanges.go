package metadb

import (
	"database/sql"
	"time"
)

// The kinds of a grant_changes row. A grant row tells the grantee a share
// is now shared with them, a remove row that it no longer is, a content row
// (grantee "*") that a shared share's content changed, and a reset row
// (share "") that the grantee's list must be walked again.
const (
	grantChangeGrant   = "grant"
	grantChangeRemove  = "remove"
	grantChangeContent = "content"
	grantChangeReset   = "reset"
)

// recordGrantChange appends one row to the grantee journal inside the
// caller's transaction. When the newest row of the whole table is the same
// grantee, share and kind it is replaced, as recordChange coalesces, so a
// burst of one change is one row and the order between rows stays intact.
func recordGrantChange(tx *sql.Tx, grantee, shareID, kind string, now time.Time) error {
	if _, err := tx.Exec(`DELETE FROM grant_changes WHERE seq = (SELECT max(seq) FROM grant_changes)
		AND grantee = ? AND share_id = ? AND kind = ?`, grantee, shareID, kind); err != nil {
		return err
	}
	_, err := tx.Exec(`INSERT INTO grant_changes(grantee, share_id, kind, at) VALUES(?, ?, ?, ?)`, grantee, shareID, kind, toNS(now))
	return err
}
