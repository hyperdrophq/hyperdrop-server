package metadb

import (
	"database/sql"
	"time"
)

// EveryoneID is the id of the built-in Everyone group.
const EveryoneID = "everyone"

// seedEveryone creates the Everyone group when it does not exist, with the
// given enabled state, and adds each listed account to it as a member added
// by `by`. An existing group keeps its enabled state, an account already in
// it keeps its row, and no member is ever removed. While the group is
// enabled, each account it newly holds gets the grant rows a join writes
// (announceGroupShares).
func seedEveryone(tx *sql.Tx, enabled bool, members []string, by string, now time.Time) error {
	on := 0
	if enabled {
		on = 1
	}
	if _, err := tx.Exec(`INSERT INTO groups (id, name, name_fold, builtin, enabled, created_by, created_at)
		VALUES (?, 'Everyone', 'everyone', 'everyone', ?, ?, ?) ON CONFLICT(id) DO NOTHING`, EveryoneID, on, by, toNS(now)); err != nil {
		return err
	}
	var live bool
	if err := tx.QueryRow(`SELECT enabled = 1 FROM groups WHERE id = ?`, EveryoneID).Scan(&live); err != nil {
		return err
	}
	var joined []string
	for _, u := range members {
		res, err := tx.Exec(`INSERT INTO group_members (group_id, username, added_at, added_by)
			VALUES (?, ?, ?, ?) ON CONFLICT(group_id, username) DO NOTHING`, EveryoneID, u, toNS(now), by)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n > 0 && live {
			joined = append(joined, u)
		}
	}
	return announceGroupShares(tx, EveryoneID, joined, now)
}
