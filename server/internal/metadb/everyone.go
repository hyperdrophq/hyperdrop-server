package metadb

import (
	"database/sql"
	"time"
)

// EveryoneID is the id of the built-in Everyone group. It exists on every
// volume, is always enabled and holds every account: a share granted to it
// reaches every account whatever who sees whom says.
const EveryoneID = "everyone"

// everyoneGroupTx creates the Everyone group, enabled, when it does not
// exist, and enables it when it is not; an enabled group it already is
// stays as it is. Enabling it announces its shares to its members, as a
// join does.
func everyoneGroupTx(tx *sql.Tx, now time.Time) error {
	if _, err := tx.Exec(`INSERT INTO groups (id, name, name_fold, builtin, enabled, created_by, created_at)
		VALUES (?, 'Everyone', 'everyone', 'everyone', 1, '', ?) ON CONFLICT(id) DO NOTHING`, EveryoneID, toNS(now)); err != nil {
		return err
	}
	res, err := tx.Exec(`UPDATE groups SET enabled = 1 WHERE id = ? AND enabled = 0`, EveryoneID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return err
	}
	members, err := memberNamesTx(tx, EveryoneID)
	if err != nil {
		return err
	}
	return announceGroupShares(tx, EveryoneID, members, now)
}

// ensureEveryone makes the volume hold an enabled Everyone group
// (everyoneGroupTx) with every account in it: each account lacking a member
// row gets one, added by no one, and the group's shares are announced to
// those accounts in one pass (announceGroupShares). The serving open runs
// it, so an account a release that never heard of Everyone created joins it
// there; on a volume already in that shape it changes nothing.
func ensureEveryone(tx *sql.Tx, now time.Time) error {
	if err := everyoneGroupTx(tx, now); err != nil {
		return err
	}
	missing, err := queryStrings(tx, `SELECT username FROM users u WHERE NOT EXISTS
		(SELECT 1 FROM group_members m WHERE m.group_id = ? AND m.username = u.username) ORDER BY username`, EveryoneID)
	if err != nil || len(missing) == 0 {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO group_members(group_id, username, added_at, added_by)
		SELECT ?, j.value, ?, '' FROM json_each(?) j`, EveryoneID, toNS(now), idSet(missing)); err != nil {
		return err
	}
	return announceGroupShares(tx, EveryoneID, missing, now)
}

// joinEveryone puts the new account username in Everyone, creating the group
// when the volume has none (everyoneGroupTx). Runs inside the create's tx.
// The group's shares are not announced to it (insertMember): no client of an
// account being created holds a cursor, and its first walk of Shared with
// me lists every share the group gives it.
func joinEveryone(tx *sql.Tx, username string, now time.Time) error {
	if err := everyoneGroupTx(tx, now); err != nil {
		return err
	}
	_, err := insertMember(tx, EveryoneID, username, "", now)
	return err
}
