package metadb

import (
	"database/sql"
	"time"
)

// sharingPausedSetting is the meta setting holding the pause on sharing
// with people; absent or any value but "1" reads as not paused.
const sharingPausedSetting = "sharing_paused"

// sharingLive is the SQL condition true while sharing with people is not
// paused: every access a named grant gives requires it. It binds nothing.
const sharingLive = `NOT EXISTS (SELECT 1 FROM meta WHERE key = '` + settingPrefix + sharingPausedSetting + `' AND value = '1')`

// SharingPaused reports whether sharing with people is paused.
func (db *DB) SharingPaused() (bool, error) {
	v, ok, err := db.Setting(sharingPausedSetting)
	return ok && v == "1", err
}

// sharingPausedTx is SharingPaused inside the caller's transaction.
func sharingPausedTx(tx *sql.Tx) (bool, error) {
	v, ok, err := settingTx(tx, sharingPausedSetting)
	return ok && v == "1", err
}

// PauseSharing pauses sharing with people in one transaction: it sets the
// pause, adds 1 to the grant_gen of every share granted to a person or a
// group, which ends the access those grants gave (a share with no grant has
// no named-access cookie to end), and writes a reset row for every account
// that access reached (resetGrantees). Accounts, groups, members and grants
// stay as they are. Pausing a paused server changes nothing.
func (db *DB) PauseSharing(now time.Time) error {
	return db.commit(func(tx *sql.Tx) error {
		paused, err := sharingPausedTx(tx)
		if err != nil || paused {
			return err
		}
		if err := setMeta(tx, settingPrefix+sharingPausedSetting, "1"); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE shares SET grant_gen = COALESCE(grant_gen, 0) + 1
			WHERE id IN (SELECT share_id FROM share_user_grants UNION SELECT share_id FROM share_group_grants)`); err != nil {
			return err
		}
		return resetGrantees(tx, now)
	})
}

// ResumeSharing ends the pause in one transaction and writes a reset row for
// every account named access reaches (resetGrantees), since that access
// returns; it changes no grant_gen. Resuming a server that is not paused
// changes nothing.
func (db *DB) ResumeSharing(now time.Time) error {
	return db.commit(func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM meta WHERE key = ? AND value = '1'`, settingPrefix+sharingPausedSetting)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		return resetGrantees(tx, now)
	})
}

// resetGrantees writes a reset row for every account that belongs to a
// group or holds a grant of its own: the accounts whose named access a
// pause ends or a resume brings back. Runs inside tx.
func resetGrantees(tx *sql.Tx, now time.Time) error {
	names, err := queryStrings(tx, `SELECT username FROM group_members UNION SELECT username FROM share_user_grants ORDER BY 1`)
	if err != nil {
		return err
	}
	for _, u := range names {
		if err := recordGrantChange(tx, u, "", grantChangeReset, false, now); err != nil {
			return err
		}
	}
	return nil
}
