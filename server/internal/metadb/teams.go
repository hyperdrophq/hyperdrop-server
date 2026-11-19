package metadb

import (
	"database/sql"
	"errors"
	"time"
)

// teamsSetting is the meta setting holding the Teams switch; absent or any
// value but "1" reads as off, so a volume that never heard of Teams is a
// simple server.
const teamsSetting = "teams"

// TeamsOn reports whether this server is set up for Teams.
func (db *DB) TeamsOn() (bool, error) {
	v, ok, err := db.Setting(teamsSetting)
	return ok && v == "1", err
}

// teamsOnTx is TeamsOn inside the caller's transaction.
func teamsOnTx(tx *sql.Tx) (bool, error) {
	var v string
	err := tx.QueryRow(`SELECT value FROM meta WHERE key = ?`, settingPrefix+teamsSetting).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && v == "1", err
}

// TurnTeamsOn switches Teams on in one transaction: it creates the Everyone
// group (enabled per everyone) when absent and adds every listed account and
// every admin to it, as added by `by` (seedEveryone). A listed name that is
// no account refuses the whole call with ErrUserNotFound and writes nothing.
// Turning on again adds the listed accounts and removes nobody; Everyone
// keeps its enabled state. Turning on a server that was off first writes a
// reset row for every account named access reaches (resetGrantees), since
// that access returns.
func (db *DB) TurnTeamsOn(everyone bool, team []string, by string, now time.Time) error {
	return db.commit(func(tx *sql.Tx) error {
		members := append([]string(nil), team...)
		for _, u := range team {
			var n int
			if err := tx.QueryRow(`SELECT count(*) FROM users WHERE username = ?`, u).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				return ErrUserNotFound
			}
		}
		admins, err := queryStrings(tx, `SELECT username FROM users WHERE role = ?`, RoleAdmin)
		if err != nil {
			return err
		}
		members = append(members, admins...)
		was, err := teamsOnTx(tx)
		if err != nil {
			return err
		}
		if !was {
			if err := resetGrantees(tx, now); err != nil {
				return err
			}
		}
		if err := setMeta(tx, settingPrefix+teamsSetting, "1"); err != nil {
			return err
		}
		return seedEveryone(tx, everyone, members, by, now)
	})
}

// ProviderEnabled reports whether any company login is enabled.
func (db *DB) ProviderEnabled() (on bool, err error) {
	err = db.read(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM login_providers WHERE enabled = 1`).Scan(&n); err != nil {
			return err
		}
		on = n > 0
		return nil
	})
	return on, err
}

// resetGrantees writes a reset row for every account that belongs to a
// group or holds a grant of its own: the accounts whose named access a
// change of the Teams switch ends or brings back. Runs inside tx.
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

// TurnTeamsOff switches Teams off in one transaction, adds 1 to every
// share's grant_gen, which ends the access named grants gave, and writes a
// reset row for every account that access reached (resetGrantees). It is
// refused with ErrProviderOn while any company login is enabled. Turning off
// a server that is already off changes nothing. Accounts, groups, members
// and grants stay as they are.
func (db *DB) TurnTeamsOff(now time.Time) error {
	return db.commit(func(tx *sql.Tx) error {
		var on int
		if err := tx.QueryRow(`SELECT count(*) FROM login_providers WHERE enabled = 1`).Scan(&on); err != nil {
			return err
		}
		if on > 0 {
			return ErrProviderOn
		}
		res, err := tx.Exec(`DELETE FROM meta WHERE key = ?`, settingPrefix+teamsSetting)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		if _, err := tx.Exec(`UPDATE shares SET grant_gen = COALESCE(grant_gen, 0) + 1`); err != nil {
			return err
		}
		return resetGrantees(tx, now)
	})
}
