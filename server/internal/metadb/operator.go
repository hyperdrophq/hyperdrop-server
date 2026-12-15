package metadb

import (
	"database/sql"
	"errors"
	"time"
)

// tableExists reports whether the volume holds the table: a volume opened
// as is may predate it.
func tableExists(tx *sql.Tx, name string) (bool, error) {
	var n int
	err := tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&n)
	return n > 0, err
}

// RescuePassword sets name's password the way an operator holding the box
// does (the setpassword subcommand), revoking every token: as SetPassword,
// refused with ErrProviderBound for a non-administrator that signs in with a
// company login alone and with ErrSignInOff for a non-administrator whose
// sign-in is off, except that an administrator whose sign-in is off has it
// turned back on in the same write. The operator's rescue is the way back in
// for an administrator who has no other.
func (db *DB) RescuePassword(name, password string) error {
	return db.write(func(tx *sql.Tx) error { return rescuePassword(tx, name, password) })
}

// rescuePassword is RescuePassword inside tx.
func rescuePassword(tx *sql.Tx, name, password string) error {
	var role string
	err := tx.QueryRow(`SELECT role FROM users WHERE username = ?`, name).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUserNotFound
	}
	if err != nil {
		return err
	}
	if role == RoleAdmin {
		off, err := signInOffAtTx(tx, name)
		if err != nil {
			return err
		}
		if off != nil {
			if err := setSignInOff(tx, name, false, true, time.Now()); err != nil {
				return err
			}
		}
	}
	return setPassword(tx, name, password, true)
}

// SignOutCompanyAccounts deletes every device token and web session of every
// account with an identity at a company login, administrators included, and
// every device link of theirs not yet collected, and answers how many tokens
// and sessions it deleted. The accounts, their passwords and their
// identities stay. A volume without the identities table has none to sign
// out.
func (db *DB) SignOutCompanyAccounts() (signedOut int, err error) {
	err = db.write(func(tx *sql.Tx) error {
		bound, err := tableExists(tx, "user_identities")
		if err != nil || !bound {
			return err
		}
		res, err := tx.Exec(`DELETE FROM tokens WHERE username IN (SELECT username FROM user_identities)`)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		signedOut = int(n)
		links, err := tableExists(tx, "device_links")
		if err != nil || !links {
			return err
		}
		_, err = tx.Exec(`DELETE FROM device_links WHERE state IN (` + liveLinkStates + `)
			AND username IN (SELECT username FROM user_identities)`)
		return err
	})
	return signedOut, err
}
