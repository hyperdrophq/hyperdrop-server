package metadb

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// CanSignIn reports whether the account may sign in at now: it is active
// and its sign-in is not turned off. Active alone stays true for an account
// whose sign-in is off, so its share links keep working.
func (u User) CanSignIn(now time.Time) bool { return u.Active(now) && u.SignInOffAt == nil }

// noSuchColumn reports a query that named a column a volume opened as is
// lacks (the additive columns only the serving open adds).
func noSuchColumn(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no such column")
}

// signInOffAtTx reads when name's sign-in was turned off: nil when it is on,
// when the row predates the column or when the volume lacks the column.
func signInOffAtTx(tx *sql.Tx, name string) (*time.Time, error) {
	var off sql.NullInt64
	err := tx.QueryRow(`SELECT sign_in_off_at FROM users WHERE username = ?`, name).Scan(&off)
	if errors.Is(err, sql.ErrNoRows) || noSuchColumn(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !off.Valid {
		return nil, nil
	}
	t := fromNS(off.Int64)
	return &t, nil
}

// refuseSignInOff answers ErrSignInOff when name's sign-in is off, and nil
// for an account that is on or unknown (the caller's own lookup answers
// that). Every credential mint runs it inside its transaction.
func refuseSignInOff(tx *sql.Tx, name string) error {
	off, err := signInOffAtTx(tx, name)
	if err != nil {
		return err
	}
	if off != nil {
		return ErrSignInOff
	}
	return nil
}

// SetSignInOff turns an account's sign-in off or back on (setSignInOff).
func (db *DB) SetSignInOff(name string, off bool, now time.Time) error {
	return db.write(func(tx *sql.Tx) error {
		if _, err := scanUser(tx, name); err != nil {
			return err
		}
		return setSignInOff(tx, name, off, now)
	})
}

// setSignInOff turns an existing account's sign-in off or back on. Runs
// inside tx.
//
// Off deletes every token and web session of the account, replaces its
// password hash with ProviderPasswordMarker (so a server rolled back to a
// release that ignores the column cannot let the person in) and clears any
// unspent invite, and records now; an account already off is left as it
// is. It is refused with ErrLastAdmin when it would leave no active
// administrator able to sign in. The account stays active, so its share
// links keep serving.
//
// On clears the column and nothing else: the account holds the marker until
// an invite or a password gives it a way in.
func setSignInOff(tx *sql.Tx, name string, off bool, now time.Time) error {
	if !off {
		_, err := tx.Exec(`UPDATE users SET sign_in_off_at = NULL WHERE username = ?`, name)
		return err
	}
	already, err := signInOffAtTx(tx, name)
	if err != nil || already != nil {
		return err
	}
	return keepsAnAdmin(tx, func() error {
		if _, err := tx.Exec(`UPDATE users SET sign_in_off_at = ?, password_hash = ? WHERE username = ?`,
			toNS(now), ProviderPasswordMarker, name); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM tokens WHERE username = ?`, name); err != nil {
			return err
		}
		return clearInvite(tx, name)
	})
}
