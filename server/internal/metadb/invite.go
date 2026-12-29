package metadb

import (
	"database/sql"
	"errors"
	"time"
)

// An invite is a one-time sign-in for an account: minted when the account
// is created or its password is reset, handed to the person in the invite,
// and spent by the first device that presents it, which gets a device token
// the way a login does. The raw invite is answered once and never stored;
// the row keeps its hash and its expiry, one invite per account, the newer
// replacing the older. A password change of any kind clears it, so an
// invite never outlives the password it was sent with, and so do the
// confirmation of a second factor and the clearing of a confirmed one. An
// invite minted after a factor is cleared is spendable. A sign-in with the password leaves it.

// InviteTTL is how long an unspent invite stays valid.
const InviteTTL = 7 * 24 * time.Hour

// ErrInviteInvalid is an invite that is unknown, spent, expired, or whose
// account is gone: one answer, so a guess learns nothing.
var ErrInviteInvalid = errors.New("this sign-in link is not valid any more")

// ErrInviteNeedsSecondFactor refuses to spend an invite on an account with
// a confirmed second factor: a one-time link must not be the way around it.
var ErrInviteNeedsSecondFactor = errors.New("this account has two-factor authentication: sign in with the password and a code")

// mintInvite writes a fresh invite for name and answers the raw value.
func mintInvite(tx *sql.Tx, name string, now time.Time) (string, error) {
	raw := "hd_i_" + randomHex(32)
	res, err := tx.Exec(`UPDATE users SET invite_hash = ?, invite_expires_at = ? WHERE username = ?`,
		TokenHash(raw), toNS(now.Add(InviteTTL)), name)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", ErrUserNotFound
	}
	return raw, nil
}

// clearInvite forgets any invite the account holds.
func clearInvite(tx *sql.Tx, name string) error {
	_, err := tx.Exec(`UPDATE users SET invite_hash = NULL, invite_expires_at = NULL WHERE username = ?`, name)
	return err
}

// MintInvite issues a one-time sign-in for name, replacing any it held.
func (db *DB) MintInvite(name string) (raw string, err error) {
	err = db.write(func(tx *sql.Tx) error {
		if err := refuseBound(tx, name); err != nil {
			return err
		}
		if err := refuseSignInOff(tx, name); err != nil {
			return err
		}
		raw, err = mintInvite(tx, name, time.Now())
		return err
	})
	return
}

// SpendInvite exchanges a raw invite for a device token, once: the invite
// is cleared in the same transaction that mints the token, so two devices
// presenting it at once cannot both sign in. Refused for an account that
// signs in through a company login (ErrProviderBound), for an account with a
// confirmed second factor, for one whose sign-in is off (ErrSignInOff), for one that is disabled or expired, and for an
// invite that is unknown, spent or past its expiry.
func (db *DB) SpendInvite(raw, label string, now time.Time) (u User, token string, err error) {
	err = db.write(func(tx *sql.Tx) error {
		var name string
		var expires int64
		err := tx.QueryRow(`SELECT username, invite_expires_at FROM users WHERE invite_hash = ?`,
			TokenHash(raw)).Scan(&name, &expires)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !now.Before(fromNS(expires))) {
			return ErrInviteInvalid
		}
		if err != nil {
			return err
		}
		if u, err = scanUser(tx, name); err != nil {
			return err
		}
		if err := refuseBoundRow(tx, name, u.PasswordHash, u.Role); err != nil {
			return err
		}
		if u.SignInOffAt != nil {
			return ErrSignInOff
		}
		if u.TwoFactorEnabled() {
			return ErrInviteNeedsSecondFactor
		}
		if !u.Active(now) {
			return ErrInactive
		}
		if err := clearInvite(tx, name); err != nil {
			return err
		}
		token, err = insertToken(tx, name, label, now)
		return err
	})
	if err != nil {
		return User{}, "", err
	}
	return u, token, nil
}
