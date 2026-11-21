package metadb

import (
	"database/sql"
	"errors"
)

// ProviderPasswordMarker is the password hash of an account that signs in
// only through a company login. It is not a bcrypt hash, so no password
// matches it (Authenticate answers ErrBadCredentials after the same work a
// wrong password costs).
const ProviderPasswordMarker = "!provider"

// ErrProviderBound is a password, invite or role change refused because the
// account signs in through a company login.
var ErrProviderBound = errors.New("account signs in with a company login")

// ProviderBoundError is ErrProviderBound carrying the label of the provider
// the account is bound to, so a route can name it. errors.Is matches
// ErrProviderBound.
type ProviderBoundError struct{ Label string }

func (e *ProviderBoundError) Error() string        { return ErrProviderBound.Error() }
func (e *ProviderBoundError) Is(target error) bool { return target == ErrProviderBound }

// SlackOnly reports whether the account's password hash is the marker: the
// account has no password of its own. The name is the first provider's; it
// means provider-only.
func (u User) SlackOnly() bool { return u.PasswordHash == ProviderPasswordMarker }

// boundTx reports whether the account has an identity at a company login.
func boundTx(tx *sql.Tx, name string) (bool, error) {
	var one int
	err := tx.QueryRow(`SELECT 1 FROM user_identities WHERE username = ? LIMIT 1`, name).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// refuseBound answers a *ProviderBoundError when name is a bound,
// non-admin account holding the marker, and nil otherwise (an unknown name
// included: the caller's own lookup answers that).
func refuseBound(tx *sql.Tx, name string) error {
	var hash, role string
	err := tx.QueryRow(`SELECT password_hash, role FROM users WHERE username = ?`, name).Scan(&hash, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return refuseBoundRow(tx, name, hash, role)
}

// refuseBoundRow is refuseBound for an account whose hash and role the caller
// has already read.
func refuseBoundRow(tx *sql.Tx, name, hash, role string) error {
	if hash != ProviderPasswordMarker || role == RoleAdmin {
		return nil
	}
	bound, err := boundTx(tx, name)
	if err != nil || !bound {
		return err
	}
	var label string
	err = tx.QueryRow(`SELECT p.label FROM user_identities i JOIN login_providers p ON p.id = i.provider_id
		WHERE i.username = ? ORDER BY i.bound_at LIMIT 1`, name).Scan(&label)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return &ProviderBoundError{Label: label}
}

// refuseMarkerAdmin refuses a write that leaves name an administrator able
// to sign in while it holds the marker and no password arrives in the same
// write (a promotion, or its sign-in turned back on): an administrator
// always has a password of its own. The refusal carries the provider's
// label when the account is bound, and is the bare ErrProviderBound
// otherwise.
func refuseMarkerAdmin(tx *sql.Tx, name string) error {
	var hash string
	err := tx.QueryRow(`SELECT password_hash FROM users WHERE username = ?`, name).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if hash != ProviderPasswordMarker {
		return nil
	}
	if err := refuseBoundRow(tx, name, hash, RoleUser); err != nil {
		return err
	}
	return ErrProviderBound
}

// dropDemotedPassword replaces the password of an administrator bound to a
// company login with the marker, as its demotion to a user is written: a
// bound non-administrator signs in with the company login alone (an edit
// that also sets a password is refused, refuseDemotedPassword). An
// unbound account, one that is not an administrator, one already holding
// the marker and one bound only to a login that is off are left as they
// are: while its login is off the account keeps the password, as an account
// linked then does, until turning the login on drops it
// (SetProviderEnabled). Its tokens stay, and an unspent invite is cleared.
// Runs inside tx.
func dropDemotedPassword(tx *sql.Tx, name string) error {
	var hash, role string
	err := tx.QueryRow(`SELECT password_hash, role FROM users WHERE username = ?`, name).Scan(&hash, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if role != RoleAdmin || hash == ProviderPasswordMarker {
		return nil
	}
	var on bool
	if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM user_identities i JOIN login_providers p ON p.id = i.provider_id
		WHERE i.username = ? AND p.enabled)`, name).Scan(&on); err != nil || !on {
		return err
	}
	if _, err := tx.Exec(`UPDATE users SET password_hash = ? WHERE username = ?`, ProviderPasswordMarker, name); err != nil {
		return err
	}
	return clearInvite(tx, name)
}

// refuseDemotedPassword refuses a demotion that sets a password for an
// administrator bound to a company login that is on: a bound
// non-administrator signs in with the company login alone, so the edit
// cannot both demote the account and give it a password. The refusal
// carries that login's label. An unbound account, one that is not an
// administrator and one bound only to a login that is off are not refused.
// Runs inside tx.
func refuseDemotedPassword(tx *sql.Tx, name string) error {
	var role string
	err := tx.QueryRow(`SELECT role FROM users WHERE username = ?`, name).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && role != RoleAdmin) {
		return nil
	}
	if err != nil {
		return err
	}
	var label string
	err = tx.QueryRow(`SELECT p.label FROM user_identities i JOIN login_providers p ON p.id = i.provider_id
		WHERE i.username = ? AND p.enabled ORDER BY i.bound_at LIMIT 1`, name).Scan(&label)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return &ProviderBoundError{Label: label}
}

// DemotedPasswordRefusal answers what demoting name in an edit that also
// sets its password would be refused for (refuseDemotedPassword), so a
// caller can ask before spending anything; nil when it would not be.
func (db *DB) DemotedPasswordRefusal(name string) error {
	return db.read(func(tx *sql.Tx) error { return refuseDemotedPassword(tx, name) })
}

// MarkerAdminRefusal answers what leaving name an administrator able to
// sign in without giving it a password would be refused for
// (refuseMarkerAdmin), so a caller can ask before spending anything; nil
// when it would not be.
func (db *DB) MarkerAdminRefusal(name string) error {
	return db.read(func(tx *sql.Tx) error { return refuseMarkerAdmin(tx, name) })
}

// HasIdentity reports whether the account has an identity at a company
// login.
func (db *DB) HasIdentity(name string) (bound bool, err error) {
	err = db.read(func(tx *sql.Tx) error { bound, err = boundTx(tx, name); return err })
	return bound, err
}
