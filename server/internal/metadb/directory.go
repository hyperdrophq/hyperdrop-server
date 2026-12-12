package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// A company login's directory answers who is still in the company. Its state
// is stored on the login (login_providers.directory_state): none (NULL), a
// directory set up and filling (DirectoryConnecting), or the authority on who
// is a member (DirectoryActive). While it is active nothing needs a sign-in
// the login made to end on a schedule, since the directory says when a person
// leaves; in every other state those sign-ins end as sessionlimit.go says.
// setDirectoryStateTx is the one transition, and it moves the ends with the
// state in the same write.

const (
	// DirectoryConnecting is a directory set up and filling, not yet the
	// authority on who is a member.
	DirectoryConnecting = "connecting"
	// DirectoryActive is a directory that is the authority on who is a
	// member.
	DirectoryActive = "active"
)

// SetDirectoryState writes the directory state of the login id at now: ""
// (none), DirectoryConnecting or DirectoryActive (setDirectoryStateTx). An
// unknown login is ErrNoSuchProvider.
func (db *DB) SetDirectoryState(id, state string, now time.Time) error {
	return db.write(func(tx *sql.Tx) error { return setDirectoryStateTx(tx, id, state, now) })
}

// setDirectoryStateTx writes the directory state of the login id, and moves
// the ends of the sign-ins the login made with it: from any other state into
// DirectoryActive they lose their ends (unlimitLoginSignInsTx); from
// DirectoryActive into any other they are given ends counted from now
// (limitLoginSignInsTx). A move to or from none clears the directory's
// match step (SCIMMatchDone), so a new directory owes its own. The state it
// already has writes nothing. A state
// other than "", DirectoryConnecting and DirectoryActive is an error, an
// unknown login ErrNoSuchProvider. Runs inside tx.
func setDirectoryStateTx(tx *sql.Tx, id, state string, now time.Time) error {
	switch state {
	case "", DirectoryConnecting, DirectoryActive:
	default:
		return fmt.Errorf("metadb: unknown directory state %q", state)
	}
	var cur sql.NullString
	err := tx.QueryRow(`SELECT directory_state FROM login_providers WHERE id = ?`, id).Scan(&cur)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoSuchProvider
	}
	if err != nil {
		return err
	}
	if cur.String == state {
		return nil
	}
	if _, err := tx.Exec(`UPDATE login_providers SET directory_state = ? WHERE id = ?`, nullIfEmpty(state), id); err != nil {
		return err
	}
	if cur.String == "" || state == "" {
		if _, err := tx.Exec(`UPDATE login_providers SET scim_match_done = NULL WHERE id = ?`, id); err != nil {
			return err
		}
	}
	switch {
	case state == DirectoryActive:
		return unlimitLoginSignInsTx(tx, id, now)
	case cur.String == DirectoryActive:
		return limitLoginSignInsTx(tx, id, now)
	}
	return nil
}

// madeByLogin is a WITH clause naming, as made(id), the sign-ins the login
// ?1 made: every token of an account bound to it that holds the password
// marker (?2); of a bound account with a password of its own, the tokens
// the login signed in (sign_in_method ?3); and every token one of those
// approved (via_token), followed transitively.
const madeByLogin = `WITH RECURSIVE made(id) AS (
	SELECT t.id FROM tokens t JOIN users u ON u.username = t.username
	WHERE u.username IN (SELECT username FROM user_identities WHERE provider_id = ?1)
		AND (u.password_hash = ?2 OR t.sign_in_method IS ?3)
	UNION
	SELECT t.id FROM tokens t JOIN made m ON t.via_token = m.id)`

// madeArgs are madeByLogin's parameters for the login providerID.
func madeArgs(providerID string) []any {
	return []any{providerID, ProviderPasswordMarker, SignInMethodProvider}
}

// limitLoginSignInsTx gives every sign-in the login providerID made
// (madeByLogin) an end counted from now, as limitSignInsTx gives an
// account's. Runs inside tx.
func limitLoginSignInsTx(tx *sql.Tx, providerID string, now time.Time) error {
	return limitTokensTx(tx, madeByLogin, "id IN (SELECT id FROM made)", madeArgs(providerID), now)
}

// unlimitLoginSignInsTx takes the scheduled ends off the sign-ins the login
// providerID made (madeByLogin) that have not ended at now, and leaves an
// ended one as it is: a device token or an agent connection whose end is
// still ahead loses it; a
// limited web session still inside both of its limits loses the limited
// mark, and a kept one is held to the limits of an unlimited kept session
// counted from its last use (or its sign-in, when it has none), never ending
// sooner than it did. A public session keeps its own limits. Runs inside tx.
func unlimitLoginSignInsTx(tx *sql.Tx, providerID string, now time.Time) error {
	if _, err := tx.Exec(madeByLogin+` UPDATE tokens SET expires_at = NULL
		WHERE (kind IS NULL OR kind = ?5) AND expires_at > ?4 AND id IN (SELECT id FROM made)`,
		append(madeArgs(providerID), toNS(now), TokenKindAgent)...); err != nil {
		return err
	}
	idle, _, _ := webLimits(true, false)
	_, err := tx.Exec(madeByLogin+` UPDATE tokens SET limited = NULL,
		expires_at = CASE WHEN coalesce(keep, 0) = 1
			THEN max(expires_at, idle_until, coalesce(last_used_at, created_at) + ?6) ELSE expires_at END,
		idle_until = CASE WHEN coalesce(keep, 0) = 1
			THEN max(expires_at, idle_until, coalesce(last_used_at, created_at) + ?6) ELSE idle_until END
		WHERE kind = ?5 AND coalesce(limited, 0) = 1 AND expires_at > ?4 AND idle_until > ?4
			AND id IN (SELECT id FROM made)`,
		append(madeArgs(providerID), toNS(now), TokenKindWeb, int64(idle))...)
	return err
}
