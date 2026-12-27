package metadb

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// A web session is a browser's sign-in: a row in tokens with kind 'web', so
// it is listed among the account's signed-in devices, revocable there, and
// revoked by a password change like any device. It is never a bearer token,
// on this server or on a release that knows nothing of it: its value has its
// own prefix and its row stores WebSessionHash, a domain-separated hash, so
// the bearer lookup (TokenHash, the plain SHA-256) never matches it, and
// UserByToken also refuses any row of kind 'web'. Only the cookie path
// computes the web hash.
//
// A public session ends WebIdle after its last use or WebAbsolute after its
// sign-in, whichever comes first; a kept one ends WebKeepFor after its last
// use, or, when limited, LimitedWebIdle after its last use or LimitedWebFor
// after its sign-in (sessionlimit.go). An expired row is deleted by the
// lookup that finds it, and by PruneWebSessions.

// WebTokenPrefix starts every web session's raw value.
const WebTokenPrefix = "hd_w_"

// TokenKindWeb is a web session's kind.
const TokenKindWeb = "web"

const (
	// WebIdle is how long a public session lives without a use.
	WebIdle = 30 * time.Minute
	// WebAbsolute is how long a public session lives at most.
	WebAbsolute = 12 * time.Hour
	// WebKeepFor is how long a kept session lives after its last use.
	WebKeepFor = 30 * 24 * time.Hour
	// webTouchEvery bounds how often a use moves a session's deadlines: a
	// lookup writes them only when they are at least this much behind.
	webTouchEvery = time.Minute
)

// WebSessionLimits are a session's idle and absolute limits.
func WebSessionLimits(keep bool) (idle, absolute time.Duration) {
	if keep {
		return WebKeepFor, WebKeepFor
	}
	return WebIdle, WebAbsolute
}

// WebSessionHash is what the database keeps of a web session's value.
func WebSessionHash(raw string) string {
	sum := sha256.Sum256([]byte("hyperdrop-web-session\n" + raw))
	return hex.EncodeToString(sum[:])
}

// webEnd is how a web session being minted ends beyond its keep: Limited
// holds it to the limited limits with a fixed end (sessionlimit.go), and By,
// when set, is the latest it may end, its approver's end, which also makes
// it limited.
type webEnd struct {
	Limited bool
	By      *time.Time
}

// mintWebSessionTx stores a new web session for name, signed in at
// signedIn and with its limits counted from now, ending as end says, and
// answers its raw value, the only moment it exists. Runs inside tx; the
// account's trim (trimTokens) counts it like any device.
func mintWebSessionTx(tx *sql.Tx, name, label string, keep bool, end webEnd, signedIn, now time.Time) (string, error) {
	if err := refuseSignInOff(tx, name); err != nil {
		return "", err
	}
	limited := end.Limited || end.By != nil
	idle, absolute, fixed := webLimits(keep, limited)
	// A kept unlimited session's limit slides with its use; any other counts
	// from its sign-in, which a replacement session (a password change)
	// carries over.
	expires := now.Add(absolute)
	if fixed {
		expires = signedIn.Add(absolute)
	}
	if end.By != nil && end.By.Before(expires) {
		expires = *end.By
	}
	var mark any
	if limited {
		mark = 1
	}
	raw, id := WebTokenPrefix+randomHex(32), randomHex(8)
	if _, err := tx.Exec(`INSERT INTO tokens(id, username, sha256, label, created_at, kind, idle_until, expires_at, keep, limited)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, name, WebSessionHash(raw), clampLabel(label), toNS(secs(signedIn)), TokenKindWeb,
		toNS(now.Add(idle)), toNS(expires), keep, mark); err != nil {
		return "", err
	}
	return raw, trimTokens(tx, name, now, []string{id})
}

// MintWebSession mints a web session for an existing account.
func (db *DB) MintWebSession(name, label string, keep bool, now time.Time) (raw string, err error) {
	err = db.write(func(tx *sql.Tx) error {
		if _, err := scanUser(tx, name); err != nil {
			return err
		}
		raw, err = mintWebSessionTx(tx, name, label, keep, webEnd{}, now, now)
		return err
	})
	return
}

// MintWebSessionIfPasswordIs is MintTokenIfPasswordIs for a web session: the
// password hash and the second factor are checked in the transaction that
// mints it, and the session is marked SignInMethodPassword.
func (db *DB) MintWebSessionIfPasswordIs(name, label, passwordHash, code string, keep bool, now time.Time) (string, error) {
	return db.mintIfPasswordIs(name, passwordHash, code, now, func(tx *sql.Tx) (string, error) {
		raw, err := mintWebSessionTx(tx, name, label, keep, webEnd{}, now, now)
		if err != nil {
			return "", err
		}
		_, err = tx.Exec(`UPDATE tokens SET sign_in_method = ? WHERE sha256 = ?`, SignInMethodPassword, WebSessionHash(raw))
		return raw, err
	})
}

// MintWebSessionApprovedBy mints the public web session a phone approved
// for account name, answering the account and the session's raw value. The
// approving device token approverID must still be one of the account's
// device tokens, not ended at now and not one a phone signed in
// (ErrNoSuchToken otherwise: it was signed out, or the password changed,
// since the approval, or it may approve nothing, as MintDesktopSignIn
// refuses it), the account active (ErrInactive) and, when the pushed
// directory of the login it is bound to is active, assigned there
// (accountAssignedTx: ErrNotAssigned), all read in the transaction that
// mints, which records the approver as the session's
// via_token. A session approved by a device token with an end is limited
// and ends no later (approverEnd).
func (db *DB) MintWebSessionApprovedBy(name, approverID, label string, now time.Time) (u User, raw string, err error) {
	err = db.write(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM tokens WHERE id = ? AND username = ? AND kind IS NULL
			AND sign_in_method IS NOT ?`, approverID, name, SignInMethodPhone).Scan(&n); err != nil {
			return err
		}
		end, ended, err := approverEnd(tx, approverID, now)
		if err != nil {
			return err
		}
		if n == 0 || ended {
			return ErrNoSuchToken
		}
		if u, err = scanUser(tx, name); err != nil {
			return err
		}
		if !u.Active(now) {
			return ErrInactive
		}
		if err := accountAssignedTx(tx, u); err != nil {
			return err
		}
		if raw, err = mintWebSessionTx(tx, name, label, false, webEnd{By: end}, now, now); err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE tokens SET via_token = ?1, sign_in_method = ?2,
			approved_by_label = (SELECT label FROM tokens WHERE id = ?1) WHERE sha256 = ?3`,
			approverID, SignInMethodApproved, WebSessionHash(raw)); err != nil {
			return err
		}
		u, err = scanUser(tx, name)
		return err
	})
	if err != nil {
		return User{}, "", err
	}
	return u, raw, nil
}

// MintWebHandoffSession mints the public web session the account's device
// token deviceID opened in a browser (a hand-off), answering the account and
// the session's raw value. deviceID must still be one of the account's
// device tokens (not a web session or an AI app's connection) and not ended
// at now (ErrNoSuchToken otherwise: it was signed out, or the password
// changed, since the hand-off was asked for), the account active
// (ErrInactive) and, when the pushed directory of the login it is bound to
// is active, assigned there (accountAssignedTx: ErrNotAssigned), all read in
// the transaction that mints. A computer a phone signed in may open one,
// since a session approves nothing. The session records deviceID as its
// via_token, so a revoke of that device ends it (RevokeTokenCascade), and its
// label as approved_by_label; its sign_in_method is SignInMethodHandoff. A
// session opened by a device token with an end is limited and ends no later
// (approverEnd).
func (db *DB) MintWebHandoffSession(name, deviceID, label string, now time.Time) (u User, raw string, err error) {
	err = db.write(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM tokens WHERE id = ? AND username = ? AND kind IS NULL`,
			deviceID, name).Scan(&n); err != nil {
			return err
		}
		end, ended, err := approverEnd(tx, deviceID, now)
		if err != nil {
			return err
		}
		if n == 0 || ended {
			return ErrNoSuchToken
		}
		if u, err = scanUser(tx, name); err != nil {
			return err
		}
		if !u.Active(now) {
			return ErrInactive
		}
		if err := accountAssignedTx(tx, u); err != nil {
			return err
		}
		if raw, err = mintWebSessionTx(tx, name, label, false, webEnd{By: end}, now, now); err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE tokens SET via_token = ?1, sign_in_method = ?2,
			approved_by_label = (SELECT label FROM tokens WHERE id = ?1) WHERE sha256 = ?3`,
			deviceID, SignInMethodHandoff, WebSessionHash(raw)); err != nil {
			return err
		}
		u, err = scanUser(tx, name)
		return err
	})
	if err != nil {
		return User{}, "", err
	}
	return u, raw, nil
}

// SetPasswordMintingWebSession is SetPassword for a change made from a web
// session: every token and session of the account is revoked and a new web
// session with label and keep is minted for the browser, in one
// transaction, so the change never leaves the browser signed out. The new
// session keeps signedIn, the calling session's sign-in time, as a device's
// replacement token keeps its own (SetPasswordMintingToken), since the device
// list's age rule reads it. limitedUntil is the calling session's end when
// it is limited, nil otherwise: the new session is then limited too and ends
// no later.
func (db *DB) SetPasswordMintingWebSession(name, password, label string, keep bool, signedIn, now time.Time,
	limitedUntil *time.Time) (raw string, err error) {
	err = db.write(func(tx *sql.Tx) error {
		if err := setPassword(tx, name, password, true); err != nil {
			return err
		}
		raw, err = mintWebSessionTx(tx, name, label, keep, webEnd{By: limitedUntil}, signedIn, now)
		return err
	})
	return
}

// UserByWebSession resolves a web session's raw value at now to its account
// and its own row. A session past its idle or absolute limit is deleted and
// answers ErrBadCredentials, like an unknown one. With touch (a request the
// user made, not a background poll) a use moves the idle limit, and a kept
// unlimited session's absolute limit with it, once they are webTouchEvery
// behind (touchWebSessionTx); a fixed absolute limit is an end no use moves
// or passes. The last-used stamp and the client header are kept as
// UserByToken keeps them. Every write is best-effort bookkeeping in one transaction.
func (db *DB) UserByWebSession(raw string, client ClientInfo, now time.Time, touch bool) (User, Token, error) {
	if !strings.HasPrefix(raw, WebTokenPrefix) {
		return User{}, Token{}, ErrBadCredentials
	}
	h := WebSessionHash(raw)
	var u User
	var idleUntil, expiresAt, lastUsed sql.NullInt64
	var keep, limited bool
	var storedVersion string
	expired := false
	err := db.read(func(tx *sql.Tx) error {
		var name string
		if err := tx.QueryRow(`SELECT username, idle_until, expires_at, coalesce(keep, 0), coalesce(limited, 0), last_used_at,
			client_version FROM tokens WHERE sha256 = ? AND kind = ?`, h, TokenKindWeb).
			Scan(&name, &idleUntil, &expiresAt, &keep, &limited, &lastUsed, &storedVersion); err != nil {
			return err
		}
		if !idleUntil.Valid || !expiresAt.Valid || !now.Before(fromNS(idleUntil.Int64)) || !now.Before(fromNS(expiresAt.Int64)) {
			expired = true
			return nil
		}
		var err error
		u, err = scanUser(tx, name)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, ErrUserNotFound) {
		return User{}, Token{}, ErrBadCredentials
	}
	if err != nil {
		return User{}, Token{}, err
	}
	if expired {
		_ = db.write(func(tx *sql.Tx) error {
			_, err := tx.Exec(`DELETE FROM tokens WHERE sha256 = ? AND kind = ?`, h, TokenKindWeb)
			return err
		})
		return User{}, Token{}, ErrBadCredentials
	}
	if !u.Active(now) {
		return User{}, Token{}, ErrInactive
	}
	seen := webSeen{keep: keep, limited: limited, idleUntil: fromNS(idleUntil.Int64)}
	extend := touch && seen.due(now)
	use := useAt(now, lastUsed, storedVersion, client)
	var moved webMove
	if extend || use.due() {
		_ = db.write(func(tx *sql.Tx) error {
			if extend {
				var err error
				if moved, err = touchWebSessionTx(tx, h, seen, now); err != nil {
					return err
				}
			}
			return use.record(tx, h)
		})
	}
	tok := patchToken(&u, h, func(t *Token) {
		if moved.done {
			t.IdleUntil, t.ExpiresAt, t.Slid = moved.idleUntil, moved.expiresAt, moved.slid
		}
		use.apply(t)
	})
	return u, tok, nil
}

// webSeen is what a lookup read of a web session's row: its keep, its
// limited mark and its idle limit.
type webSeen struct {
	keep, limited bool
	idleUntil     time.Time
}

// due reports whether a use at now moves the idle limit of a session as
// seen: it is at least webTouchEvery behind.
func (s webSeen) due(now time.Time) bool {
	idle, _, _ := webLimits(s.keep, s.limited)
	return s.idleUntil.Before(now.Add(idle - webTouchEvery))
}

// webMove is what touchWebSessionTx wrote: done when it wrote, the row's
// limits after it, and slid when the absolute limit moved too.
type webMove struct {
	done                 bool
	idleUntil, expiresAt time.Time
	slid                 bool
}

// touchWebSessionTx moves the limits of the web session whose hash is h for
// a use at now, by the rule of the session as seen. The update matches the
// row only while its keep and limited mark are still what seen says, so a
// transaction that limited the session since the read (limitSignInsTx)
// leaves the touch writing nothing, and the next use decides afresh. A kept
// unlimited session's idle and absolute limits slide together; any other
// session's idle limit moves and never past its absolute limit, which is a
// fixed end no use moves. Runs inside tx.
func touchWebSessionTx(tx *sql.Tx, h string, seen webSeen, now time.Time) (webMove, error) {
	idle, _, fixed := webLimits(seen.keep, seen.limited)
	q := `UPDATE tokens SET idle_until = ?1, expires_at = ?1
		WHERE sha256 = ?2 AND kind = ?3 AND coalesce(keep, 0) = ?4 AND coalesce(limited, 0) = ?5 AND expires_at IS NOT NULL
		RETURNING idle_until, expires_at`
	if fixed {
		q = `UPDATE tokens SET idle_until = CASE WHEN expires_at < ?1 THEN expires_at ELSE ?1 END
		WHERE sha256 = ?2 AND kind = ?3 AND coalesce(keep, 0) = ?4 AND coalesce(limited, 0) = ?5 AND expires_at IS NOT NULL
		RETURNING idle_until, expires_at`
	}
	var idleUntil, expiresAt int64
	err := tx.QueryRow(q, toNS(now.Add(idle)), h, TokenKindWeb, seen.keep, seen.limited).Scan(&idleUntil, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return webMove{}, nil
	}
	if err != nil {
		return webMove{}, err
	}
	return webMove{done: true, idleUntil: fromNS(idleUntil), expiresAt: fromNS(expiresAt), slid: !fixed}, nil
}

// ElevateWebSession lets the account's web session tokenID make admin
// changes until until, answering ErrNoSuchToken when tokenID names none of
// the account's web sessions.
func (db *DB) ElevateWebSession(name, tokenID string, until time.Time) error {
	return db.write(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE tokens SET elevated_until = ? WHERE username = ? AND id = ? AND kind = ?`,
			toNS(until), name, tokenID, TokenKindWeb)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNoSuchToken
		}
		return nil
	})
}

// EndWebSession deletes the web session whose value is raw, whatever its
// limits or its account's state say; a value that names none ends nothing.
func (db *DB) EndWebSession(raw string) error {
	_, _, err := db.EndWebSessionOf(raw)
	return err
}

// EndWebSessionOf is EndWebSession answering the account the session
// belonged to and its label, both "" when raw named none.
func (db *DB) EndWebSessionOf(raw string) (name, label string, err error) {
	if !strings.HasPrefix(raw, WebTokenPrefix) {
		return "", "", nil
	}
	err = db.write(func(tx *sql.Tx) error {
		err := tx.QueryRow(`DELETE FROM tokens WHERE sha256 = ? AND kind = ? RETURNING username, coalesce(label, '')`,
			WebSessionHash(raw), TokenKindWeb).Scan(&name, &label)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	return name, label, err
}

// RevokeWebSessions deletes every account's web sessions and answers how
// many, leaving every device token.
func (db *DB) RevokeWebSessions() (n int, err error) {
	return db.deleteWebSessions(`kind = ?`, TokenKindWeb)
}

// PruneWebSessions deletes the web sessions past their idle or absolute
// limit at now and answers how many.
func (db *DB) PruneWebSessions(now time.Time) (int, error) {
	return db.deleteWebSessions(`kind = ?1 AND (idle_until IS NULL OR idle_until <= ?2 OR expires_at IS NULL OR expires_at <= ?2)`,
		TokenKindWeb, toNS(now))
}

// deleteWebSessions deletes the token rows the condition where selects and
// answers how many.
func (db *DB) deleteWebSessions(where string, args ...any) (int, error) {
	return db.execCount(`DELETE FROM tokens WHERE `+where, args...)
}
