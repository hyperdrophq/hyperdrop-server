package metadb

import (
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"time"
)

// A sign-in a company login with no directory to ask vouched for ends on a
// schedule, since nothing else would notice the person left. Whether a
// sign-in is limited is decided when it is minted, or when its account is
// bound to such a login, and written on its row:
//
//   - a device token, and an AI app's connection (agentconnections.go),
//     ends LimitedDeviceFor after its mint (expires_at; one with none
//     never ends);
//   - a web session is marked limited (tokens.limited = 1) and its
//     expires_at is a fixed end no use moves: LimitedWebFor after its
//     sign-in for a kept one, which ends LimitedWebIdle after its last use
//     too, and its ordinary, shorter limits for a public one;
//   - a sign-in another one approved (a computer or a browser a phone
//     approved, a phone added through a device link) ends no later than its
//     approver (approverEnd), and a web session so approved is limited;
//   - an account whose password a bind replaces with the marker at a login
//     whose sign-ins are limited has every sign-in it already holds given
//     an end counted from the bind (limitSignInsTx).
//   - a login whose directory becomes active takes the ends off the
//     sign-ins it made that have not ended, and one whose directory stops
//     being active gives them ends counted from then (directory.go).
//
// An ended sign-in is absent to every lookup, push target, device count
// and listing (Token.Ended); an ended device token's row is deleted by the
// bearer lookup that finds it and by PruneEndedTokens.

// LimitedBy answers whether a sign-in the login vouched for ends on a
// schedule. A mint, and a bind that drops the password (BindIdentity), ask
// it of the login as their own transaction reads it (limitedTx), so a
// directory activated, deactivated or revoked while the sign-in or the bind
// was under way decides what they make.
type LimitedBy func(LoginProvider) bool

// limitedTx asks by of the login providerID as tx reads it; a nil by
// answers false. Runs inside tx.
func limitedTx(tx *sql.Tx, providerID string, by LimitedBy) (bool, error) {
	if by == nil {
		return false, nil
	}
	p, err := loadProvider(tx, providerID)
	if err != nil {
		return false, err
	}
	return by(p), nil
}

const (
	// LimitedWebIdle is how long a kept limited web session lives without
	// a use.
	LimitedWebIdle = 24 * time.Hour
	// LimitedWebFor is how long a kept limited web session lives at most,
	// counted from its sign-in.
	LimitedWebFor = 7 * 24 * time.Hour
	// LimitedDeviceFor is how long a limited device token lives, counted
	// from its mint.
	LimitedDeviceFor = 30 * 24 * time.Hour
)

// webLimits are a session's idle limit, and its absolute limit counted from
// its sign-in when fixed, or from its last use when not (a kept unlimited
// session, which slides).
func webLimits(keep, limited bool) (idle, absolute time.Duration, fixed bool) {
	idle, absolute = WebSessionLimits(keep)
	if !keep {
		return idle, absolute, true
	}
	if limited {
		return LimitedWebIdle, LimitedWebFor, true
	}
	return idle, absolute, false
}

// earlier is the earlier of the ends a and b, nil standing for none.
func earlier(a, b *time.Time) *time.Time {
	if a == nil || (b != nil && b.Before(*a)) {
		return b
	}
	return a
}

// approverEnd answers the end of the sign-in the token id holds, nil for
// none: a device token's expires_at, a web session's when it is limited. A
// sign-in it approves at now ends no later. ended reports that it has
// already ended at now, so it approves nothing. An id no row holds answers
// nil, not ended. Runs inside tx.
func approverEnd(tx *sql.Tx, id string, now time.Time) (end *time.Time, ended bool, err error) {
	var kind sql.NullString
	var expires sql.NullInt64
	var limited bool
	err = tx.QueryRow(`SELECT kind, expires_at, coalesce(limited, 0) FROM tokens WHERE id = ?`, id).
		Scan(&kind, &expires, &limited)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil || !expires.Valid || (kind.String == TokenKindWeb && !limited) {
		return nil, false, err
	}
	e := fromNS(expires.Int64)
	return &e, !now.Before(e), nil
}

// setDeviceEnd writes end as the device token id's expires_at; nil writes
// nothing. Runs inside tx.
func setDeviceEnd(tx *sql.Tx, id string, end *time.Time) error {
	if end == nil {
		return nil
	}
	_, err := tx.Exec(`UPDATE tokens SET expires_at = ? WHERE id = ?`, toNS(*end), id)
	return err
}

// limitSignInsTx gives every sign-in of the account name an end counted
// from now, never later than the end it has (limitTokensTx). Runs inside tx.
func limitSignInsTx(tx *sql.Tx, name string, now time.Time) error {
	return limitTokensTx(tx, "", "username = ?1", []any{name}, now)
}

// limitTokensTx gives every sign-in the condition who selects an end counted
// from now, never later than the end it has: a device token (kind NULL) and
// an agent connection (kind 'agent') end no later than now +
// LimitedDeviceFor; a web
// session (kind 'web') is marked limited and ends no later than now +
// LimitedWebFor, and a kept one, idle from then on by the limited rule, no
// later than now + LimitedWebIdle unless used. A public session keeps its
// own, shorter limits. who is a condition over the tokens row's own columns,
// with may hold a WITH clause who reads, and args are their parameters,
// bound first (?1, ?2, ...). Runs inside tx.
func limitTokensTx(tx *sql.Tx, with, who string, args []any, now time.Time) error {
	at := func(i int) string { return "?" + strconv.Itoa(len(args)+i) }
	if _, err := tx.Exec(with+` UPDATE tokens SET expires_at = CASE WHEN expires_at IS NULL OR expires_at > `+at(1)+
		` THEN `+at(1)+` ELSE expires_at END WHERE (kind IS NULL OR kind = `+at(2)+`) AND (`+who+`)`,
		append(slices.Clone(args), toNS(now.Add(LimitedDeviceFor)), TokenKindAgent)...); err != nil {
		return err
	}
	_, err := tx.Exec(with+` UPDATE tokens SET limited = 1,
		expires_at = CASE WHEN expires_at IS NULL OR expires_at > `+at(1)+` THEN `+at(1)+` ELSE expires_at END,
		idle_until = CASE WHEN coalesce(keep, 0) = 1 AND (idle_until IS NULL OR idle_until > `+at(2)+`) THEN `+at(2)+
		` ELSE idle_until END
		WHERE kind = `+at(3)+` AND (`+who+`)`,
		append(slices.Clone(args), toNS(now.Add(LimitedWebFor)), toNS(now.Add(LimitedWebIdle)), TokenKindWeb)...)
	return err
}

// WebSessionIdle is how long a web session lives without a use: kept or
// public, limited or not (webLimits).
func WebSessionIdle(keep, limited bool) time.Duration {
	idle, _, _ := webLimits(keep, limited)
	return idle
}

// tokenRenewAt is the end a token row's list entry names: a device token's
// or an agent connection's expires_at, a limited web session's; nil
// otherwise.
func tokenRenewAt(tok Token) *time.Time {
	if tok.ExpiresAt.IsZero() || (tok.Kind == TokenKindWeb && !tok.Limited) {
		return nil
	}
	e := tok.ExpiresAt
	return &e
}

// Ended reports that the sign-in has ended at now, its row not yet pruned,
// by the rule the lookups apply: a device token past its end (ExpiresAt; a
// zero end is none), a web session past its idle limit or its end, or
// missing either, as UserByWebSession and TokenHolder refuse one, and an
// agent connection past its end or, uncollected, past its time to be
// collected (IdleUntil), or one a device allowed whose device is gone
// (agentOrphaned).
func (t Token) Ended(now time.Time) bool {
	switch t.Kind {
	case TokenKindWeb:
		return t.IdleUntil.IsZero() || t.ExpiresAt.IsZero() || !now.Before(t.IdleUntil) || !now.Before(t.ExpiresAt)
	case TokenKindAgent:
		if (!t.IdleUntil.IsZero() && !now.Before(t.IdleUntil)) || agentOrphaned(t.SignInMethod, t.ViaToken != "") {
			return true
		}
	}
	return !t.ExpiresAt.IsZero() && !now.Before(t.ExpiresAt)
}

// liveTokens counts the sign-ins among toks that have not ended at now.
func liveTokens(toks []Token, now time.Time) int {
	n := 0
	for _, t := range toks {
		if !t.Ended(now) {
			n++
		}
	}
	return n
}

// PruneEndedTokens deletes the device tokens whose end (expires_at) is at
// or before now and answers how many. Web sessions are PruneWebSessions's,
// and a device token with no end is never deleted here.
func (db *DB) PruneEndedTokens(now time.Time) (int, error) {
	return db.execCount(`DELETE FROM tokens WHERE kind IS NULL AND expires_at IS NOT NULL AND expires_at <= ?`, toNS(now))
}

//lint:file-ignore U1000 earlier stays beside the session limit rules it was written for.
