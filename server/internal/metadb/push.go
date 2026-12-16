package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"hyperdrop/core/compatwindow"
	"hyperdrop/core/inboxannounce"
)

// PushRegistration is one device's push registration, kept on its token
// row: signing the device out deletes the row and the registration with it.
// Token, which every listing and export carries, holds none of it: the
// handle is a capability to push to the device.
type PushRegistration struct {
	TokenID, Username string
	Relay             string // the relay the device registered with
	Handle            string // the relay's handle: a capability to push to this device
	PublicKey         []byte // X25519, raw 32 bytes
	Tag               string // opaque; echoed in every message
	Muted             []string
}

// Mutes reports whether this device turned kind off.
func (r PushRegistration) Mutes(kind string) bool { return slices.Contains(r.Muted, kind) }

// PushKinds are the notification kinds a device can mute, named as every
// client names them. Muted holds only these, so the comma-joined column
// always splits back into the list that was stored.
var PushKinds = []string{"inboxReceived", "accessRevoked", "shareAdded", "domain", "serverUpdate"}

// ErrBadPush refuses a registration that could not be pushed to: no relay,
// no handle, a public key that is not 32 bytes, or a muted kind outside
// PushKinds. A stored handle therefore always means a usable registration.
var ErrBadPush = fmt.Errorf("%w: push registration", ErrBadRequest)

func (r PushRegistration) valid() error {
	if r.Relay == "" || r.Handle == "" || len(r.PublicKey) != 32 {
		return ErrBadPush
	}
	for _, k := range r.Muted {
		if !slices.Contains(PushKinds, k) {
			return fmt.Errorf("%w: muted kind %q", ErrBadPush, k)
		}
	}
	return nil
}

func joinMuted(m []string) string { return strings.Join(m, ",") }

func splitMuted(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// SetPush records the registration on the token whose hash is tokenHash;
// ErrBadPush when it is not usable, ErrBadCredentials when there is no such
// token.
func (db *DB) SetPush(tokenHash string, r PushRegistration) error {
	if err := r.valid(); err != nil {
		return err
	}
	return db.write(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE tokens SET push_relay = ?, push_handle = ?, push_key = ?, push_tag = ?, push_muted = ?
			WHERE sha256 = ?`, r.Relay, r.Handle, r.PublicKey, r.Tag, joinMuted(r.Muted), tokenHash)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrBadCredentials
		}
		return nil
	})
}

// clearPushSQL sets every push column NULL: the row reads as never
// registered. The console activity is the computer's own and stays.
const clearPushSQL = `UPDATE tokens SET push_relay = NULL, push_handle = NULL, push_key = NULL,
	push_tag = NULL, push_muted = NULL WHERE `

// ClearPush removes this token's registration; a token without one is fine.
func (db *DB) ClearPush(tokenHash string) error {
	return db.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(clearPushSQL+`sha256 = ?`, tokenHash)
		return err
	})
}

// pushCols reads a registration; the columns are nullable (additive.go).
const pushCols = `id, username, COALESCE(push_relay, ''), COALESCE(push_handle, ''), push_key,
	COALESCE(push_tag, ''), COALESCE(push_muted, '')`

func scanPush(sc rowScanner) (PushRegistration, error) {
	var r PushRegistration
	var muted string
	err := sc.Scan(&r.TokenID, &r.Username, &r.Relay, &r.Handle, &r.PublicKey, &r.Tag, &muted)
	r.Muted = splitMuted(muted)
	return r, err
}

// PushOf answers this token's registration; false when it has none.
func (db *DB) PushOf(tokenHash string) (r PushRegistration, ok bool, err error) {
	err = db.read(func(tx *sql.Tx) error {
		r, err = scanPush(tx.QueryRow(`SELECT `+pushCols+` FROM tokens WHERE sha256 = ? AND push_handle IS NOT NULL`, tokenHash))
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return PushRegistration{}, false, nil
	}
	return r, err == nil, err
}

// pushable selects the token rows the server pushes to: registered, not
// ended (expires_at), of an account that is neither suspended nor expired
// at now; it takes now twice. PushTargets,
// PushUsers and PrunePushState share it, so an account the pusher stops
// evaluating is also one whose memory is pruned. A suspended account keeps
// its registrations (re-enabling it pushes again) but is told nothing.
const pushable = `push_handle IS NOT NULL AND (expires_at IS NULL OR expires_at > ?)
	AND EXISTS (SELECT 1 FROM users pu WHERE pu.username = tokens.username
		AND pu.disabled = 0 AND (pu.account_expires_at IS NULL OR pu.account_expires_at > ?))`

// PushTargets answers every registered device of the account, oldest token
// first, and none while the account is suspended or expired. Tokens minted
// in the same second (created_at is whole seconds) fall in token-id order,
// which is random: callers send to every target and rely on no order.
func (db *DB) PushTargets(username string) (out []PushRegistration, err error) {
	now := time.Now()
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT `+pushCols+` FROM tokens WHERE username = ? AND `+pushable+`
			ORDER BY created_at, id`, username, toNS(now), toNS(now))
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			r, err := scanPush(rows)
			out = append(out, r)
			return err
		})
	})
	return out, err
}

// PushUsers answers the accounts with at least one registered device that
// are neither suspended nor expired, sorted.
func (db *DB) PushUsers() (out []string, err error) {
	now := time.Now()
	err = db.read(func(tx *sql.Tx) error {
		out, err = queryStrings(tx, `SELECT DISTINCT username FROM tokens WHERE `+pushable+` ORDER BY username`,
			toNS(now), toNS(now))
		return err
	})
	return out, err
}

// PushUsersAmong is PushUsers of the accounts names alone, read through
// each account's own tokens.
func (db *DB) PushUsersAmong(names []string) (out []string, err error) {
	if len(names) == 0 {
		return nil, nil
	}
	now := time.Now()
	err = db.read(func(tx *sql.Tx) error {
		out, err = queryStrings(tx, `SELECT DISTINCT username FROM tokens
			WHERE username IN (SELECT value FROM json_each(?)) AND `+pushable+` ORDER BY username`,
			idSet(names), toNS(now), toNS(now))
		return err
	})
	return out, err
}

// DropPushHandle forgets a handle the relay answered gone for, on whichever
// token holds it.
func (db *DB) DropPushHandle(handle string) error {
	if handle == "" {
		return nil
	}
	return db.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(clearPushSQL+`push_handle = ?`, handle)
		return err
	})
}

// desktopPlatforms are the client platforms that announce arrivals
// themselves when their owner is at them.
var desktopPlatforms = []string{"macos", "windows", "linux"}

// SetConsoleActivity records when this token's computer last saw its owner
// (nil: not now).
func (db *DB) SetConsoleActivity(tokenHash string, at *time.Time) error {
	return db.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE tokens SET active_at = ? WHERE sha256 = ?`, toNSPtr(at), tokenHash)
		return err
	})
}

// ReportConsoleActivity is one computer's activity report in one write: it
// records when the token's computer last saw its owner (nil: not now) and,
// when it did, the activity span ending at that input, so a computer counts
// as in use for ActiveIdleLimit after the owner's last input however late
// the report arrives. A hash naming no token changes nothing.
func (db *DB) ReportConsoleActivity(tokenHash string, at *time.Time) error {
	return db.write(func(tx *sql.Tx) error {
		var id string
		err := tx.QueryRow(`UPDATE tokens SET active_at = ? WHERE sha256 = ? RETURNING id`, toNSPtr(at), tokenHash).Scan(&id)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return nil
		case err != nil:
			return err
		case at == nil:
			return nil
		}
		return recordActivitySpan(tx, id, *at, *at)
	})
}

// DesktopActiveSince reports whether a computer of the account reported its
// owner at it at or after since.
func (db *DB) DesktopActiveSince(username string, since time.Time) (active bool, err error) {
	err = db.read(func(tx *sql.Tx) error {
		var n int
		err := tx.QueryRow(`SELECT count(*) FROM tokens WHERE username = ? AND active_at >= ?
			AND client_platform IN (SELECT value FROM json_each(?))`, username, toNS(since),
			idSet(desktopPlatforms)).Scan(&n)
		active = n > 0
		return err
	})
	return active, err
}

// ActiveIdleLimit is how long after a computer's report its owner still
// counts as at it: inboxannounce.ActiveIdleLimit, the one limit every client
// and the server judge activity by.
const ActiveIdleLimit = inboxannounce.ActiveIdleLimit

// ActivitySpansFor is how long an activity span is kept after it ends
// (PruneActivitySpans).
const ActivitySpansFor = 30 * 24 * time.Hour

// ActivitySpansKept is how many activity spans one token keeps, newest
// first: a computer that keeps waking for a moment cannot grow its rows
// without bound inside ActivitySpansFor.
const ActivitySpansKept = 1000

// Presence is whose computer was in use at a time, as PresenceAt answers it
// to one of the account's tokens.
type Presence string

const (
	// PresenceSelf: the asking token's own computer was in use, whatever
	// the account's other computers did.
	PresenceSelf Presence = "self"
	// PresenceOther: the asking token's was not, another computer of the
	// account was.
	PresenceOther Presence = "other"
	// PresenceNone: no computer of the account was in use.
	PresenceNone Presence = "none"
)

// RecordActivitySpan records that the token's computer saw its owner from
// start to end. A report that starts within ActiveIdleLimit of the end of
// the token's newest span extends that span, so a computer reporting every
// minute keeps one row per sitting; any other report starts a new span, and
// the token then keeps its newest ActivitySpansKept.
func (db *DB) RecordActivitySpan(tokenID string, start, end time.Time) error {
	return db.write(func(tx *sql.Tx) error { return recordActivitySpan(tx, tokenID, start, end) })
}

func recordActivitySpan(tx *sql.Tx, tokenID string, start, end time.Time) error {
	if end.Before(start) {
		start = end
	}
	var rowid, startNS, endNS int64
	err := tx.QueryRow(`SELECT rowid, start_at, end_at FROM activity_spans WHERE token_id = ?
		ORDER BY end_at DESC LIMIT 1`, tokenID).Scan(&rowid, &startNS, &endNS)
	switch {
	case err == nil && toNS(start) <= endNS+int64(ActiveIdleLimit):
		_, err = tx.Exec(`UPDATE activity_spans SET start_at = ?, end_at = ? WHERE rowid = ?`,
			min(startNS, toNS(start)), max(endNS, toNS(end)), rowid)
		return err
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return err
	}
	if _, err := tx.Exec(`INSERT INTO activity_spans (token_id, start_at, end_at) VALUES (?, ?, ?)`,
		tokenID, toNS(start), toNS(end)); err != nil {
		return err
	}
	_, err = tx.Exec(`DELETE FROM activity_spans WHERE token_id = ? AND rowid NOT IN
		(SELECT rowid FROM activity_spans WHERE token_id = ? ORDER BY end_at DESC LIMIT ?)`,
		tokenID, tokenID, ActivitySpansKept)
	return err
}

// inUseSpans is the FROM and WHERE of the spans that put a computer of an
// account in use at an instant: a span of a token of a desktopPlatforms
// client of that account, from its start until ActiveIdleLimit after its
// end. inUseArgs supplies its four parameters.
const inUseSpans = `activity_spans s JOIN tokens t ON t.id = s.token_id
	WHERE t.username = ? AND t.client_platform IN (SELECT value FROM json_each(?))
	AND s.start_at <= ? AND s.end_at >= ?`

// inUseArgs are inUseSpans' parameters for username's computers at at.
func inUseArgs(username string, at time.Time) []any {
	return []any{username, idSet(desktopPlatforms), toNS(at), toNS(at) - int64(ActiveIdleLimit)}
}

// PresenceAt answers whose computer of the account was in use at the
// instant at, as the token callerToken (an id) sees it. A computer is a
// token of a desktopPlatforms client, so a phone's or a browser's spans
// never count; a span counts from its start until ActiveIdleLimit after its
// end (inUseSpans).
func (db *DB) PresenceAt(username, callerToken string, at time.Time) (p Presence, err error) {
	err = db.read(func(tx *sql.Tx) error {
		var mine, inUse int
		err := tx.QueryRow(`SELECT COALESCE(max(s.token_id = ?), 0), count(*) FROM `+inUseSpans,
			append([]any{callerToken}, inUseArgs(username, at)...)...).Scan(&mine, &inUse)
		switch {
		case mine > 0:
			p = PresenceSelf
		case inUse > 0:
			p = PresenceOther
		default:
			p = PresenceNone
		}
		return err
	})
	return p, err
}

// PresenceAtFrom is PresenceAt counting only the computers whose app last
// spoke contract minContract or newer (tokens.client_version, the version
// of X-HyperDrop-Client, compared by MAJOR.MINOR, compatwindow.AtLeast); a
// computer with an older app, or one whose version does not read, is not in
// use for it.
func (db *DB) PresenceAtFrom(username, callerToken string, at time.Time, minContract string) (p Presence, err error) {
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT DISTINCT s.token_id, t.client_version FROM `+inUseSpans,
			inUseArgs(username, at)...)
		if err != nil {
			return err
		}
		p = PresenceNone
		return eachRow(rows, func() error {
			var id, version string
			if err := rows.Scan(&id, &version); err != nil {
				return err
			}
			switch {
			case !compatwindow.AtLeast(version, minContract):
			case id == callerToken:
				p = PresenceSelf
			case p != PresenceSelf:
				p = PresenceOther
			}
			return nil
		})
	})
	return p, err
}

// PruneActivitySpans deletes the spans that ended before before and answers
// how many.
func (db *DB) PruneActivitySpans(before time.Time) (int, error) {
	return db.execCount(`DELETE FROM activity_spans WHERE end_at < ?`, toNS(before))
}

// PushState answers what the pusher remembered for owner and kind.
func (db *DB) PushState(owner, kind string) (value string, ok bool, err error) {
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT value FROM push_state WHERE owner = ? AND kind = ?`, owner, kind).Scan(&value)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return value, err == nil, err
}

// SetPushState records what the pusher remembers for owner and kind.
func (db *DB) SetPushState(owner, kind, value string) error {
	return db.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO push_state(owner, kind, value) VALUES(?, ?, ?)
			ON CONFLICT(owner, kind) DO UPDATE SET value = excluded.value`, owner, kind, value)
		return err
	})
}

// PrunePushState forgets the state of every account the pusher does not
// evaluate (PushUsers: no registered device, or suspended or expired): a
// device registering, or an account re-enabled, later starts from what
// exists then, rather than from a memory that would announce everything
// since. The server's own rows (the empty owner) stay.
func (db *DB) PrunePushState() error {
	now := time.Now()
	return db.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(`DELETE FROM push_state WHERE owner <> ''
			AND owner NOT IN (SELECT username FROM tokens WHERE `+pushable+`)`, toNS(now), toNS(now))
		return err
	})
}
