package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	sqlite3 "modernc.org/sqlite/lib"
)

// A login start is one company sign-in in flight, from the redirect to the
// provider until the person is signed in. The row is keyed by the hash of the
// state the redirect carries (setupLinkHash); the raw state is never stored.
// The PKCE verifier is sealed under loginKey with the start's id as
// associated data. The callback consumes the row (ConsumeLoginStart); a
// sign-in that needs another step parks it again under the same state with
// that step (ParkLoginStart), where only TakeParkedStart and ParkedStart
// find it, so a replayed callback finds nothing; MoveLoginStart moves a
// parked start on to its next step.

// LoginStartTTL is how long a sign-in in flight lasts.
const LoginStartTTL = 10 * time.Minute

// LoginStartsMax bounds the live sign-ins in flight the server stores. A
// variable so a test can lower it.
var LoginStartsMax = 4096

// ErrLoginStartsFull is a new sign-in while LoginStartsMax live ones are
// stored.
var ErrLoginStartsFull = errors.New("the server holds too many sign-ins in flight")

// LoginStart is one sign-in in flight. Purpose is "sign-in", "connect" (an
// existing account binding its identity) or "device" (an app signing in
// through the browser, whose request DeviceRequest names); NextStep is ""
// until the callback parks it at "choose", "code", "connect" or "device".
type LoginStart struct {
	ID, ProviderID, Nonce, Purpose, Username     string
	PKCEVerifier                                 string
	Keep                                         bool
	VerifiedSubject, VerifiedEmail, VerifiedName string
	NextStep                                     string
	ExpiresAt                                    time.Time
	DeviceRequest                                string // "" for a start of no app

	// stateHash carries the consumed row to ParkLoginStart; createdAt is
	// when the row was stored, or last parked (StoredAt).
	stateHash string
	createdAt time.Time
}

// StoredAt is when the start was stored or, for a parked start, when it was
// last parked.
func (s LoginStart) StoredAt() time.Time { return s.createdAt }

const loginStartCols = `id, provider_id, state_hash, nonce, pkce_verifier_sealed, purpose, username, keep,
	verified_subject, verified_email, verified_name, next_step, created_at, expires_at, device_request`

// CreateLoginStart stores a sign-in in flight for the raw state, expiring
// LoginStartTTL after now, and answers it with its id and expiry. The
// provider must exist (ErrNoSuchProvider). The same write deletes every
// start expired at now and refuses ErrLoginStartsFull, storing nothing,
// while LoginStartsMax live starts remain.
func (db *DB) CreateLoginStart(s LoginStart, rawState string, now time.Time) (LoginStart, error) {
	if s.Purpose == "" || rawState == "" {
		return LoginStart{}, fmt.Errorf("%w: a login start needs a purpose and a state", ErrBadRequest)
	}
	s.ID = randomHex(16)
	s.ExpiresAt = now.Add(LoginStartTTL)
	s.NextStep, s.VerifiedSubject, s.VerifiedEmail, s.VerifiedName = "", "", "", ""
	s.stateHash, s.createdAt = setupLinkHash(rawState), now
	err := db.write(func(tx *sql.Tx) error {
		if err := providerExists(tx, s.ProviderID); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM login_starts WHERE expires_at <= ?`, toNS(now)); err != nil {
			return err
		}
		var live int
		if err := tx.QueryRow(`SELECT count(*) FROM login_starts`).Scan(&live); err != nil {
			return err
		}
		if live >= LoginStartsMax {
			return ErrLoginStartsFull
		}
		return db.insertLoginStart(tx, s)
	})
	if err != nil {
		return LoginStart{}, err
	}
	return s, nil
}

// insertLoginStart writes s as one row, sealing its verifier.
func (db *DB) insertLoginStart(tx *sql.Tx, s LoginStart) error {
	var sealed any
	if s.PKCEVerifier != "" {
		b, err := sealLogin(db.loginKey, s.ID, []byte(s.PKCEVerifier))
		if err != nil {
			return err
		}
		sealed = b
	}
	_, err := tx.Exec(`INSERT INTO login_starts(`+loginStartCols+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		s.ID, s.ProviderID, s.stateHash, s.Nonce, sealed, s.Purpose, nullIfEmpty(s.Username), s.Keep,
		nullIfEmpty(s.VerifiedSubject), nullIfEmpty(s.VerifiedEmail), nullIfEmpty(s.VerifiedName), nullIfEmpty(s.NextStep),
		toNS(s.createdAt), toNS(s.ExpiresAt), nullIfEmpty(s.DeviceRequest))
	return err
}

// loadLoginStart reads the start the state names at the step ("" = not
// parked) and opens its verifier. An unknown state, a start at another step
// and an expired start are all ErrLoginExpired; SweepLoginStarts removes the
// expired rows.
func (db *DB) loadLoginStart(tx *sql.Tx, rawState, step string, now time.Time) (LoginStart, error) {
	var s LoginStart
	var sealed []byte
	var username, subject, email, name, next, request sql.NullString
	var created, expires int64
	err := tx.QueryRow(`SELECT `+loginStartCols+` FROM login_starts WHERE state_hash = ? AND coalesce(next_step, '') = ?`,
		setupLinkHash(rawState), step).Scan(&s.ID, &s.ProviderID, &s.stateHash, &s.Nonce, &sealed, &s.Purpose, &username,
		&s.Keep, &subject, &email, &name, &next, &created, &expires, &request)
	if errors.Is(err, sql.ErrNoRows) {
		return LoginStart{}, ErrLoginExpired
	}
	if err != nil {
		return LoginStart{}, err
	}
	s.Username, s.VerifiedSubject, s.VerifiedEmail, s.VerifiedName, s.NextStep, s.DeviceRequest =
		username.String, subject.String, email.String, name.String, next.String, request.String
	s.createdAt, s.ExpiresAt = fromNS(created), fromNS(expires)
	if !now.Before(s.ExpiresAt) {
		return LoginStart{}, ErrLoginExpired
	}
	if sealed != nil {
		b, err := openLogin(db.loginKey, s.ID, sealed)
		if err != nil {
			return LoginStart{}, err
		}
		s.PKCEVerifier = string(b)
	}
	return s, nil
}

// deleteLoginStart deletes the start with the id, or answers ErrLoginExpired
// when no row has it.
func deleteLoginStart(tx *sql.Tx, id string) error {
	res, err := tx.Exec(`DELETE FROM login_starts WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrLoginExpired
	}
	return nil
}

// ConsumeLoginStart answers the unparked start the raw state names and
// deletes it in the same transaction, or answers ErrLoginExpired. A sign-in
// that needs another step puts it back with ParkLoginStart.
func (db *DB) ConsumeLoginStart(rawState string, now time.Time) (s LoginStart, err error) {
	err = db.write(func(tx *sql.Tx) error {
		if s, err = db.loadLoginStart(tx, rawState, "", now); err != nil {
			return err
		}
		return deleteLoginStart(tx, s.ID)
	})
	return s, err
}

// parkSteps are the steps a start parks at.
var parkSteps = map[string]bool{"choose": true, "code": true, "connect": true, "device": true}

// ParkLoginStart stores a start ConsumeLoginStart or TakeParkedStart answered
// again, under the same state and expiry, with its verified fields and the
// next step ("choose", "code", "connect" or "device"), where only
// TakeParkedStart and ParkedStart at that step find it, stamped parked at
// now (StoredAt). A start that cannot be stored (its account or provider is
// gone, or it is parked already) answers ErrLoginExpired.
func (db *DB) ParkLoginStart(s LoginStart, next string, now time.Time) error {
	if !parkSteps[next] || s.stateHash == "" {
		return fmt.Errorf("%w: only a consumed login start parks, at choose, code, connect or device", ErrBadRequest)
	}
	s.NextStep, s.createdAt = next, now
	err := db.write(func(tx *sql.Tx) error { return db.insertLoginStart(tx, s) })
	if sqliteCode(err)&0xff == sqlite3.SQLITE_CONSTRAINT {
		return ErrLoginExpired
	}
	return err
}

// TakeParkedStart answers the start the raw state names parked at step, or
// ErrLoginExpired. At "code" the row stays, so a mistyped code can be tried
// again until the start expires; the right code spends it
// (MintWebSessionForIdentity with its StartID), and a refusal that ends the
// sign-in deletes it (DeleteLoginStart). At any other step taking it
// deletes it.
func (db *DB) TakeParkedStart(rawState, step string, now time.Time) (s LoginStart, err error) {
	if step == "" {
		return LoginStart{}, ErrLoginExpired
	}
	err = db.write(func(tx *sql.Tx) error {
		if s, err = db.loadLoginStart(tx, rawState, step, now); err != nil {
			return err
		}
		if step == "code" {
			return nil
		}
		return deleteLoginStart(tx, s.ID)
	})
	return s, err
}

// ParkedStart answers the start the raw state names parked at step, as
// TakeParkedStart does, and never deletes it: a page that shows what the
// start is about to do reads it as often as it is asked. An unknown state, a
// start at another step and an expired start are ErrLoginExpired.
func (db *DB) ParkedStart(rawState, step string, now time.Time) (s LoginStart, err error) {
	if step == "" {
		return LoginStart{}, ErrLoginExpired
	}
	err = db.read(func(tx *sql.Tx) error {
		s, err = db.loadLoginStart(tx, rawState, step, now)
		return err
	})
	return s, err
}

// MoveLoginStart moves the start with the id from the step it is parked at
// to the step to, for the account username, stamped parked at now (StoredAt)
// and keeping its state and expiry: the code step's right answer moves a
// device start from "code" to "device". A start that is not parked at from,
// is expired at now, or whose account is gone answers ErrLoginExpired; to
// must be a step a start parks at (ErrBadRequest).
func (db *DB) MoveLoginStart(id, from, to, username string, now time.Time) error {
	if !parkSteps[to] {
		return fmt.Errorf("%w: a login start moves only to choose, code, connect or device", ErrBadRequest)
	}
	var moved int64
	err := db.write(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE login_starts SET next_step = ?, username = ?, created_at = ?
			WHERE id = ? AND next_step = ? AND expires_at > ?`, to, nullIfEmpty(username), toNS(now), id, from, toNS(now))
		if err != nil {
			return err
		}
		moved, err = res.RowsAffected()
		return err
	})
	if sqliteCode(err)&0xff == sqlite3.SQLITE_CONSTRAINT {
		return ErrLoginExpired
	}
	if err == nil && moved == 0 {
		return ErrLoginExpired
	}
	return err
}

// DeleteLoginStart removes a start by its id, or answers ErrLoginExpired
// when no start has it: two callers deleting one start learn which of them
// spent it.
func (db *DB) DeleteLoginStart(id string) error {
	return db.write(func(tx *sql.Tx) error { return deleteLoginStart(tx, id) })
}

// SweepLoginStarts deletes every start expired at now and answers how many.
func (db *DB) SweepLoginStarts(now time.Time) (int, error) {
	return db.execCount(`DELETE FROM login_starts WHERE expires_at <= ?`, toNS(now))
}

// providerExists answers ErrNoSuchProvider when no provider has the id.
func providerExists(tx *sql.Tx, id string) error {
	var one int
	err := tx.QueryRow(`SELECT 1 FROM login_providers WHERE id = ?`, id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoSuchProvider
	}
	return err
}
