package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// A login start is one company sign-in in flight, from the redirect to the
// provider until the person is signed in. The row is keyed by the hash of the
// state the redirect carries (setupLinkHash); the raw state is never stored.
// The PKCE verifier is sealed under loginKey with the start's id as
// associated data. The callback consumes the row (ConsumeLoginStart); a
// sign-in that needs another step parks it again under the same state with
// that step (ParkLoginStart), where only TakeParkedStart finds it, so a
// replayed callback finds nothing.

// loginStartTTL is how long a sign-in in flight lasts.
const loginStartTTL = 10 * time.Minute

// LoginStart is one sign-in in flight. Purpose is "sign-in" or "connect" (an
// existing account binding its identity); NextStep is "" until the callback
// parks it at "choose", "code" or "connect".
type LoginStart struct {
	ID, ProviderID, Nonce, Purpose, Username     string
	PKCEVerifier                                 string
	Keep                                         bool
	VerifiedSubject, VerifiedEmail, VerifiedName string
	NextStep                                     string
	ExpiresAt                                    time.Time

	// stateHash and createdAt carry the consumed row to ParkLoginStart.
	stateHash string
	createdAt time.Time
}

const loginStartCols = `id, provider_id, state_hash, nonce, pkce_verifier_sealed, purpose, username, keep,
	verified_subject, verified_email, verified_name, next_step, created_at, expires_at`

// CreateLoginStart stores a sign-in in flight for the raw state, expiring
// loginStartTTL after now, and answers it with its id and expiry. The
// provider must exist (ErrNoSuchProvider).
func (db *DB) CreateLoginStart(s LoginStart, rawState string, now time.Time) (LoginStart, error) {
	if s.Purpose == "" || rawState == "" {
		return LoginStart{}, fmt.Errorf("%w: a login start needs a purpose and a state", ErrBadRequest)
	}
	s.ID = randomHex(16)
	s.ExpiresAt = now.Add(loginStartTTL)
	s.NextStep, s.VerifiedSubject, s.VerifiedEmail, s.VerifiedName = "", "", "", ""
	s.stateHash, s.createdAt = setupLinkHash(rawState), now
	err := db.write(func(tx *sql.Tx) error {
		if err := providerExists(tx, s.ProviderID); err != nil {
			return err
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
	_, err := tx.Exec(`INSERT INTO login_starts(`+loginStartCols+`) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		s.ID, s.ProviderID, s.stateHash, s.Nonce, sealed, s.Purpose, nullIfEmpty(s.Username), s.Keep,
		nullIfEmpty(s.VerifiedSubject), nullIfEmpty(s.VerifiedEmail), nullIfEmpty(s.VerifiedName), nullIfEmpty(s.NextStep),
		toNS(s.createdAt), toNS(s.ExpiresAt))
	return err
}

// loadLoginStart reads the start the state names at the step ("" = not
// parked) and opens its verifier. An unknown state, a start at another step
// and an expired start are all ErrLoginExpired; SweepLoginStarts removes the
// expired rows.
func (db *DB) loadLoginStart(tx *sql.Tx, rawState, step string, now time.Time) (LoginStart, error) {
	var s LoginStart
	var sealed []byte
	var username, subject, email, name, next sql.NullString
	var created, expires int64
	err := tx.QueryRow(`SELECT `+loginStartCols+` FROM login_starts WHERE state_hash = ? AND coalesce(next_step, '') = ?`,
		setupLinkHash(rawState), step).Scan(&s.ID, &s.ProviderID, &s.stateHash, &s.Nonce, &sealed, &s.Purpose, &username,
		&s.Keep, &subject, &email, &name, &next, &created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return LoginStart{}, ErrLoginExpired
	}
	if err != nil {
		return LoginStart{}, err
	}
	s.Username, s.VerifiedSubject, s.VerifiedEmail, s.VerifiedName, s.NextStep =
		username.String, subject.String, email.String, name.String, next.String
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

func deleteLoginStart(tx *sql.Tx, id string) error {
	_, err := tx.Exec(`DELETE FROM login_starts WHERE id = ?`, id)
	return err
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

// ParkLoginStart stores a start ConsumeLoginStart answered again, under the
// same state and expiry, with its verified fields and the next step, where
// only TakeParkedStart at that step finds it.
func (db *DB) ParkLoginStart(s LoginStart, next string) error {
	if next == "" || s.stateHash == "" {
		return fmt.Errorf("%w: only a consumed login start parks, at a named step", ErrBadRequest)
	}
	s.NextStep = next
	return db.write(func(tx *sql.Tx) error { return db.insertLoginStart(tx, s) })
}

// TakeParkedStart answers the start the raw state names parked at step, or
// ErrLoginExpired. At "code" the row stays, so a mistyped code can be tried
// again until the start expires and the caller deletes it after the right
// one (DeleteLoginStart); at any other step taking it deletes it.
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

// DeleteLoginStart removes a start by its id; an unknown id is not an error.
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
