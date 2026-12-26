package metadb

import (
	"database/sql"
	"errors"
	"time"
)

// QueueSlackCheck stores at most one outstanding check per linked identity.
// Never store the profile or trust a status from an event. A second delivery
// of the same event does nothing, even after the check has finished.
func (db *DB) QueueSlackCheck(provider, subject, event string, verified, now time.Time) (queued bool, err error) {
	err = db.write(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE user_identities SET slack_event_id = ?, slack_check_due = ?
			WHERE provider_id = ? AND subject = ? AND slack_event_id IS NOT ?
			AND EXISTS (SELECT 1 FROM login_providers WHERE id = ? AND kind = 'slack'
				AND enabled = 1 AND verified_at = ? AND slack_signing_at = verified_at)`,
			event, toNS(now), provider, subject, event, provider, toNS(verified))
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		queued = n != 0
		return err
	})
	return queued, err
}

// SlackCheck identifies one delivery. The event id protects a newer
// notification arriving during the Web API call.
type SlackCheck struct {
	Provider, Subject, Event string
}

// NextSlackCheck uses the partial index. The single consumer leaves the
// work there until its answer commits, including across a server restart.
func (db *DB) NextSlackCheck(now time.Time) (c SlackCheck, ok bool, err error) {
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT provider_id, subject, slack_event_id FROM user_identities
			WHERE slack_check_due <= ? ORDER BY slack_check_due LIMIT 1`, toNS(now)).Scan(&c.Provider, &c.Subject, &c.Event)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return SlackCheck{}, false, nil
	}
	return c, err == nil, err
}

// DeferSlackCheck retries a failed lookup, or retires the work with nil.
func (db *DB) DeferSlackCheck(c SlackCheck, retry *time.Time) error {
	return db.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE user_identities SET slack_check_due = ? WHERE provider_id = ? AND subject = ? AND slack_event_id = ?`,
			toNSPtr(retry), c.Provider, c.Subject, c.Event)
		return err
	})
}

// FinishSlackCheck retires the notification and applies a fresh directory
// answer in one transaction. A later callback, replaced installation or
// newer event wins. Return the previous identity for the audit decision.
func (db *DB) FinishSlackCheck(c SlackCheck, verified, started time.Time, status string, revoke bool) (before Identity, ended bool, err error) {
	err = db.write(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE user_identities SET slack_check_due = NULL
			WHERE provider_id = ? AND subject = ? AND slack_event_id = ? AND slack_check_due IS NOT NULL
			AND EXISTS (SELECT 1 FROM login_providers WHERE id = ? AND enabled = 1
				AND verified_at = ? AND slack_signing_at = verified_at)`,
			c.Provider, c.Subject, c.Event, c.Provider, toNS(verified))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		id, err := identityWhere(tx, `provider_id = ? AND subject = ?`, c.Provider, c.Subject)
		if err != nil {
			return err
		}
		if id.LastCheckAt != nil && id.LastCheckAt.After(started) {
			return nil
		}
		before = id
		ended, err = recordCheckTx(tx, c.Provider, c.Subject, status, revoke, started)
		return err
	})
	return before, ended, err
}
