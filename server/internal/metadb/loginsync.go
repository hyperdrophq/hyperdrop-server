package metadb

import (
	"database/sql"
	"errors"
	"time"
)

// The daily sync of a company login: its runs, the membership answers it
// records for every bound person, and the picks it finds gone.

// syncRunsKept is how many runs of one login's sync login_syncs keeps.
const syncRunsKept = 60

// checkBatch is the most membership answers RecordChecks writes in one
// transaction, so a large directory never holds the writer for long.
const checkBatch = 500

// SyncRun is one run of a login's daily sync: when it started and finished
// (nil while it runs, or when it never finished), whether it read the whole
// directory, how many members it read, how many people it signed out, how
// many picks it found gone, and the error that ended it ("" for none).
type SyncRun struct {
	ProviderID                    string
	StartedAt                     time.Time
	FinishedAt                    *time.Time
	Complete                      bool
	Members, SignedOut, PicksLeft int
	Error                         string
}

// CheckResult is what the provider's directory says about one bound
// subject: Status is a login.Status value.
type CheckResult struct{ Subject, Status string }

// checkRevokes maps each membership status RecordChecks knows to whether it
// signs the person out: every status but member does. A status missing here
// (unknown, or one a newer provider sends) is not recorded at all.
var checkRevokes = map[string]bool{
	"member":        false,
	"guest":         true,
	"deactivated":   true,
	"not_in_tenant": true,
}

// StartSync records a run of the provider's sync started at now and answers
// it, keeping only the provider's newest syncRunsKept runs by start (runs
// that never finished count): ErrNoSuchProvider for an unknown provider,
// ErrConflict when a run of the provider already started at that same
// instant.
func (db *DB) StartSync(providerID string, now time.Time) (SyncRun, error) {
	run := SyncRun{ProviderID: providerID, StartedAt: fromNS(toNS(now))}
	err := db.write(func(tx *sql.Tx) error {
		if err := providerExists(tx, providerID); err != nil {
			return err
		}
		res, err := tx.Exec(`INSERT INTO login_syncs(provider_id, started_at) VALUES(?, ?)
			ON CONFLICT(provider_id, started_at) DO NOTHING`, providerID, toNS(now))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrConflict
		}
		return pruneSyncRuns(tx, providerID)
	})
	if err != nil {
		return SyncRun{}, err
	}
	return run, nil
}

// FinishSync stores the outcome of the run its ProviderID and StartedAt name
// (ErrNotFound when no such run is kept: its login was deleted, or newer runs
// pushed it out), and keeps only the provider's newest syncRunsKept runs by
// start.
func (db *DB) FinishSync(run SyncRun) error {
	return db.write(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE login_syncs SET finished_at = ?, complete = ?, members = ?, signed_out = ?,
			picks_left = ?, error = ? WHERE provider_id = ? AND started_at = ?`,
			toNSPtr(run.FinishedAt), run.Complete, run.Members, run.SignedOut, run.PicksLeft, nullIfEmpty(run.Error),
			run.ProviderID, toNS(run.StartedAt))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return notFound("sync run")
		}
		return pruneSyncRuns(tx, run.ProviderID)
	})
}

// pruneSyncRuns deletes the provider's runs beyond its newest syncRunsKept
// by start. Runs inside tx.
func pruneSyncRuns(tx *sql.Tx, providerID string) error {
	_, err := tx.Exec(`DELETE FROM login_syncs WHERE provider_id = ?1 AND started_at NOT IN
		(SELECT started_at FROM login_syncs WHERE provider_id = ?1 ORDER BY started_at DESC LIMIT ?2)`,
		providerID, syncRunsKept)
	return err
}

// SyncRuns answers up to limit of the provider's kept runs, finished or not,
// newest first by start; limit 0 or less answers every kept run, at most
// syncRunsKept. An unknown provider has none.
func (db *DB) SyncRuns(providerID string, limit int) (out []SyncRun, err error) {
	if limit <= 0 {
		limit = syncRunsKept
	}
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT provider_id, started_at, finished_at, complete, members, signed_out, picks_left, error
			FROM login_syncs WHERE provider_id = ? ORDER BY started_at DESC LIMIT ?`, providerID, limit)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var r SyncRun
			var started int64
			var finished sql.NullInt64
			var msg sql.NullString
			if err := rows.Scan(&r.ProviderID, &started, &finished, &r.Complete, &r.Members, &r.SignedOut, &r.PicksLeft,
				&msg); err != nil {
				return err
			}
			r.StartedAt, r.FinishedAt, r.Error = fromNS(started), fromNSPtr(finished), msg.String
			out = append(out, r)
			return nil
		})
	})
	return out, err
}

// IdentitiesOf answers every identity bound at the provider, by subject.
func (db *DB) IdentitiesOf(providerID string) (out []Identity, err error) {
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT `+identityCols+` FROM user_identities WHERE provider_id = ? ORDER BY subject`, providerID)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			id, err := scanIdentity(rows)
			if err != nil {
				return err
			}
			out = append(out, id)
			return nil
		})
	})
	return out, err
}

// RecordChecks records each answer as RecordCheck does, stamped now (when
// the answers were read), in transactions of at most checkBatch answers,
// and answers how many accounts it signed out. An answer whose status
// checkRevokes does not know changes nothing, one for a subject no longer
// bound at the provider is skipped, and so is one for a subject whose
// recorded answer is newer than now: that answer (a sign-in that asked the
// directory after these were read) stands, with the sign-in it let in.
// A member is recorded; any other known status is recorded and signs the
// account out (recordCheckTx with revoke), counted only when that ended
// something, so a leaver signed out on an earlier run is recorded again and
// not counted. When a transaction fails, the batches before it stay written
// and revoked counts them.
func (db *DB) RecordChecks(providerID string, rs []CheckResult, now time.Time) (revoked int, err error) {
	for start := 0; start < len(rs); start += checkBatch {
		batch := rs[start:min(start+checkBatch, len(rs))]
		n := 0
		err := db.write(func(tx *sql.Tx) error {
			n = 0
			for _, r := range batch {
				revoke, known := checkRevokes[r.Status]
				if !known {
					continue
				}
				id, err := identityWhere(tx, `provider_id = ? AND subject = ?`, providerID, r.Subject)
				if errors.Is(err, ErrNoSuchIdentity) {
					continue
				}
				if err != nil {
					return err
				}
				if id.LastCheckAt != nil && id.LastCheckAt.After(now) {
					continue
				}
				ended, err := recordCheckTx(tx, providerID, r.Subject, r.Status, revoke, now)
				if errors.Is(err, ErrNoSuchIdentity) {
					continue
				}
				if err != nil {
					return err
				}
				if ended {
					n++
				}
			}
			return nil
		})
		if err != nil {
			return revoked, err
		}
		revoked += n
	}
	return revoked, nil
}

// SignedInSubjects answers, in one read, the subjects bound at the provider
// whose account holds a token row a non-member answer would end
// (endedByAnswer, recordCheckTx's rule), each mapped to true; a subject
// missing from the map holds nothing an answer would end.
func (db *DB) SignedInSubjects(providerID string) (out map[string]bool, err error) {
	out = map[string]bool{}
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT i.subject FROM user_identities i WHERE i.provider_id = ? AND EXISTS
			(SELECT 1 FROM tokens WHERE tokens.username = i.username AND `+endedByAnswer("i.username", "?", "?")+`)`,
			providerID, RoleAdmin, SignInMethodProvider)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var s string
			if err := rows.Scan(&s); err != nil {
				return err
			}
			out[s] = true
			return nil
		})
	})
	return out, err
}

// MarkPicks marks the provider's picks of the subjects in left as gone at
// now, keeping the earlier moment for a pick already marked, and clears the
// mark of the subjects in back, in one transaction; a subject in both ends
// marked. A subject no pick holds is skipped. An unknown provider is
// ErrNoSuchProvider.
func (db *DB) MarkPicks(providerID string, left, back []string, now time.Time) error {
	return db.write(func(tx *sql.Tx) error {
		if err := providerExists(tx, providerID); err != nil {
			return err
		}
		for _, s := range back {
			if _, err := tx.Exec(`UPDATE login_picks SET left_at = NULL WHERE provider_id = ? AND subject = ?`,
				providerID, s); err != nil {
				return err
			}
		}
		for _, s := range left {
			if _, err := tx.Exec(`UPDATE login_picks SET left_at = ? WHERE provider_id = ? AND subject = ? AND left_at IS NULL`,
				toNS(now), providerID, s); err != nil {
				return err
			}
		}
		return nil
	})
}
