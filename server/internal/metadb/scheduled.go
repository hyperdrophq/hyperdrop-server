package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	ScheduledPassword = "password"
	ScheduledExpiry   = "expiry"
)

func validKind(k string) bool { return k == ScheduledPassword || k == ScheduledExpiry }

// Schedule stores one pending change per kind, replacing any earlier one of
// the same kind. The password is already hashed by the caller.
func (db *DB) Schedule(id string, actions ...Scheduled) (d Drop, err error) {
	for _, a := range actions {
		if !validKind(a.Kind) {
			return Drop{}, fmt.Errorf("%w: scheduled kind %q", ErrBadRequest, a.Kind)
		}
	}
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, id)
		if err != nil {
			return err
		}
		for _, a := range actions {
			var hash any
			if a.PasswordHash != "" {
				hash = a.PasswordHash
			}
			if _, err := tx.Exec(`INSERT INTO scheduled(drop_id, kind, apply_at, clear, password_hash, expires_at) VALUES(?, ?, ?, ?, ?, ?)
				ON CONFLICT(drop_id, kind) DO UPDATE SET apply_at = excluded.apply_at, clear = excluded.clear,
				password_hash = excluded.password_hash, expires_at = excluded.expires_at`,
				id, a.Kind, toNS(a.ApplyAt), a.Clear, hash, toNSPtr(a.ExpiresAt)); err != nil {
				return err
			}
		}
		now := time.Now()
		if err := touch(tx, id, now); err != nil {
			return err
		}
		if err := recordChange(tx, h.owner, id, false, now); err != nil {
			return err
		}
		d, err = scanDrop(tx, id, 0)
		return err
	})
	return
}

// CancelScheduled discards the pending change of one kind, or both for "all".
func (db *DB) CancelScheduled(id, kind string) (d Drop, err error) {
	if kind != "all" && !validKind(kind) {
		return Drop{}, fmt.Errorf("%w: cancel kind %q", ErrBadRequest, kind)
	}
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, id)
		if err != nil {
			return err
		}
		if kind == "all" {
			_, err = tx.Exec(`DELETE FROM scheduled WHERE drop_id = ?`, id)
		} else {
			_, err = tx.Exec(`DELETE FROM scheduled WHERE drop_id = ? AND kind = ?`, id, kind)
		}
		if err != nil {
			return err
		}
		now := time.Now()
		if err := touch(tx, id, now); err != nil {
			return err
		}
		if err := recordChange(tx, h.owner, id, false, now); err != nil {
			return err
		}
		d, err = scanDrop(tx, id, 0)
		return err
	})
	return
}

// ApplyDue applies every scheduled change whose time has come, one
// transaction per row so one bad row cannot hold the others back. A
// scheduled password bumps password_gen like an immediate one. A row whose
// drop was deleted since the read (its scheduled row went with it) is
// skipped silently; any other row error is kept as the returned error, the
// first one if several rows fail, while the remaining rows still apply.
func (db *DB) ApplyDue(now time.Time) (applied int, err error) {
	type due struct {
		id, kind string
		clear    bool
		hash     sql.NullString
		exp      sql.NullInt64
	}
	var rows []due
	err = db.read(func(tx *sql.Tx) error {
		rs, err := tx.Query(`SELECT drop_id, kind, clear, password_hash, expires_at FROM scheduled WHERE apply_at <= ? ORDER BY apply_at`, toNS(now))
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var r due
			if err := rs.Scan(&r.id, &r.kind, &r.clear, &r.hash, &r.exp); err != nil {
				return err
			}
			rows = append(rows, r)
		}
		return rs.Err()
	})
	if err != nil {
		return 0, err
	}
	var firstErr error
	for _, r := range rows {
		o := UpdateOptions{}
		switch r.kind {
		case ScheduledPassword:
			o.SetPassword = true
			if !r.clear {
				o.PasswordHash = r.hash.String
			}
		case ScheduledExpiry:
			o.SetExpiry = true
			if !r.clear {
				o.ExpiresAt = fromNSPtr(r.exp)
			}
		}
		// applyUpdate deletes the scheduled row of the kind it applies.
		if _, err := db.UpdateDrop(r.id, o); err != nil {
			if !errors.Is(err, ErrNotFound) && firstErr == nil {
				firstErr = err
			}
			continue
		}
		applied++
	}
	return applied, firstErr
}
