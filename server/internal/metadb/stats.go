package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"hyperdrop/server/internal/dropid"
)

// OwnerUsage is one account's counters, read straight from owner_stats.
type OwnerUsage struct {
	Drops, Committed int
	Bytes            int64
}

// Usage reports an owner's counters. An owner with no drops yet, or no such
// owner at all, reads as the zero value.
func (db *DB) Usage(owner string) (u OwnerUsage, err error) {
	err = db.read(func(tx *sql.Tx) error {
		err := tx.QueryRow(`SELECT drops, committed, bytes FROM owner_stats WHERE owner = ?`, owner).Scan(&u.Drops, &u.Committed, &u.Bytes)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	return
}

// Totals sums owner_stats across every account, for the server-wide page.
func (db *DB) Totals() (drops int, bytes int64, err error) {
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT coalesce(sum(drops),0), coalesce(sum(bytes),0) FROM owner_stats`).Scan(&drops, &bytes)
	})
	return
}

// EmptyDrops reads through drops_empty, the partial index holding exactly the
// drops that are still waiting for their first byte, so the sweep costs its
// answer rather than the table. It lists stored drops that never received a byte and are past the
// grace period. Catches wait for senders and linked drops hold no uploads by
// design, so both are excluded, and so is a drop holding a folder record,
// which is a drop being built folder first.
func (db *DB) EmptyDrops(olderThan time.Time) (ids []string, err error) {
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id FROM drops d INDEXED BY drops_empty
			WHERE committed = 0 AND catch = 0 AND created_at < ?
			AND NOT EXISTS (SELECT 1 FROM drop_sources s WHERE s.drop_id = d.id)
			AND NOT EXISTS (SELECT 1 FROM folders f WHERE f.drop_id = d.id) ORDER BY created_at`, toNS(olderThan))
		if err != nil {
			return err
		}
		ids, err = scanStrings(rows)
		return err
	})
	return
}

// PendingPaths lists the paths of a drop still waiting on bytes, for the
// stalled-upload sweep.
func (db *DB) PendingPaths(dropID string) (paths []string, err error) {
	if !dropid.ValidID(dropID) {
		return nil, ErrNotFound
	}
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT path FROM files WHERE drop_id = ? AND pending = 1 ORDER BY path`, dropID)
		if err != nil {
			return err
		}
		paths, err = scanStrings(rows)
		return err
	})
	return
}

// RemovePending drops a pending row the stalled sweep gave up on. A row that
// committed meanwhile is untouched, and the call reports nothing to do.
func (db *DB) RemovePending(dropID, path string) error {
	if !dropid.ValidID(dropID) {
		return ErrNotFound
	}
	return db.commit(func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM files WHERE drop_id = ? AND path = ? AND pending = 1`, dropID, path)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		if err := clearDanglingEntry(tx, dropID); err != nil {
			return err
		}
		h, err := readHead(tx, dropID)
		if err != nil {
			return err
		}
		return recordChange(tx, h.owner, dropID, false, time.Now())
	})
}

// HashRef is one committed file, named for a backup or migration walk.
type HashRef struct {
	DropID, Path, SHA256 string
	Size                 int64
}

// DefaultHashPage is how many rows Hashes answers when the caller names no
// limit.
const DefaultHashPage = 500

// Hashes pages the owner's committed files that carry a hash, in drop then
// path order, strictly after the (afterDrop, afterPath) cursor; an empty
// afterDrop starts at the beginning and a limit of zero or less means
// DefaultHashPage. A backup streams each page's bytes between calls, so no
// read transaction is open while it does.
func (db *DB) Hashes(owner, afterDrop, afterPath string, limit int) (out []HashRef, err error) {
	if limit <= 0 {
		limit = DefaultHashPage
	}
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT f.drop_id, f.path, f.sha256, f.size FROM files f JOIN drops d ON d.id = f.drop_id
			WHERE d.owner = ? AND f.pending = 0 AND f.sha256 IS NOT NULL AND (f.drop_id, f.path) > (?, ?)
			ORDER BY f.drop_id, f.path LIMIT ?`, owner, afterDrop, afterPath, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r HashRef
			if err := rows.Scan(&r.DropID, &r.Path, &r.SHA256, &r.Size); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return
}

// MissingHashes answers a restore or migration preflight: which of the
// offered hashes the owner holds in no committed file. Order is preserved.
func (db *DB) MissingHashes(owner string, hashes []string) (missing []string, err error) {
	if len(hashes) == 0 {
		return nil, nil
	}
	err = db.read(func(tx *sql.Tx) error {
		stmt, err := tx.Prepare(`SELECT 1 FROM files f JOIN drops d ON d.id = f.drop_id WHERE d.owner = ? AND f.pending = 0 AND f.sha256 = ? LIMIT 1`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, h := range hashes {
			var one int
			err := stmt.QueryRow(owner, h).Scan(&one)
			if errors.Is(err, sql.ErrNoRows) {
				missing = append(missing, h)
				continue
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	return
}

// Check runs SQLite's integrity check and reports anything but "ok".
func (db *DB) Check() error {
	var lines []string
	err := db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`PRAGMA integrity_check`)
		if err != nil {
			return err
		}
		lines, err = scanStrings(rows)
		return err
	})
	if err != nil {
		return err
	}
	if len(lines) != 1 || lines[0] != "ok" {
		return fmt.Errorf("integrity_check: %s", strings.Join(lines, "; "))
	}
	return nil
}

// Optimize lets SQLite refresh its planner statistics; housekeeping calls it.
func (db *DB) Optimize() error {
	return db.write(func(tx *sql.Tx) error { _, err := tx.Exec(`PRAGMA optimize`); return err })
}
