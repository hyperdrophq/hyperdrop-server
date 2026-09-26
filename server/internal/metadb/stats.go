package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"hyperdrop/server/internal/shareid"
)

// OwnerUsage is one account's counters, read straight from owner_stats.
type OwnerUsage struct {
	Shares, Committed int
	Bytes             int64
}

// Usage reports an owner's counters. An owner with no shares yet, or no such
// owner at all, reads as the zero value.
func (db *DB) Usage(owner string) (u OwnerUsage, err error) {
	err = db.read(func(tx *sql.Tx) error {
		err := tx.QueryRow(`SELECT shares, committed, bytes FROM owner_stats WHERE owner = ?`, owner).Scan(&u.Shares, &u.Committed, &u.Bytes)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	return
}

// Totals sums owner_stats across every account, for the server-wide page.
func (db *DB) Totals() (shares int, bytes int64, err error) {
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT coalesce(sum(shares),0), coalesce(sum(bytes),0) FROM owner_stats`).Scan(&shares, &bytes)
	})
	return
}

// emptyShareCond is the WHERE fragment, over the shares row aliased d, that
// holds for a stored share still waiting for its first byte past the grace
// period; its one argument is the cutoff in nanoseconds. Its first two terms
// are shares_empty's own condition, which is what lets a query read through
// that index.
const emptyShareCond = `d.committed = 0 AND d.inbox = 0 AND d.created_at < ?
	AND NOT EXISTS (SELECT 1 FROM share_sources s WHERE s.share_id = d.id)
	AND NOT EXISTS (SELECT 1 FROM folders f WHERE f.share_id = d.id)`

// EmptyShares reads through shares_empty, the partial index holding exactly the
// shares that are still waiting for their first byte, so the sweep costs its
// answer rather than the table. It lists stored shares that never received a byte and are past the
// grace period. Inboxes wait for senders and linked shares hold no uploads by
// design, so both are excluded, and so is a share holding a folder record,
// which is a share being built folder first.
func (db *DB) EmptyShares(olderThan time.Time) (ids []string, err error) {
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id FROM shares d INDEXED BY shares_empty
			WHERE `+emptyShareCond+` ORDER BY created_at`, toNS(olderThan))
		if err != nil {
			return err
		}
		ids, err = scanStrings(rows)
		return err
	})
	return
}

// RemovePending removes a pending row the stalled sweep gave up on. A row that
// committed meanwhile is untouched, and the call reports nothing to do.
func (db *DB) RemovePending(shareID, path string) error {
	if !shareid.ValidID(shareID) {
		return ErrNotFound
	}
	return db.commit(func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM files WHERE share_id = ? AND path = ? AND pending = 1`, shareID, path)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		if err := clearDanglingEntry(tx, shareID); err != nil {
			return err
		}
		h, err := readHead(tx, shareID)
		if err != nil {
			return err
		}
		return recordChange(tx, h.owner, shareID, false, time.Now())
	})
}

// HashRef is one committed file, named for a walk of every committed file.
type HashRef struct {
	ShareID, Path, SHA256 string
	Size                  int64
}

// DefaultHashPage is how many rows Hashes answers when the caller names no
// limit.
const DefaultHashPage = 500

// Hashes pages the owner's committed files that carry a hash, in share then
// path order, strictly after the (afterShare, afterPath) cursor; an empty
// afterShare starts at the beginning and a limit of zero or less means
// DefaultHashPage. A caller streams each page's bytes between calls, so no
// read transaction is open while it does.
func (db *DB) Hashes(owner, afterShare, afterPath string, limit int) (out []HashRef, err error) {
	if limit <= 0 {
		limit = DefaultHashPage
	}
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT f.share_id, f.path, f.sha256, f.size FROM files f JOIN shares d ON d.id = f.share_id
			WHERE d.owner = ? AND f.pending = 0 AND f.sha256 IS NOT NULL AND (f.share_id, f.path) > (?, ?)
			ORDER BY f.share_id, f.path LIMIT ?`, owner, afterShare, afterPath, limit)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var r HashRef
			if err := rows.Scan(&r.ShareID, &r.Path, &r.SHA256, &r.Size); err != nil {
				return err
			}
			out = append(out, r)
			return nil
		})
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

// PendingRef names one pending file row, for the stalled-upload sweep.
type PendingRef struct {
	ShareID, Path string
	DeclaredAt    time.Time
}

// ShareIDs lists every share id, ascending. The boot pass compares it against
// the directories under shares/.
func (db *DB) ShareIDs() (ids []string, err error) {
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id FROM shares ORDER BY id`)
		if err != nil {
			return err
		}
		ids, err = scanStrings(rows)
		return err
	})
	return
}

// PendingFiles lists the pending rows declared before olderThan, oldest
// first, through the files_pending partial index: the stalled-upload sweep's
// candidates, so a server with no upload in flight reads a few index pages
// and no disk.
func (db *DB) PendingFiles(olderThan time.Time) (refs []PendingRef, err error) {
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT share_id, path, declared_at FROM files INDEXED BY files_pending
			WHERE pending = 1 AND declared_at < ? ORDER BY declared_at`, toNS(olderThan))
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var r PendingRef
			var ns int64
			if err := rows.Scan(&r.ShareID, &r.Path, &ns); err != nil {
				return err
			}
			r.DeclaredAt = fromNS(ns)
			refs = append(refs, r)
			return nil
		})
	})
	return
}

// deleteShareIf removes the share and everything under it only while cond (a
// WHERE fragment over the shares row, aliased d) still holds, and records the
// deletion. It answers false, without error, when the share is gone or the
// condition no longer holds: the sweep that asked read a snapshot, and an
// edit or an upload may have landed since.
func (db *DB) deleteShareIf(id, cond string, args ...any) (deleted bool, err error) {
	if !shareid.ValidID(id) {
		return false, nil
	}
	err = db.commit(func(tx *sql.Tx) error {
		var owner string
		err := tx.QueryRow(`SELECT d.owner FROM shares d WHERE d.id = ? AND (`+cond+`)`, append([]any{id}, args...)...).Scan(&owner)
		if errors.Is(err, sql.ErrNoRows) {
			return errNothingToDelete
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM shares WHERE id = ?`, id); err != nil {
			return err
		}
		deleted = true
		return recordChange(tx, owner, id, true, time.Now())
	})
	if errors.Is(err, errNothingToDelete) {
		return false, nil
	}
	return deleted, err
}

// errNothingToDelete rolls a conditional delete back without reporting a
// failure to the caller.
var errNothingToDelete = errors.New("nothing to delete")

// DeleteExpiredShare deletes the share if its expiry is still before now. The
// caller removes the directory afterwards when it answers true.
func (db *DB) DeleteExpiredShare(id string, now time.Time) (bool, error) {
	return db.deleteShareIf(id, `d.expires_at IS NOT NULL AND d.expires_at < ?`, toNS(now))
}

// DeleteEmptyShare deletes the share if it still holds no committed file, is
// not an inbox, has no sources, no folder records, and was created before
// olderThan. Pending rows do not keep it: the stalled sweep runs first and
// has already removed the dead ones, and the caller keeps a share whose
// staging is still fresh before asking.
func (db *DB) DeleteEmptyShare(id string, olderThan time.Time) (bool, error) {
	return db.deleteShareIf(id, emptyShareCond, toNS(olderThan))
}
