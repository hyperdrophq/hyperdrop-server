package metadb

import (
	"database/sql"
	"fmt"
	"time"
)

// SourceAccess is one source of one linked drop flipping between revoked
// and restored, computed by the caller from the allowlist an account is
// about to have. Files is what the source listed at revoke time; nil on a
// restore, or when the folder could not be read.
type SourceAccess struct {
	DropID, Source string
	Revoke         bool
	Files          *int
}

// UpdateUserAccess writes an account's settings and the source flips those
// settings cause, in ONE transaction: a revoke that landed without its
// allowlist edit, or the reverse, would be a drop and an account that
// disagree. Every entry in access must name a source of one of name's own
// drops; anything else (an unknown or another owner's drop id, a source that
// drop does not have) fails the whole transaction rather than journal under
// the wrong owner or mutate a drop name does not own. Every flipped drop is
// touched and journaled so the owner's clients wake, and subscribers are
// woken only when something flipped.
func (db *DB) UpdateUserAccess(name string, s Settings, access []SourceAccess) (u User, err error) {
	fn := func(tx *sql.Tx) error {
		if _, err := scanUser(tx, name); err != nil {
			return err
		}
		if err := applySettings(tx, name, s); err != nil {
			return err
		}
		now := time.Now()
		for _, a := range access {
			h, err := readHead(tx, a.DropID)
			if err != nil {
				return err
			}
			if h.owner != name {
				return fmt.Errorf("%w: drop %s is not owned by %s", ErrNotFound, a.DropID, name)
			}
			known, err := sourceKnown(tx, a.DropID, a.Source)
			if err != nil {
				return err
			}
			if !known {
				return ErrNotASource
			}
			var at, files any
			if a.Revoke {
				at = toNS(now)
				if a.Files != nil {
					files = *a.Files
				}
			}
			if _, err := tx.Exec(`UPDATE drop_sources SET revoked_at = ?, revoked_files = ?
				WHERE drop_id = ? AND source = ?`, at, files, a.DropID, a.Source); err != nil {
				return err
			}
			if err := touch(tx, a.DropID, now); err != nil {
				return err
			}
			if err := recordChange(tx, h.owner, a.DropID, false, now); err != nil {
				return err
			}
		}
		u, err = scanUser(tx, name)
		return err
	}
	if len(access) == 0 {
		err = db.write(fn)
	} else {
		err = db.commit(fn)
	}
	return
}

// LinkedDropsOf answers every drop of owner that has at least one source,
// with its sources filled and its files windowed to one: the caller reads
// the sources, never the listing.
func (db *DB) LinkedDropsOf(owner string) (out []Drop, err error) {
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT DISTINCT d.id FROM drops d JOIN drop_sources s ON s.drop_id = d.id
			WHERE d.owner = ? ORDER BY d.id`, owner)
		if err != nil {
			return err
		}
		ids, err := scanStrings(rows)
		if err != nil {
			return err
		}
		for _, id := range ids {
			d, err := scanDrop(tx, id, 1)
			if err != nil {
				return err
			}
			out = append(out, d)
		}
		return nil
	})
	return
}
