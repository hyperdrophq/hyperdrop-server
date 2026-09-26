package metadb

import (
	"database/sql"
	"fmt"
	"time"
)

// SourceAccess is one source of one linked share flipping between revoked
// and restored, computed by the caller from the allowlist an account is
// about to have. Files is what the source listed at revoke time; nil when
// the source is restored, or when the folder could not be read.
type SourceAccess struct {
	ShareID, Source string
	Revoke          bool
	Files           *int
}

// UpdateUserAccess writes an account's settings and the source flips those
// settings cause, in ONE transaction: a revoke that landed without its
// allowlist edit, or the reverse, would be a share and an account that
// disagree. Every entry in access must name a source of one of name's own
// shares; anything else (an unknown or another owner's share id, a source that
// share does not have) fails the whole transaction rather than journal under
// the wrong owner or mutate a share name does not own. Every flipped share is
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
			h, err := readHead(tx, a.ShareID)
			if err != nil {
				return err
			}
			if h.owner != name {
				return fmt.Errorf("%w: share %s is not owned by %s", ErrNotFound, a.ShareID, name)
			}
			known, err := sourceKnown(tx, a.ShareID, a.Source)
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
			if _, err := tx.Exec(`UPDATE share_sources SET revoked_at = ?, revoked_files = ?
				WHERE share_id = ? AND source = ?`, at, files, a.ShareID, a.Source); err != nil {
				return err
			}
			if err := touch(tx, a.ShareID, now); err != nil {
				return err
			}
			if err := recordChange(tx, h.owner, a.ShareID, false, now); err != nil {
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

// LinkedSharesOf answers every share of owner that has at least one source,
// with its sources filled and its files windowed to one: the caller reads
// the sources, never the listing.
func (db *DB) LinkedSharesOf(owner string) (out []Share, err error) {
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT DISTINCT d.id FROM shares d JOIN share_sources s ON s.share_id = d.id
			WHERE d.owner = ? ORDER BY d.id`, owner)
		if err != nil {
			return err
		}
		ids, err := scanStrings(rows)
		if err != nil {
			return err
		}
		for _, id := range ids {
			d, err := scanShare(tx, id, 1)
			if err != nil {
				return err
			}
			out = append(out, d)
		}
		return nil
	})
	return
}
