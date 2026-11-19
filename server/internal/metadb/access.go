package metadb

import (
	"database/sql"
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
// woken only when something flipped, the account's groups were set, or its
// suspension or expiry was written (which can write the reset rows of the
// grantee feed, resetOwnersGrantees).
// UpdateUserAccess applies s and the source access changes to the account
// name in one transaction. notAdmin says the edit was decided without the
// caller's step-up and so must not land on an administrator: a password set
// or a lock-out (a demotion, a suspension, an expiry) of a row that is an
// admin when the write runs is refused ErrStepUpRequired, whatever role the
// caller read before.
func (db *DB) UpdateUserAccess(name string, s Settings, access []SourceAccess, notAdmin bool) (u User, err error) {
	fn := func(tx *sql.Tx) error {
		cur, err := scanUser(tx, name)
		if err != nil {
			return err
		}
		if err := applySettings(tx, name, s); err != nil {
			return err
		}
		if notAdmin && cur.IsAdmin() {
			return ErrStepUpRequired
		}
		now := time.Now()
		for _, a := range access {
			h, err := readHead(tx, a.ShareID)
			if err != nil {
				return err
			}
			if h.owner != name {
				return notFound("share " + a.ShareID + " of " + name)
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
	if len(access) == 0 && s.Groups == nil && s.Disabled == nil && s.AccountExpiresAt == nil && !s.ClearAccountExpiry {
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
		ids, err := queryStrings(tx, `SELECT DISTINCT d.id FROM shares d JOIN share_sources s ON s.share_id = d.id
			WHERE d.owner = ? ORDER BY d.id`, owner)
		if err != nil {
			return err
		}
		// A window of one file per share; the page budget covers every one.
		out, err = fetchPage(tx, ids, 1, len(ids))
		return err
	})
	return
}
