package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"hyperdrop/server/internal/shareid"
)

// OwnerChange is one change of a share's owner: the share, the owner the
// caller read (From), the new owner (To), who makes the change (By: the old
// owner or an administrator), whether the old owner keeps a grant of their
// own (KeepGrant; never on a Receive Inbox, which nobody is shared with)
// and whether the new owner is owed a notice (Notify). A zero Now is the
// time of the call.
type OwnerChange struct {
	ShareID, From, To, By string
	KeepGrant, Notify     bool
	Now                   time.Time
	// MayUse, when set, is asked inside the transaction of every server
	// folder the share still shows (a source not revoked), with c.To's role
	// and folder allowlist as stored then: a folder it answers false for is
	// revoked in the same write that moves the share (its entries recorded
	// as not counted), so the share is never c.To's with a folder c.To may
	// not use still served.
	MayUse func(isAdmin bool, roots []string, source string) bool
	// Held, when set, is asked inside the transaction, when c.To has a
	// quota, for every byte that quota charges beyond committed bytes once
	// the share is c.To's (c.To's tiles, posters and uploads, and the
	// share's own tiles and poster), so the check counts the charges the
	// advisory one before the transaction counts.
	Held func() int64
}

// ChangeOwner gives the share to c.To, in one transaction.
//
// It refuses, writing nothing: a share that is not c.From's (ErrNotFound, as
// one that does not exist); c.To equal to c.From (ErrBadRequest); a share
// with a file still uploading or that is itself a copy still being made
// (ErrShareBusy); a new owner that is no account or cannot sign in now
// (ErrUserNotFound); and, when the new owner has a quota, a share whose
// committed bytes, with what c.Held answers, or whose files would take them
// past it (ErrQuota, the committed bytes as CommitFile counts them, the files
// by checkFileLimit).
//
// Otherwise it moves the share's row to c.To with its grant_gen up by one and
// its pin cleared (the old owner's own ordering); moves the share, its
// committed bytes and its committed files from c.From's owner_stats row to
// c.To's (no trigger fires on the owner column, so nothing else moves them);
// writes a deletion in c.From's change feed and an addition in c.To's;
// deletes any grant of c.To's own on the share and, with KeepGrant on a
// share that is no inbox, gives c.From a grant of View alone, recorded as
// added by c.To, the share's owner from
// then on, so the old owner's Shared with me reads it as shared by them;
// records every group grant c.From made as made by c.To, so it reaches
// c.From as any member;
// tells the grantee feed, in a grant row, every account that views the share
// as a grantee afterwards that its row changed, and in a remove row every
// account that did before and no longer does (c.To, when a grant reached
// them), dropping the added notice still owed to them; drops a notice of
// being made owner still owed to c.From; records an owner event, "From →
// To", by c.By; and with Notify owes c.To an owner notice from c.By.
func (db *DB) ChangeOwner(c OwnerChange) error {
	if !shareid.ValidID(c.ShareID) {
		return ErrNotFound
	}
	if c.From == c.To {
		return fmt.Errorf("%w: the share already belongs to %s", ErrBadRequest, c.To)
	}
	now := c.Now
	if now.IsZero() {
		now = time.Now()
	}
	return db.commit(func(tx *sql.Tx) error {
		s := grantShare{id: c.ShareID}
		var bytes int64
		var committed, files int
		var copying bool
		err := tx.QueryRow(`SELECT owner, inbox, EXISTS (SELECT 1 FROM share_sources WHERE share_id = shares.id),
			bytes, committed, files, copying_from IS NOT NULL FROM shares WHERE id = ?`, c.ShareID).
			Scan(&s.owner, &s.inbox, &s.linked, &bytes, &committed, &files, &copying)
		if errors.Is(err, sql.ErrNoRows) || err == nil && s.owner != c.From {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if copying || files != committed {
			return ErrShareBusy
		}
		var quota int64
		err = tx.QueryRow(`SELECT u.quota_bytes FROM users u WHERE u.username = ? AND `+activeCond, c.To, toNS(now)).Scan(&quota)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUserNotFound
		}
		if err != nil {
			return err
		}
		if quota > 0 {
			var used int64
			if err := tx.QueryRow(`SELECT coalesce((SELECT bytes FROM owner_stats WHERE owner = ?), 0)`, c.To).Scan(&used); err != nil {
				return err
			}
			var held int64
			if c.Held != nil {
				held = max(c.Held(), 0)
			}
			if used+bytes > quota || held > quota-used-bytes {
				return fmt.Errorf("%w: the account's quota is %d bytes", ErrQuota, quota)
			}
			if err := checkFileLimit(tx, c.To, quota, committed); err != nil {
				return err
			}
		}
		before, err := granteesOf(tx, c.ShareID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE shares SET owner = ?, grant_gen = coalesce(grant_gen, 0) + 1, pinned_at = NULL
			WHERE id = ?`, c.To, c.ShareID); err != nil {
			return err
		}
		if c.MayUse != nil && s.linked {
			to, err := scanUser(tx, c.To)
			if err != nil {
				return err
			}
			sources, err := queryStrings(tx, `SELECT source FROM share_sources WHERE share_id = ? AND revoked_at IS NULL
				ORDER BY source`, c.ShareID)
			if err != nil {
				return err
			}
			for _, src := range sources {
				if c.MayUse(to.IsAdmin(), to.SourceRoots, src) {
					continue
				}
				if _, err := tx.Exec(`UPDATE share_sources SET revoked_at = ?, revoked_files = NULL
					WHERE share_id = ? AND source = ?`, toNS(now), c.ShareID, src); err != nil {
					return err
				}
			}
		}
		if _, err := tx.Exec(`UPDATE owner_stats SET shares = shares - 1, bytes = bytes - ?, committed = committed - ?
			WHERE owner = ?`, bytes, committed, c.From); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO owner_stats(owner, shares, bytes, committed) VALUES (?, 1, ?, ?)
			ON CONFLICT(owner) DO UPDATE SET shares = shares + 1, bytes = bytes + excluded.bytes,
				committed = committed + excluded.committed`, c.To, bytes, committed); err != nil {
			return err
		}
		if err := recordChange(tx, c.From, c.ShareID, true, now); err != nil {
			return err
		}
		if err := recordChange(tx, c.To, c.ShareID, false, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM share_user_grants WHERE share_id = ? AND username = ?`, c.ShareID, c.To); err != nil {
			return err
		}
		if c.KeepGrant && !s.inbox {
			// View alone: what the old owner adds or changes from here on
			// would be stored at the new owner's cost, so they hold a
			// switch only once the new owner gives it.
			var r Rights
			if _, err := tx.Exec(`INSERT INTO share_user_grants(share_id, username, can_add, can_edit, can_share, granted_by, granted_at)
				VALUES(?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(share_id, username) DO UPDATE SET can_add = excluded.can_add, can_edit = excluded.can_edit,
					can_share = excluded.can_share,
					granted_by = excluded.granted_by, granted_at = excluded.granted_at`,
				c.ShareID, c.From, r.Add, r.Edit, r.Share, c.To, toNS(now)); err != nil {
				return err
			}
		}
		// A group grant gives the person who made it nothing, so one the old
		// owner made would shut them out of their own group's grant; it is
		// the new owner's from now on.
		if _, err := tx.Exec(`UPDATE share_group_grants SET granted_by = ? WHERE share_id = ? AND granted_by = ?`,
			c.To, c.ShareID, c.From); err != nil {
			return err
		}
		// The grantees now, then those of before who are none of them: the
		// rows after stays are the first, the rows after left the second.
		stays, err := recordGrantChanges(tx, now, granteeRows(grantChangeGrant), c.ShareID)
		if err != nil {
			return err
		}
		if len(before) > 0 {
			left, err := recordGrantChanges(tx, now, `SELECT j.value, ?, '`+grantChangeRemove+`', 0, NULL FROM json_each(?) j
				WHERE j.value NOT IN (SELECT n.grantee FROM grant_changes n WHERE n.seq > ?) ORDER BY j.key`,
				c.ShareID, idSet(before), stays)
			if err != nil {
				return err
			}
			if err := dropAddedNotices(tx, c.ShareID, left); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`DELETE FROM share_notices WHERE share_id = ? AND username = ? AND kind = ?`,
			c.ShareID, c.From, NoticeOwner); err != nil {
			return err
		}
		if err := recordEvent(tx, c.ShareID, c.By, ShareEventOwner, c.From+" → "+c.To, now); err != nil {
			return err
		}
		if c.Notify {
			return oweNotice(tx, c.ShareID, c.To, NoticeOwner, c.By, false, now)
		}
		return nil
	})
}

// OwnedShare is one share of an account as an administrator's list of the
// account's shares shows it.
type OwnedShare struct {
	ID, Name      string
	Bytes         int64
	Inbox, Linked bool
	CreatedAt     time.Time
}

// OwnedShares answers a page of owner's shares, Receive Inboxes included,
// newest first: at most limit (DefaultListLimit when 0 or less, never more
// than MaxListLimit), those after the cursor after ("" for the first page,
// else a previous page's next), and the cursor of the page past this one, ""
// when this is the last. A cursor that does not read is ErrBadRequest.
func (db *DB) OwnedShares(owner, after string, limit int) (out []OwnedShare, next string, err error) {
	if limit <= 0 {
		limit = DefaultListLimit
	}
	limit = min(limit, MaxListLimit)
	cond, args := `owner = ?`, []any{owner}
	if after != "" {
		created, id, err := parseCursor(after)
		if err != nil {
			return nil, "", err
		}
		cond += ` AND (created_at, id) < (?, ?)`
		args = append(args, created, id)
	}
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id, name, bytes, inbox, EXISTS (SELECT 1 FROM share_sources s WHERE s.share_id = shares.id),
			created_at FROM shares WHERE `+cond+` ORDER BY created_at DESC, id DESC LIMIT ?`, append(args, limit+1)...)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var s OwnedShare
			var created int64
			if err := rows.Scan(&s.ID, &s.Name, &s.Bytes, &s.Inbox, &s.Linked, &created); err != nil {
				return err
			}
			s.CreatedAt = fromNS(created)
			out = append(out, s)
			return nil
		})
	})
	if err != nil {
		return nil, "", err
	}
	if len(out) > limit {
		out = out[:limit]
		last := out[limit-1]
		next = strconv.FormatInt(toNS(last.CreatedAt), 10) + ":" + last.ID
	}
	return out, next, nil
}
