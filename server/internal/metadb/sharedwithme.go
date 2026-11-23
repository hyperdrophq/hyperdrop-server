package metadb

import (
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	"hyperdrop/server/internal/shareid"
)

// DefaultSharedLimit is the page SharedWithMe answers when asked for none.
const DefaultSharedLimit = 100

// SharedRow is one share in a person's Shared with me: the share, what the
// person may do on it, and when and by whom the newest grant reaching them
// was made.
type SharedRow struct {
	Share     Share
	Access    Access
	GrantedAt time.Time
	GrantedBy string
}

// SharedQuery asks for one page of Grantee's Shared with me. After is the
// previous page's next cursor; Limit <= 0 is DefaultSharedLimit, capped at
// MaxListLimit; MaxFiles is each share's files window, <= 0 being
// DefaultMaxFilesPerShare, and a page holds at most DefaultMaxFilesPerPage
// files in all, as a List page does.
type SharedQuery struct {
	Grantee, After  string
	Limit, MaxFiles int
}

// sharedCond is the SQL condition true while Shared with me lists the share
// share to the account user, beyond user viewing it (grantViews): user does
// not own it, it is no Receive Inbox, it has not expired, and its owner is
// active and not expired. user and share are SQL expressions; its two
// placeholders are the time now.
func sharedCond(user, share string) string {
	return `EXISTS (SELECT 1 FROM shares sh JOIN users o ON o.username = sh.owner
		WHERE sh.id = ` + share + ` AND sh.owner <> ` + user + ` AND sh.inbox = 0
		AND (sh.expires_at IS NULL OR sh.expires_at > ?)
		AND o.disabled = 0 AND (o.account_expires_at IS NULL OR o.account_expires_at > ?))`
}

// sharedSet is the statement head every Shared with me read starts from:
// r, the grants reaching the account (grantsReaching), and best, one row
// per share they reach with the newest grant's time and the union of their
// switches. Its two placeholders are the account.
const sharedSet = `WITH r AS (%s),
	best AS (SELECT share_id, max(granted_at) AS at, max(a) AS a, max(e) AS e, max(s) AS s
		FROM r GROUP BY share_id)`

// sharedWhere is the condition on best b that Shared with me lists:
// sharing with people is not paused (sharingLive) and sharedCond holds. Its
// placeholders are the account and the time now twice.
var sharedWhere = sharingLive + ` AND ` + sharedCond("?", "b.share_id")

// SharedWithMe answers one page of the shares Grantee views without owning
// them (grantsReaching) that Shared with me lists (sharedCond), newest
// grant first, then by id, and the cursor of the next page, "" after the
// last. Each row carries the union of the grants' switches (none on a
// linked share) and the newest grant's time and granter. While sharing
// with people is paused it answers nothing. An After that is no cursor is
// ErrBadRequest. A share leaves the list the moment it or its owner
// expires; its grantees' feeds learn of that from the share's next row or a
// reset, since an expiry that simply passes writes nothing.
func (db *DB) SharedWithMe(q SharedQuery) (rows []SharedRow, next string, err error) {
	if q.Limit <= 0 {
		q.Limit = DefaultSharedLimit
	}
	q.Limit = min(q.Limit, MaxListLimit)
	if q.MaxFiles <= 0 {
		q.MaxFiles = DefaultMaxFilesPerShare
	}
	now := toNS(time.Now())
	args := []any{q.Grantee, q.Grantee, q.Grantee, now, now}
	after := ""
	if q.After != "" {
		at, id, err := parseSharedCursor(q.After)
		if err != nil {
			return nil, "", err
		}
		after = ` AND (b.at, b.share_id) < (?, ?)`
		args = append(args, at, id)
	}
	args = append(args, q.Limit)
	err = db.read(func(tx *sql.Tx) error {
		res, err := tx.Query(fmt.Sprintf(sharedSet, grantsReaching("?", ""))+`
			SELECT b.share_id, b.at,
				(SELECT r.granted_by FROM r WHERE r.share_id = b.share_id ORDER BY r.granted_at DESC, r.granted_by LIMIT 1),
				b.a, b.e, b.s, EXISTS (SELECT 1 FROM share_sources src WHERE src.share_id = b.share_id)
			FROM best b WHERE `+sharedWhere+after+`
			ORDER BY b.at DESC, b.share_id DESC LIMIT ?`, args...)
		if err != nil {
			return err
		}
		var ids []string
		err = eachRow(res, func() error {
			var row SharedRow
			var when int64
			var r Rights
			var linked bool
			if err := res.Scan(&row.Share.ID, &when, &row.GrantedBy, &r.Add, &r.Edit, &r.Share, &linked); err != nil {
				return err
			}
			row.GrantedAt = fromNS(when)
			row.Access = accessFrom(false, true, linked, 1, r)
			ids = append(ids, row.Share.ID)
			rows = append(rows, row)
			return nil
		})
		if err != nil || len(rows) == 0 {
			return err
		}
		shares, err := fetchPage(tx, ids, q.MaxFiles, DefaultMaxFilesPerPage)
		if err != nil {
			return err
		}
		byID := make(map[string]Share, len(shares))
		for _, d := range shares {
			byID[d.ID] = d
		}
		for i := range rows {
			rows[i].Share = byID[rows[i].Share.ID]
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	if len(rows) == q.Limit {
		last := rows[len(rows)-1]
		next = strconv.FormatInt(toNS(last.GrantedAt), 10) + "." + last.Share.ID
	}
	return rows, next, nil
}

// parseSharedCursor reads a Shared with me cursor, "<granted_at>.<id>".
func parseSharedCursor(c string) (at int64, id string, err error) {
	ns, id, ok := strings.Cut(c, ".")
	if !ok || !shareid.ValidID(id) {
		return 0, "", fmt.Errorf("%w: cursor", ErrBadRequest)
	}
	at, err = strconv.ParseInt(ns, 10, 64)
	if err != nil {
		return 0, "", fmt.Errorf("%w: cursor", ErrBadRequest)
	}
	return at, id, nil
}

// SharedCount answers how many shares Grantee's Shared with me lists, 0
// while sharing with people is paused.
func (db *DB) SharedCount(grantee string) (n int, err error) {
	now := toNS(time.Now())
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(fmt.Sprintf(sharedSet, grantsReaching("?", ""))+`
			SELECT count(*) FROM best b WHERE `+sharedWhere,
			grantee, grantee, grantee, now, now).Scan(&n)
	})
	return n, err
}
