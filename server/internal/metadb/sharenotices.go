package metadb

import (
	"database/sql"
	"time"

	"hyperdrop/server/internal/shareid"
)

// The kinds of an owed notice: added tells a person a share is now shared
// with them, owner that they were made its owner.
const (
	NoticeAdded = "added"
	NoticeOwner = "owner"
)

// noticesLimit is the most notices one OwedNotices call answers.
const noticesLimit = 200

// Notice is one notification a person is owed about a share. Slack asks for
// the company login's message too.
type Notice struct {
	ShareID, ShareName, Username, Kind, Actor string
	Slack                                     bool
	At                                        time.Time
}

// oweNotice records a notice inside the caller's transaction. A notice of
// the same share, person and kind still owed is replaced.
func oweNotice(tx *sql.Tx, shareID, username, kind, actor string, slack bool, now time.Time) error {
	_, err := tx.Exec(`INSERT INTO share_notices(share_id, username, kind, actor, slack, at) VALUES(?, ?, ?, ?, ?, ?)
		ON CONFLICT(share_id, username, kind) DO UPDATE SET actor = excluded.actor, slack = excluded.slack, at = excluded.at`,
		shareID, username, kind, actor, slack, toNS(now))
	return err
}

// owedNotices is OwedNotices' statement for the oldest first: the notices
// in the order of share_notices_at, which is its ORDER BY, each with its
// share's name. Its one argument is the limit.
const owedNotices = `SELECT n.share_id, s.name, n.username, n.kind, n.actor, n.slack, n.at
	FROM share_notices n CROSS JOIN shares s ON s.id = n.share_id
	ORDER BY n.at, n.share_id, n.username, n.kind LIMIT ?`

// owedNoticeAfter is the first notice, in share_notices_at's order, of a
// later act than the one its arguments name (a time and a share): one grant
// or change of owner records its notices under one time and share, so this
// skips the rest of that act's notices by the index.
const owedNoticeAfter = `SELECT n.share_id, s.name, n.username, n.kind, n.actor, n.slack, n.at
	FROM share_notices n CROSS JOIN shares s ON s.id = n.share_id
	WHERE (n.at, n.share_id) > (?, ?) ORDER BY n.at, n.share_id, n.username, n.kind LIMIT 1`

// OwedNotices answers up to limit of the notices still owed: first the
// oldest notice of each act that owes some (one grant or change of owner,
// oldest act first), so the notices of a grant to a large group never hold
// back another person's, then the rest oldest first. A limit outside 1 to
// 200 reads 200. It reads at most limit seeks and twice limit rows of the
// share_notices_at index, whatever the number owed.
func (db *DB) OwedNotices(limit int) (out []Notice, err error) {
	if limit <= 0 || limit > noticesLimit {
		limit = noticesLimit
	}
	err = db.read(func(tx *sql.Tx) error {
		out = out[:0]
		taken := map[[3]string]bool{}
		scan := func(rows *sql.Rows) error {
			return eachRow(rows, func() error {
				var n Notice
				var when int64
				if err := rows.Scan(&n.ShareID, &n.ShareName, &n.Username, &n.Kind, &n.Actor, &n.Slack, &when); err != nil {
					return err
				}
				n.At = fromNS(when)
				key := [3]string{n.ShareID, n.Username, n.Kind}
				if !taken[key] && len(out) < limit {
					taken[key] = true
					out = append(out, n)
				}
				return nil
			})
		}
		at, share := int64(-1), ""
		for len(out) < limit {
			before := len(out)
			rows, err := tx.Query(owedNoticeAfter, at, share)
			if err != nil {
				return err
			}
			if err := scan(rows); err != nil {
				return err
			}
			if len(out) == before {
				break
			}
			last := out[len(out)-1]
			at, share = toNS(last.At), last.ShareID
		}
		if len(out) == limit {
			return nil
		}
		rows, err := tx.Query(owedNotices, 2*limit)
		if err != nil {
			return err
		}
		return scan(rows)
	})
	return out, err
}

// DropNotice deletes one owed notice; one already gone, or an id naming no
// share, is no error.
func (db *DB) DropNotice(shareID, username, kind string) error {
	if !shareid.ValidID(shareID) {
		return nil
	}
	_, err := db.execCount(`DELETE FROM share_notices WHERE share_id = ? AND username = ? AND kind = ?`, shareID, username, kind)
	return err
}
