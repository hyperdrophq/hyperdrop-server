package metadb

import (
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The kinds of a grant_changes row. A grant row tells the grantee a share
// is now shared with them, a remove row that it no longer is, a content row
// (grantee "*") that a shared share's content changed, and a reset row
// (share "") that the grantee's list must be walked again.
const (
	grantChangeGrant   = "grant"
	grantChangeRemove  = "remove"
	grantChangeContent = "content"
	grantChangeReset   = "reset"
)

// grantAnyone is the grantee of a content row: every account that views
// the share when the row is read.
const grantAnyone = "*"

// grantPrunedKey is the meta key of the grantee journal's pruned watermark.
const grantPrunedKey = "grant_changes_pruned_through"

// recordGrantChange appends one row to the grantee journal inside the
// caller's transaction; notify marks a grant row written for a grant made
// with Notify on that owes the grantee a notice, the desktop apps' signal.
// When the newest row of the whole table is the same grantee, share, kind
// and mark it is replaced, as recordChange coalesces, so a burst of one
// change is one row and the order between rows stays intact. A marked row
// is never replaced by an unmarked one: a reader that has not seen it is
// still told (GrantSince), and one that has is not told twice.
func recordGrantChange(tx *sql.Tx, grantee, shareID, kind string, notify bool, now time.Time) error {
	return recordGrantChangeBy(tx, grantee, shareID, kind, notify, "", now)
}

// recordGrantChangeBy is recordGrantChange naming, on a marked row, the
// person whose grant owes the notice (actor), whom the feed names as the
// shareAdded push names them. An unmarked row names nobody.
func recordGrantChangeBy(tx *sql.Tx, grantee, shareID, kind string, notify bool, actor string, now time.Time) error {
	if _, err := tx.Exec(`DELETE FROM grant_changes WHERE seq = (SELECT max(seq) FROM grant_changes)
		AND grantee = ? AND share_id = ? AND kind = ? AND notify = ?`, grantee, shareID, kind, notify); err != nil {
		return err
	}
	var by any
	if notify && actor != "" {
		by = actor
	}
	_, err := tx.Exec(`INSERT INTO grant_changes(grantee, share_id, kind, at, notify, actor) VALUES(?, ?, ?, ?, ?, ?)`,
		grantee, shareID, kind, toNS(now), notify, by)
	return err
}

// restartGrantFeed makes every cursor of the grantee feed issued so far
// answer Reset, inside the caller's transaction: it appends a marker row no
// account reads (a reset row of the grantee "") and moves the journal's
// pruned watermark to it, so no row before it is read again. The serving
// open runs it unless a clean-close record it trusts says a build that keeps
// this journal left the file as it is (ensureSchema). Any other writer may
// have been a release that does not know the journal, serving the volume
// after a rollback: it deletes a share or an account, or creates an account
// under a name the journal's rows carry, and writes no row, so a grantee's
// copy is right again only after a walk of Shared with me, and the rows
// written for a name belong to whoever held it then.
func restartGrantFeed(tx *sql.Tx, now time.Time) error {
	res, err := tx.Exec(`INSERT INTO grant_changes(grantee, share_id, kind, at) VALUES('', '', ?, ?)`,
		grantChangeReset, toNS(now))
	if err != nil {
		return err
	}
	seq, err := res.LastInsertId()
	if err != nil {
		return err
	}
	return setMeta(tx, grantPrunedKey, strconv.FormatInt(seq, 10))
}

// recordGrantChanges appends to the grantee journal, inside the caller's
// transaction and in one statement, the rows sel selects: its columns are
// (grantee, share_id, kind, notify, actor), its ORDER BY is the order the
// rows are written in, and no row repeats the one before it. It is the one
// way a change is recorded for everyone a grant reaches, and writes what
// recordGrantChangeBy would for each row in turn: when the journal's newest
// row before the write is the first new row's grantee, share, kind and mark,
// it is replaced. It answers the journal's newest seq before the write (0
// for an empty journal), so the rows written are the ones after it.
func recordGrantChanges(tx *sql.Tx, now time.Time, sel string, args ...any) (after int64, err error) {
	var head sql.NullInt64
	if err := tx.QueryRow(`SELECT max(seq) FROM grant_changes`).Scan(&head); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`INSERT INTO grant_changes(at, grantee, share_id, kind, notify, actor)
		SELECT ?, * FROM (`+sel+`)`, append([]any{toNS(now)}, args...)...); err != nil {
		return 0, err
	}
	if !head.Valid {
		return 0, nil
	}
	_, err = tx.Exec(`DELETE FROM grant_changes WHERE seq = ?1 AND (grantee, share_id, kind, notify) =
		(SELECT f.grantee, f.share_id, f.kind, f.notify FROM grant_changes f WHERE f.seq > ?1 ORDER BY f.seq LIMIT 1)`,
		head.Int64)
	return head.Int64, err
}

// recordResets writes a reset row for each account of usernames, which
// holds no name twice, in their order.
func recordResets(tx *sql.Tx, usernames []string, now time.Time) error {
	if len(usernames) == 0 {
		return nil
	}
	_, err := recordGrantChanges(tx, now, `SELECT j.value, '', '`+grantChangeReset+`', 0, NULL FROM json_each(?) j ORDER BY j.key`,
		idSet(usernames))
	return err
}

// recordContentChange appends a content row for the share when anyone is
// shared with it (a grant of either kind on it). A share nobody is shared
// with costs one read and writes nothing here.
func recordContentChange(tx *sql.Tx, shareID string, now time.Time) error {
	var shared bool
	if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM share_user_grants WHERE share_id = ?1)
		OR EXISTS (SELECT 1 FROM share_group_grants WHERE share_id = ?1)`, shareID).Scan(&shared); err != nil {
		return err
	}
	if !shared {
		return nil
	}
	return recordGrantChange(tx, grantAnyone, shareID, grantChangeContent, false, now)
}

// recordShareGone writes a remove row for every account that views the
// share as a grantee (grantViews), inside the transaction that deletes the
// share before its rows go: the grants go with the share, so afterwards
// nothing names who viewed it.
func recordShareGone(tx *sql.Tx, shareID string, now time.Time) error {
	_, err := recordGrantChanges(tx, now, granteeRows(grantChangeRemove), shareID)
	return err
}

// grantees is the head and the FROM and WHERE of a statement over every
// account (c.u) that views the share p.id, its one argument, as a grantee
// now (grantViews): among the accounts holding a grant of their own on it
// and the members of the groups granted it.
var grantees = `WITH p(id) AS (SELECT ?),
	c(u) AS (SELECT ug.username FROM p JOIN share_user_grants ug ON ug.share_id = p.id
		UNION SELECT m.username FROM p JOIN share_group_grants gg ON gg.share_id = p.id
		JOIN group_members m ON m.group_id = gg.group_id)
	SELECT %s FROM c, p WHERE ` + grantViews("c.u", "p.id") + ` ORDER BY c.u`

// granteeRows selects a journal row of the kind for each of the share's
// grantees, by username (recordGrantChanges); its one argument is the share.
func granteeRows(kind string) string {
	return fmt.Sprintf(grantees, `c.u, p.id, '`+kind+`', 0, NULL`)
}

// granteesOf answers the share's grantees, by username.
func granteesOf(tx *sql.Tx, shareID string) ([]string, error) {
	return queryStrings(tx, fmt.Sprintf(grantees, `c.u`), shareID)
}

// GrantChange is one entry of a grantee's feed: the share it names is
// shared with them (neither flag), no longer is (Removed), or their whole
// list must be walked again (Reset, with no share). Seq is the journal row
// the entry is read from. Notify, on an entry neither Removed nor Reset,
// says a grant made with Notify on gave the grantee the share inside the
// window the entry covers: after the cursor read from, up to Seq. At and
// Actor, on a Notify entry, are the newest such grant's: when it was made,
// which is the instant its notice is owed from, and who made it ("" when
// the row names nobody).
type GrantChange struct {
	Seq                    int64
	ShareID                string
	Removed, Reset, Notify bool
	At                     time.Time
	Actor                  string
}

// GrantBatch is one page of a grantee's feed.
type GrantBatch struct {
	Changes []GrantChange
	Next    string // cursor to pass next time
	More    bool   // the window held more than limit
	Reset   bool   // the cursor was unusable: re-walk Shared with me, then continue from Next
}

// GrantCursor is where a client that has just walked Shared with me
// continues the feed from.
func (db *DB) GrantCursor() (c string, err error) {
	err = db.read(func(tx *sql.Tx) error {
		h, err := headSeq(tx, "grant_changes", grantPrunedKey)
		c = strconv.FormatInt(h, 10)
		return err
	})
	return
}

// grantFeed is GrantSince's statement: a row of the grantee's own, or a
// content row of a share the grantee views; a newer row of the same share
// hides it when it is one of those too, so a content row of a share the
// grantee no longer views never hides the remove row before it. The rows
// come from two searches of grant_changes_grantee, the grantee's and the
// content rows', each from the cursor on and in seq order, merged, so a page
// reads no other account's rows and stops at its limit. Its arguments are
// numbered: the grantee, the cursor, the time now and the limit.
var grantFeed = `WITH w AS (
		SELECT c.seq, c.share_id, c.kind, c.grantee, ` + grantViews("?1", "c.share_id") + ` AS views
			FROM grant_changes c WHERE c.grantee = ?1 AND c.seq > ?2
		UNION ALL
		SELECT c.seq, c.share_id, c.kind, c.grantee, ` + grantViews("?1", "c.share_id") + `
			FROM grant_changes c WHERE c.grantee = '` + grantAnyone + `' AND c.seq > ?2 AND ?1 <> '` + grantAnyone + `')
	SELECT w.seq, w.share_id, w.kind, w.views AND ` +
	strings.NewReplacer("?", "?3", "@u", "?1").Replace(sharedCond("@u", "w.share_id")) + `,
		m.at, coalesce(m.actor, '')
	FROM w LEFT JOIN grant_changes m ON m.seq = (SELECT max(n.seq) FROM grant_changes n
		WHERE n.grantee = ?1 AND n.share_id = w.share_id AND n.kind = 'grant' AND n.notify = 1
		AND n.seq > ?2 AND n.seq <= w.seq) WHERE (w.grantee = ?1 OR w.views)
	AND NOT EXISTS (SELECT 1 FROM grant_changes n WHERE n.share_id = w.share_id AND n.seq > w.seq
		AND (n.grantee = ?1 OR (n.grantee = '*' AND w.views)))
	ORDER BY w.seq LIMIT ?4`

// GrantSince answers the grantee's feed after cursor: the rows written for
// the grantee and the content rows of the shares the grantee views now
// (grantViews), the newest of them per share only, in journal order, at
// most limit (500 when 0 or less). An entry reads Removed when its row is a
// remove row or Shared with me no longer lists the share to the grantee
// (sharedCond), whatever its row says. The cursor is judged as Since judges
// one, against this journal's watermark. While sharing with people is
// paused the grantee views no share, so only the rows written for the
// grantee are read: the reset rows of the pause and of the resume among
// them. For the grantee "" (no account: a deleted account's rows carry it)
// it answers an empty batch continuing from the head.
func (db *DB) GrantSince(cursor, grantee string, limit int) (b GrantBatch, err error) {
	if limit <= 0 {
		limit = 500
	}
	now := toNS(time.Now())
	err = db.read(func(tx *sql.Tx) error {
		head, err := headSeq(tx, "grant_changes", grantPrunedKey)
		if err != nil {
			return err
		}
		if grantee == "" {
			b = GrantBatch{Next: strconv.FormatInt(head, 10)}
			return nil
		}
		pruned, err := prunedThrough(tx, grantPrunedKey)
		if err != nil {
			return err
		}
		since, ok := cursorWithin(cursor, pruned, head)
		if !ok {
			b = GrantBatch{Reset: true, Next: strconv.FormatInt(head, 10)}
			return nil
		}
		rows, err := tx.Query(grantFeed, grantee, since, now, limit+1)
		if err != nil {
			return err
		}
		err = eachRow(rows, func() error {
			var c GrantChange
			var kind string
			var listed bool
			var notifyAt sql.NullInt64
			var actor string
			if err := rows.Scan(&c.Seq, &c.ShareID, &kind, &listed, &notifyAt, &actor); err != nil {
				return err
			}
			c.Reset = kind == grantChangeReset
			c.Removed = !c.Reset && (kind == grantChangeRemove || !listed)
			c.Notify = notifyAt.Valid && !c.Reset && !c.Removed
			if c.Notify {
				c.At, c.Actor = fromNS(notifyAt.Int64), actor
			}
			b.Changes = append(b.Changes, c)
			return nil
		})
		if err != nil {
			return err
		}
		if len(b.Changes) > limit {
			b.Changes = b.Changes[:limit]
			b.More = true
			b.Next = strconv.FormatInt(b.Changes[limit-1].Seq, 10)
			return nil
		}
		b.Next = strconv.FormatInt(head, 10)
		return nil
	})
	return
}
