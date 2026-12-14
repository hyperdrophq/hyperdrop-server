package metadb

import (
	"database/sql"
	"errors"
	"strconv"
	"time"
)

// Change is one journal row: which share changed, for whom, and whether the
// change was its deletion.
type Change struct {
	Seq     int64
	Owner   string
	ShareID string
	Deleted bool
}

// recordChange appends the journal row every mutation owes, inside the
// mutation's own transaction. Consecutive changes to one share coalesce into
// the newest row, so a burst of commits into one share is one row rather
// than one per file: only the newest row of the whole table is a
// candidate, which keeps the order between shares intact, and a reader
// whose cursor sat on the replaced row re-reads that share once. A share
// someone is shared with also gets a content row in the grantee journal
// (recordContentChange), coalesced the same way: recordChange is for a
// change the people a share is shared with can see, recordOwnerChange for
// one only its owner sees.
func recordChange(tx *sql.Tx, owner, id string, deleted bool, now time.Time) error {
	if err := recordOwnerChange(tx, owner, id, deleted, now); err != nil {
		return err
	}
	return recordContentChange(tx, id, now)
}

// recordOwnerChange appends the owner's journal row alone (recordChange),
// for a change nobody else the share is shared with can see: a visit count,
// a pin, a seen mark, the notification switch, the password, a scheduled
// change still pending, a grant's level (which moves no people count, and
// which each account the grant reaches learns by a grant row of its own).
func recordOwnerChange(tx *sql.Tx, owner, id string, deleted bool, now time.Time) error {
	if _, err := tx.Exec(`DELETE FROM changes WHERE seq = (SELECT max(seq) FROM changes)
		AND owner = ? AND share_id = ? AND deleted = ?`, owner, id, deleted); err != nil {
		return err
	}
	_, err := tx.Exec(`INSERT INTO changes(owner, share_id, deleted, at) VALUES(?, ?, ?, ?)`, owner, id, deleted, toNS(now))
	return err
}

// ownedShare is one share and its owner.
type ownedShare struct{ id, owner string }

// ownedShares reads the shares (id, owner) the query's rows name, inside
// tx, before a write takes away what names them.
func ownedShares(tx *sql.Tx, query string, args ...any) ([]ownedShare, error) {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	var out []ownedShare
	err = eachRow(rows, func() error {
		var s ownedShare
		if err := rows.Scan(&s.id, &s.owner); err != nil {
			return err
		}
		out = append(out, s)
		return nil
	})
	return out, err
}

// recordSharesChanged writes each share's journal rows (recordChange), for
// a write that took grants off them by deleting what they named: run after
// the delete, so a content row is written only for a share someone is still
// shared with.
func recordSharesChanged(tx *sql.Tx, shares []ownedShare, now time.Time) error {
	for _, s := range shares {
		if err := recordChange(tx, s.owner, s.id, false, now); err != nil {
			return err
		}
	}
	return nil
}

// commit runs a mutation and wakes subscribers once it is durable.
func (db *DB) commit(fn func(tx *sql.Tx) error) error {
	if err := db.write(fn); err != nil {
		return err
	}
	db.notify()
	return nil
}

// Batch is one page of the change journal.
type Batch struct {
	Changes []Change
	Next    string // cursor to pass next time
	More    bool   // the window held more than limit
	Reset   bool   // the cursor was unusable: re-walk, then continue from Next
}

// prunedKey is the meta key of the share journal's pruned watermark.
const prunedKey = "changes_pruned_through"

// journals are the change journals, each a table whose seq a cursor names
// and the meta key of its pruned watermark.
var journals = []struct{ table, prunedKey string }{
	{"changes", prunedKey},
	{"grant_changes", grantPrunedKey},
}

// prunedThrough answers the watermark stored under key: the highest seq a
// prune or a restore removed from its journal, 0 for none.
func prunedThrough(tx *sql.Tx, key string) (int64, error) {
	var v string
	err := tx.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(v, 10, 64)
}

// headSeq answers the newest seq of the journal table whose watermark is
// stored under key.
func headSeq(tx *sql.Tx, table, key string) (int64, error) {
	var v sql.NullInt64
	if err := tx.QueryRow(`SELECT max(seq) FROM ` + table).Scan(&v); err != nil {
		return 0, err
	}
	if v.Valid {
		return v.Int64, nil
	}
	// Nothing retained: the watermark is the newest seq that ever existed.
	return prunedThrough(tx, key)
}

// cursorWithin reads a journal cursor against the journal's watermark and
// head, and answers false for one the client must re-walk from: one that is
// no number, one below the watermark (its rows are pruned), and one past
// the head, which names a journal this database never wrote (the database
// was restored from a backup), so the client's copy holds shares that no
// longer exist.
func cursorWithin(cursor string, pruned, head int64) (int64, bool) {
	since, err := strconv.ParseInt(cursor, 10, 64)
	if err != nil || since < pruned || since > head {
		return 0, false
	}
	return since, true
}

// Cursor is where a client that has just walked everything continues from.
func (db *DB) Cursor() (c string, err error) {
	err = db.read(func(tx *sql.Tx) error {
		h, err := headSeq(tx, "changes", prunedKey)
		c = strconv.FormatInt(h, 10)
		return err
	})
	return
}

func (db *DB) Since(cursor, owner string, limit int) (b Batch, err error) {
	if limit <= 0 {
		limit = 500
	}
	err = db.read(func(tx *sql.Tx) error {
		head, err := headSeq(tx, "changes", prunedKey)
		if err != nil {
			return err
		}
		pruned, err := prunedThrough(tx, prunedKey)
		if err != nil {
			return err
		}
		since, ok := cursorWithin(cursor, pruned, head)
		if !ok {
			b = Batch{Reset: true, Next: strconv.FormatInt(head, 10)}
			return nil
		}
		// Rows newer than the cursor, the owner's newest per share only, in
		// seq order, plus one to learn whether more remain. Only the same
		// owner's rows hide one: after a change of owner the old owner's
		// delete row stands although the new owner's add row is newer.
		q := `SELECT c.seq, c.owner, c.share_id, c.deleted FROM changes c
			WHERE c.seq > ? AND c.owner = ?
			AND NOT EXISTS (SELECT 1 FROM changes n WHERE n.share_id = c.share_id AND n.owner = c.owner AND n.seq > c.seq)
			ORDER BY c.seq LIMIT ?`
		rows, err := tx.Query(q, since, owner, limit+1)
		if err != nil {
			return err
		}
		err = eachRow(rows, func() error {
			var c Change
			if err := rows.Scan(&c.Seq, &c.Owner, &c.ShareID, &c.Deleted); err != nil {
				return err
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

// PruneChanges deletes the rows of both change journals (the owners' and
// the grantees') older than the cutoff, answers how many, and remembers per
// journal the highest seq it removed, which is what turns an old cursor
// into a Reset. A watermark already past that seq stays where it is
// (restartGrantFeed sets one above rows the journal still holds), so a prune
// never makes an ended cursor readable again.
//
// A journal is read from its oldest row in seq order and the prune stops at
// the first row at or after the cutoff: rows are written with the time of
// their write, so the rows before it are the old ones, and a row a clock
// step put out of order waits for a later prune. Each transaction removes at
// most pruneBatch rows, so a prune costs what it removes and never holds the
// writer for long.
func (db *DB) PruneChanges(olderThan time.Time) (n int, err error) {
	for _, j := range journals {
		for {
			removed, more, err := db.pruneJournal(j.table, j.prunedKey, toNS(olderThan))
			n += removed
			if err != nil {
				return n, err
			}
			if !more {
				break
			}
		}
	}
	return n, nil
}

// pruneBatch is the most journal rows one prune transaction removes.
const pruneBatch = 10000

// pruneJournal removes, in one transaction, the oldest rows of table written
// before cutoff, at most pruneBatch of them, and answers how many and
// whether a next batch may hold more.
func (db *DB) pruneJournal(table, prunedKey string, cutoff int64) (removed int, more bool, err error) {
	err = db.write(func(tx *sql.Tx) error {
		removed, more = 0, false
		rows, err := tx.Query(`SELECT seq, at FROM `+table+` ORDER BY seq LIMIT ?`, pruneBatch+1)
		if err != nil {
			return err
		}
		var top int64
		read, stopped := 0, false
		err = eachRow(rows, func() error {
			if stopped {
				return nil
			}
			var seq, at int64
			if err := rows.Scan(&seq, &at); err != nil {
				return err
			}
			if at >= cutoff || read == pruneBatch {
				stopped = true
				return nil
			}
			top = seq
			read++
			return nil
		})
		if err != nil || read == 0 {
			return err
		}
		res, err := tx.Exec(`DELETE FROM `+table+` WHERE seq <= ?`, top)
		if err != nil {
			return err
		}
		c, _ := res.RowsAffected()
		removed, more = int(c), read == pruneBatch
		pruned, err := prunedThrough(tx, prunedKey)
		if err != nil || top <= pruned {
			return err
		}
		return setMeta(tx, prunedKey, strconv.FormatInt(top, 10))
	})
	return removed, more, err
}
