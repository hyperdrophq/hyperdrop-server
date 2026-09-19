package metadb

import (
	"database/sql"
	"errors"
	"strconv"
	"time"
)

// Change is one journal row: which drop changed, for whom, and whether the
// change was its deletion.
type Change struct {
	Seq     int64
	Owner   string
	DropID  string
	Deleted bool
	At      time.Time
}

// recordChange appends the journal row every mutation owes, inside the
// mutation's own transaction. Consecutive changes to one drop coalesce into
// the newest row, so a burst of commits into one drop is one row rather
// than one per file: only the newest row of the whole table is a
// candidate, which keeps the order between drops intact, and a reader
// whose cursor sat on the replaced row re-reads that drop once.
func recordChange(tx *sql.Tx, owner, id string, deleted bool, now time.Time) error {
	if _, err := tx.Exec(`DELETE FROM changes WHERE seq = (SELECT max(seq) FROM changes)
		AND owner = ? AND drop_id = ? AND deleted = ?`, owner, id, deleted); err != nil {
		return err
	}
	_, err := tx.Exec(`INSERT INTO changes(owner, drop_id, deleted, at) VALUES(?, ?, ?, ?)`, owner, id, deleted, toNS(now))
	return err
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

const prunedKey = "changes_pruned_through"

func prunedThrough(tx *sql.Tx) (int64, error) {
	var v string
	err := tx.QueryRow(`SELECT value FROM meta WHERE key = ?`, prunedKey).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(v, 10, 64)
}

func headSeq(tx *sql.Tx) (int64, error) {
	var v sql.NullInt64
	if err := tx.QueryRow(`SELECT max(seq) FROM changes`).Scan(&v); err != nil {
		return 0, err
	}
	if v.Valid {
		return v.Int64, nil
	}
	// Nothing retained: the watermark is the newest seq that ever existed.
	return prunedThrough(tx)
}

// Cursor is where a client that has just walked everything continues from.
func (db *DB) Cursor() (c string, err error) {
	err = db.read(func(tx *sql.Tx) error {
		h, err := headSeq(tx)
		c = strconv.FormatInt(h, 10)
		return err
	})
	return
}

func (db *DB) Since(cursor, owner string, admin bool, limit int) (b Batch, err error) {
	if limit <= 0 {
		limit = 500
	}
	err = db.read(func(tx *sql.Tx) error {
		head, err := headSeq(tx)
		if err != nil {
			return err
		}
		pruned, err := prunedThrough(tx)
		if err != nil {
			return err
		}
		since, perr := strconv.ParseInt(cursor, 10, 64)
		if perr != nil || since < pruned {
			b = Batch{Reset: true, Next: strconv.FormatInt(head, 10)}
			return nil
		}
		// Rows newer than the cursor, newest-per-drop only, in seq order,
		// plus one to learn whether more remain.
		q := `SELECT c.seq, c.owner, c.drop_id, c.deleted, c.at FROM changes c
			WHERE c.seq > ? AND (? OR c.owner = ?)
			AND NOT EXISTS (SELECT 1 FROM changes n WHERE n.drop_id = c.drop_id AND n.seq > c.seq)
			ORDER BY c.seq LIMIT ?`
		rows, err := tx.Query(q, since, admin, owner, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c Change
			var at int64
			if err := rows.Scan(&c.Seq, &c.Owner, &c.DropID, &c.Deleted, &at); err != nil {
				return err
			}
			c.At = fromNS(at)
			b.Changes = append(b.Changes, c)
		}
		if err := rows.Err(); err != nil {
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

// PruneChanges deletes journal rows older than the cutoff and remembers the
// highest seq it removed, which is what turns an old cursor into a Reset.
func (db *DB) PruneChanges(olderThan time.Time) (n int, err error) {
	err = db.write(func(tx *sql.Tx) error {
		var top sql.NullInt64
		if err := tx.QueryRow(`SELECT max(seq) FROM changes WHERE at < ?`, toNS(olderThan)).Scan(&top); err != nil {
			return err
		}
		if !top.Valid {
			return nil
		}
		res, err := tx.Exec(`DELETE FROM changes WHERE seq <= ?`, top.Int64)
		if err != nil {
			return err
		}
		c, _ := res.RowsAffected()
		n = int(c)
		_, err = tx.Exec(`INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			prunedKey, strconv.FormatInt(top.Int64, 10))
		return err
	})
	return
}
