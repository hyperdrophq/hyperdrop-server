package metadb

import (
	"database/sql"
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
// mutation's own transaction.
func recordChange(tx *sql.Tx, owner, id string, deleted bool, now time.Time) error {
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
