package metadb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	_ "modernc.org/sqlite"
)

// FileName is the database's name inside the data directory.
const FileName = "hyperdrop.db"

// DB is an open metadata store.
type DB struct {
	w *sql.DB // one connection; every write transaction starts BEGIN IMMEDIATE
	r *sql.DB // read pool

	// writes counts the write transactions opened, so a test can prove a
	// read path takes the write lock only when it has something to write.
	writes atomic.Int64

	subMu sync.Mutex
	subs  map[chan struct{}]struct{}
}

// writeCount is what the tests read off that counter.
func (db *DB) writeCount() int64 { return db.writes.Load() }

func dsn(path string, immediate bool) string {
	s := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)"
	if immediate {
		s += "&_txlock=immediate"
	}
	return s
}

// Open opens or creates <dataDir>/hyperdrop.db. A directory holding a 2.x
// `schema` file is refused before anything is created.
func Open(dataDir string) (*DB, error) {
	if _, err := os.Stat(filepath.Join(dataDir, "schema")); err == nil {
		return nil, ErrOldVolume
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(dataDir, FileName)
	w, err := sql.Open("sqlite", dsn(path, true))
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	w.SetConnMaxLifetime(0)
	r, err := sql.Open("sqlite", dsn(path, false))
	if err != nil {
		w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(8)
	db := &DB{w: w, r: r, subs: map[chan struct{}]struct{}{}}
	if err := db.ensureSchema(); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func (db *DB) ensureSchema() error {
	return db.write(func(tx *sql.Tx) error {
		var v int
		if err := tx.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
			return err
		}
		switch {
		case v == SchemaVersion:
			return nil
		case v == 0:
			if _, err := tx.Exec(schemaSQL); err != nil {
				return fmt.Errorf("apply schema: %w", err)
			}
			_, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, SchemaVersion))
			return err
		case v > SchemaVersion:
			return fmt.Errorf("%w (stamp %d)", ErrSchemaTooNew, v)
		default:
			return fmt.Errorf("%w (stamp %d)", ErrSchemaTooOld, v)
		}
	})
}

// Close closes both handles. The last connection to close checkpoints the WAL.
func (db *DB) Close() error {
	return errors.Join(db.r.Close(), db.w.Close())
}

// write runs fn in one immediate transaction on the write connection.
func (db *DB) write(fn func(tx *sql.Tx) error) error {
	db.writes.Add(1)
	tx, err := db.w.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// read runs fn in one deferred (read) transaction so several statements see
// one snapshot.
func (db *DB) read(fn func(tx *sql.Tx) error) error {
	tx, err := db.r.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return fn(tx)
}

// scanStrings drains a one-column string result, closes it whatever happens
// and reports the error the iteration itself may have left behind.
func scanStrings(rows *sql.Rows) ([]string, error) {
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Subscribe returns a channel that receives one value after any commit that
// changed drops, and a cancel func. Wakes coalesce: a subscriber that has not
// drained its channel gets one pending wake, and the writer never blocks.
func (db *DB) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	db.subMu.Lock()
	db.subs[ch] = struct{}{}
	db.subMu.Unlock()
	return ch, func() {
		db.subMu.Lock()
		delete(db.subs, ch)
		db.subMu.Unlock()
	}
}

func (db *DB) notify() {
	db.subMu.Lock()
	defer db.subMu.Unlock()
	for ch := range db.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}
