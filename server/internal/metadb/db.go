package metadb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

// FileName is the database's name inside the data directory.
const FileName = "hyperdrop.db"

// OldVolumeFileName is the schema stamp file a 2.x volume holds. Open and
// OpenAsIs refuse a directory holding it, and a caller that answers before
// opening anything reads it directly.
const OldVolumeFileName = "schema"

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

// Open opens or creates <dataDir>/hyperdrop.db and carries an older stamp
// forward through schemaSteps. It is what the serving process calls. A
// directory holding a 2.x `schema` file is refused before anything is
// created.
func Open(dataDir string) (*DB, error) { return open(dataDir, true) }

// OpenAsIs opens the database without changing its stamp: a stamp the ladder
// knows is accepted and left for the serving process to upgrade. The operator
// subcommands (checkschema, checkdb, admins, resetadmin, reset2fa) use it
// because the provisioner runs them while the previous server still serves
// the volume, and a rollback restarts that server against whatever stamp it
// finds. A *DB opened this way answers the account tables, whose shape is the
// same at every stamp the ladder knows; a shares-table read against an unupgraded volume
// fails on the columns it lacks.
func OpenAsIs(dataDir string) (*DB, error) { return open(dataDir, false) }

func open(dataDir string, upgrade bool) (*DB, error) {
	if _, err := os.Stat(filepath.Join(dataDir, OldVolumeFileName)); err == nil {
		return nil, ErrOldVolume
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(dataDir, FileName)
	// The serving process checks the file before it opens it, and a file
	// that fails is replaced by the newest good backup (backup.go). The
	// operator subcommands open the volume as it is: another server may be
	// serving it.
	recovered := false
	if upgrade {
		if err := QuickCheck(path); err != nil {
			log.Printf("database: %v", err)
			if !errors.Is(err, ErrCorrupt) {
				return nil, err
			}
			if err := recoverDatabase(dataDir, time.Now()); err != nil {
				return nil, err
			}
			recovered = true
		}
	}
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
	if err := db.ensureSchema(upgrade); err != nil {
		db.Close()
		return nil, err
	}
	if recovered {
		if err := db.forgetJournal(time.Now()); err != nil {
			db.Close()
			return nil, err
		}
	}
	return db, nil
}

// ensureSchema brings the stamp to SchemaVersion: a fresh database gets the
// whole schema, an older stamp runs each step in order, both inside the one
// transaction that restamps. With upgrade false an older stamp the ladder
// knows is accepted untouched. A stamp above SchemaVersion, and one below it
// with no step, are refused.
func (db *DB) ensureSchema(upgrade bool) error {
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
			return stamp(tx, SchemaVersion)
		case v > SchemaVersion:
			return fmt.Errorf("%w (stamp %d)", ErrSchemaTooNew, v)
		}
		for from := v; from < SchemaVersion; from++ {
			if _, ok := schemaSteps[from]; !ok {
				return fmt.Errorf("%w (stamp %d)", ErrSchemaTooOld, v)
			}
		}
		if !upgrade {
			return nil
		}
		for from := v; from < SchemaVersion; from++ {
			if _, err := tx.Exec(schemaSteps[from]); err != nil {
				return fmt.Errorf("upgrade schema from stamp %d to %d: %w", from, from+1, err)
			}
		}
		return stamp(tx, SchemaVersion)
	})
}

func stamp(tx *sql.Tx, v int) error {
	_, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, v))
	return err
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

// eachRow calls fn once per row of rows, fn scanning the current row itself,
// and closes rows whatever happens. It answers fn's first error, which stops
// the iteration, or else the error the iteration itself left behind.
func eachRow(rows *sql.Rows, fn func() error) error {
	defer rows.Close()
	for rows.Next() {
		if err := fn(); err != nil {
			return err
		}
	}
	return rows.Err()
}

// scanStrings drains a one-column string result.
func scanStrings(rows *sql.Rows) ([]string, error) {
	var out []string
	err := eachRow(rows, func() error {
		var s string
		if err := rows.Scan(&s); err != nil {
			return err
		}
		out = append(out, s)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Subscribe returns a channel that receives one value after any commit that
// changed shares, and a cancel func. Wakes coalesce: a subscriber that has not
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
