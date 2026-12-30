package metadb

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"

	"hyperdrop/server/internal/shareid"
	"hyperdrop/server/internal/volsecret"
)

// FileName is the database's name inside the data directory.
const FileName = "hyperdrop.db"

// DB is an open metadata store.
type DB struct {
	w *sql.DB // one connection; every write transaction starts BEGIN IMMEDIATE
	r *sql.DB // read pool
	// pieceSlots holds one token for every piece of a listing or a search
	// being read (readPieces), pieceConns of them at most.
	pieceSlots chan struct{}
	// afterPageIDs, when set, runs in List between the read of a page's ids
	// and the read of its rows; tests set it.
	afterPageIDs func()

	// totpKey seals and opens second-factor secrets (totpseal.go), and
	// recoveryKey keys recovery codes (twofactor.go); both nil on a database
	// opened as is.
	totpKey     *volsecret.Key
	recoveryKey []byte

	// loginKey seals and opens company-login provider secrets
	// (loginseal.go); nil on a database opened as is.
	loginKey *volsecret.Key

	// writes counts the write transactions opened, so a test can prove a
	// read path takes the write lock only when it has something to write.
	writes atomic.Int64

	// sameName is set when the data volume folds case: it answers whether
	// the volume takes two relpaths of a share for one entry (casefold.go).
	sameName atomic.Pointer[func(shareID, held, incoming string) bool]

	// wake is who a commit wakes (wake.go).
	wake wakeHub

	// stats is what the open measured, set before the open returns.
	stats OpenStats

	// dataDir is the directory the database lives in, where Backup records
	// a check the live file owes (CheckOwedFile).
	dataDir string

	// backupMu serializes Backup: each one removes every part file it finds,
	// which must never be another backup's copy under way.
	backupMu sync.Mutex

	// lock holds the serving lock of a serving open that took it
	// (servinglock.go), until the close lets it go; nil otherwise.
	lockMu sync.Mutex
	lock   *os.File
	// strikes and list are what the open record carries beside the run
	// (openrecord.go), and closing is set once a clean close has begun,
	// all under lockMu.
	strikes int
	list    *boundFile
	closing bool
	// scimMaxUsers and scimMaxGroups are the most SCIM users and groups one
	// login keeps (SCIMMaxUsers, SCIMMaxGroups); a test lowers them on its
	// own database.
	scimMaxUsers, scimMaxGroups int
}

// OpenStats is what an open measured: the size of the database file before
// the check, whether a clean-close record was trusted in place of the check
// and the repairs (Trusted) or why not (Distrust, a serving open only), the
// share store's part of a trusted record (Volume, nil unless Trusted), why
// an open that did not trust one still ran no check (Skipped, "" when it
// ran one: a clean close by another build, or a stop of the process alone),
// the run token of the process that stopped without closing when the open
// took its record on trust (PriorRun, "" otherwise) and this open's own
// (Run, a serving open only), whether the open holds the serving lock
// (Exclusive; without it the open trusts no open record and leaves none),
// whether the check ran (a serving open only) and how long it took, the backup restored in the damaged file's place
// ("" when none), and how long each serving step of ensureSchema took.
type OpenStats struct {
	Size      int64
	Trusted   bool
	Distrust  string
	Volume    json.RawMessage
	Skipped   string
	PriorRun  string
	Run       string
	Exclusive bool
	// Contended is whether another process held the serving lock: a server
	// is live on this data directory.
	Contended bool
	Checked   bool
	Check     time.Duration
	Recovered string
	Additive  time.Duration
	Names     time.Duration
	Folds     time.Duration
	Seal      time.Duration
}

// OpenStats answers what the open that made db measured.
func (db *DB) OpenStats() OpenStats { return db.stats }

// fileURI is path as the file: URI SQLite opens. The path is escaped, so a
// ? or # in a directory name cannot end the path early and carry the
// pragmas after it away with what follows.
func fileURI(path string) string {
	return "file:" + strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
}

func dsn(path string, immediate bool) string {
	s := fileURI(path) + "?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)"
	if immediate {
		s += "&_txlock=immediate"
	}
	return s
}

// Open opens or creates <dataDir>/hyperdrop.db, checks it and replaces a
// damaged file with the newest good backup; a check that passes removes
// CheckOwedFile. It reads the volume secret, creating it on a fresh volume,
// and seals every second-factor secret a row holds in plaintext
// (totpseal.go). It is what the serving process calls. It first takes the
// record the data directory holds (CleanCloseFile, removing it) and decides
// from it what the open owes (planOpen): a clean close that still describes
// the file spares the check, and the boot repairs too when this build's
// generation and key tables closed it; an open record spares both when the
// process alone stopped, and the repairs alone when the machine did. An
// open that skipped the check and meets SQLite's corruption codes, or a
// database that does not hold the record's run token, checks the file after
// all and repairs in full. Last it leaves its own open record.
func Open(dataDir string) (*DB, error) { return open(dataDir, true) }

// OpenAsIs opens the database without the integrity-and-recover pass and
// without the volume secret, so it seals nothing, and neither takes nor
// writes the record. The
// operator subcommands (checkschema, checkdb, admins, resetadmin, reset2fa)
// use it because the provisioner runs them while the previous server still
// serves the volume, and a recovery under a serving process would race it.
func OpenAsIs(dataDir string) (*DB, error) { return open(dataDir, false) }

func open(dataDir string, serving bool) (*DB, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dataDir, FileName)
	var stats OpenStats
	if fi, err := os.Stat(path); err == nil {
		stats.Size = fi.Size()
	}
	if !serving {
		return openHandles(dataDir, nil, nil, nil, stats, nil, false)
	}
	totpKey, recoveryKey, loginKey, err := volumeKeys(dataDir)
	if err != nil {
		return nil, err
	}
	if stats.Run, err = newRun(); err != nil {
		return nil, err
	}
	// The lock is taken before the record: a process that holds it knows
	// no other serving open took or wrote a record since.
	lock, locked := lockServing(dataDir)
	if locked == lockHeld && volumeOnNetworkFS(dataDir) {
		// The lock still keeps a second server of this machine out.
		locked = lockShared
	}
	stats.Exclusive = locked == lockHeld
	stats.Contended = locked == lockBusy
	handed := false
	defer func() {
		if !handed {
			unlock(lock)
		}
	}()
	rec, found, unreadable := takeRecord(dataDir)
	if err := openSeam("record taken"); err != nil {
		return nil, err
	}
	plan := planOpen(dataDir, rec, found, unreadable, locked, &stats)
	settle := func(plan openPlan, recovered bool) (*DB, error) {
		db, err := openHandles(dataDir, totpKey, recoveryKey, loginKey, stats, &plan, recovered)
		if err != nil {
			return nil, err
		}
		db.lock, db.strikes, handed = lock, plan.strikes, true
		if err := openSeam("schema settled"); err != nil {
			_ = db.Close() // the seam's error is the one the caller needs
			return nil, err
		}
		if stats.Exclusive {
			writeOpenRecord(dataDir, stats.Run, plan.strikes, nil)
		}
		if err := openSeam("record written"); err != nil {
			_ = db.Close() // the seam's error is the one the caller needs
			return nil, err
		}
		return db, nil
	}
	if !plan.check {
		db, err := settle(plan, false)
		damaged := isCorruptionError(err)
		if err == nil || !damaged && !errors.Is(err, errOtherDatabase) {
			return db, err
		}
		log.Printf("database: %v: the file was not checked; checking it", err)
		stats.Trusted, stats.Volume, stats.Skipped, stats.PriorRun = false, nil, "", ""
		stats.Distrust = distrustOtherDatabase
		if damaged {
			stats.Distrust = distrustDamaged
		}
		plan = fullPlan()
	}
	// The file is checked before it is opened, and one that fails is
	// replaced by the newest good backup (backup.go).
	recovered := false
	checkStart := time.Now()
	err = checkFile(path, stats.Exclusive)
	stats.Checked, stats.Check = true, time.Since(checkStart)
	if err == nil {
		// The check a damaged copy left owed has run and passed.
		os.Remove(filepath.Join(dataDir, CheckOwedFile))
	} else {
		log.Printf("database: %v", err)
		if !errors.Is(err, errCorrupt) {
			return nil, err
		}
		restored, err := recoverDatabase(dataDir, time.Now())
		if err != nil {
			return nil, err
		}
		stats.Recovered = restored
		recovered = true
		plan = fullPlan()
	}
	return settle(plan, recovered)
}

// driverName is the database/sql driver the serving handles open the
// database with.
var driverName = "sqlite"

// openHandles opens the write connection and the read pool over the
// database file and settles its schema (ensureSchema; plan is the serving
// open's, nil for a database opened as is), then logs what the serving
// steps sealed and keyed. After a restore it empties the change journal
// (forgetJournal). An error closes both handles.
func openHandles(dataDir string, totpKey *volsecret.Key, recoveryKey []byte, loginKey *volsecret.Key, stats OpenStats, plan *openPlan, recovered bool) (*DB, error) {
	path := filepath.Join(dataDir, FileName)
	if err := createOwnerOnly(path); err != nil {
		return nil, err
	}
	w, err := sql.Open(driverName, dsn(path, true))
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	r, err := sql.Open(driverName, dsn(path, false))
	if err != nil {
		_ = w.Close() // the open's own error is the one the caller needs
		return nil, err
	}
	// Idle read connections stay open up to the pool's size: one closed
	// after each use reopens with the DSN's pragmas and parses the schema
	// again.
	r.SetMaxOpenConns(readConns)
	r.SetMaxIdleConns(readConns)
	db := &DB{w: w, r: r, pieceSlots: make(chan struct{}, pieceConns), totpKey: totpKey, recoveryKey: recoveryKey, loginKey: loginKey, stats: stats, dataDir: dataDir,
		scimMaxUsers: SCIMMaxUsers, scimMaxGroups: SCIMMaxGroups}
	sealed, keyed, err := db.ensureSchema(plan)
	if err != nil {
		_ = db.Close() // the schema's error is the one the caller needs
		return nil, err
	}
	if sealed > 0 {
		log.Printf("database: sealed %d second-factor secrets", sealed)
	}
	if keyed > 0 {
		log.Printf("database: keyed %d recovery codes", keyed)
	}
	if sealed > 0 || keyed > 0 {
		db.scrubFreedPages()
	}
	if recovered {
		if err := db.forgetJournal(time.Now()); err != nil {
			_ = db.Close() // the journal's error is the one the caller needs
			return nil, err
		}
	}
	return db, nil
}

// createOwnerOnly creates path as an empty owner-only file when nothing is
// there yet. SQLite reads an empty file as a new database and gives the -wal
// and -shm files it creates the database's own mode, so the password hashes,
// second-factor secrets and token hashes the store holds are readable by the
// service account alone, whatever umask the process runs under.
func createOwnerOnly(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

// ensureSchema stamps an empty database with the whole schema and the
// Everyone group (ensureEveryone) and accepts a database at SchemaVersion.
// For a serving open (plan not nil) of such a database it adds the additive
// columns a volume made by an earlier release of this stamp lacks and puts
// every account in Everyone (additive.go), runs the boot repairs the plan
// owes (repair), answering how many second-factor secrets it sealed and
// recovery codes it keyed, and writes the open's run token (openRunKey),
// which it writes on a fresh database too. A plan that needs the database
// to hold a run token and finds another owes every repair, or answers
// errOtherDatabase when the open skipped the check for it. Any other stamp
// is refused: a higher one was written by a newer server, and a stamp-0
// file that already holds tables is not ours. Serving, it builds FoldPath's
// table first, which every write that sets a path reads.
func (db *DB) ensureSchema(plan *openPlan) (sealed, keyed int, err error) {
	serving := plan != nil
	if serving {
		shareid.PrepareFold()
	}
	err = db.write(func(tx *sql.Tx) error {
		var v int
		if err := tx.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
			return err
		}
		switch {
		case v == SchemaVersion:
			if !serving {
				return nil
			}
			t := time.Now()
			if err := ensureAdditive(tx); err != nil {
				return err
			}
			db.stats.Additive = time.Since(t)
			owed := plan.owed
			if plan.wantRun != "" {
				held, err := heldRun(tx)
				if err != nil {
					return err
				}
				if held != plan.wantRun {
					if !plan.check {
						return errOtherDatabase
					}
					owed = allRepairs
				}
			}
			if sealed, keyed, err = db.repair(tx, owed); err != nil {
				return err
			}
			return setMeta(tx, openRunKey, db.stats.Run)
		case v > SchemaVersion:
			return fmt.Errorf("%w (stamp %d)", ErrSchemaTooNew, v)
		case v < 0:
			return fmt.Errorf("%w (stamp %d)", ErrSchemaUnknown, v)
		}
		var objects int
		if err := tx.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'`).Scan(&objects); err != nil {
			return err
		}
		if objects != 0 {
			return fmt.Errorf("%w (stamp 0, %d objects)", ErrSchemaUnknown, objects)
		}
		if _, err := tx.Exec(schemaSQL); err != nil {
			return fmt.Errorf("apply schema: %w", err)
		}
		if err := ensureEveryone(tx, time.Now()); err != nil {
			return err
		}
		if serving {
			if err := setMeta(tx, openRunKey, db.stats.Run); err != nil {
				return err
			}
		}
		return stamp(tx, SchemaVersion)
	})
	return sealed, keyed, err
}

// repair runs, inside the open's transaction, each boot repair owed names:
// it ends every cursor of the grantee feed (restartGrantFeed), re-keys the
// share names an earlier release keyed (rekeyNames) and the file and folder
// rows whose fold_key is missing or stale (rekeyFolds), seals the
// second-factor secrets a row holds in plaintext (sealPlainTOTP) and keys
// the recovery codes a row holds as plain hashes (rekeyRecoveryCodes),
// answering how many it sealed and keyed. It records how long the name,
// fold-key and second-factor steps took, 0 for a step it did not run.
// RepairGeneration names exactly the repairs it calls (bootRepairs).
func (db *DB) repair(tx *sql.Tx, owed func(repair string) bool) (sealed, keyed int, err error) {
	if owed("restartGrantFeed") {
		if err := restartGrantFeed(tx, time.Now()); err != nil {
			return 0, 0, err
		}
	}
	t := time.Now()
	lap := func(d *time.Duration, ran bool) {
		if ran {
			*d = time.Since(t)
		}
		t = time.Now()
	}
	if owed("rekeyNames") {
		if err := rekeyNames(tx); err != nil {
			return 0, 0, err
		}
	}
	lap(&db.stats.Names, owed("rekeyNames"))
	if owed("rekeyFolds") {
		if err := rekeyFolds(tx); err != nil {
			return 0, 0, err
		}
	}
	lap(&db.stats.Folds, owed("rekeyFolds"))
	if owed("sealPlainTOTP") {
		if sealed, err = sealPlainTOTP(tx, db.totpKey); err != nil {
			return 0, 0, err
		}
	}
	if owed("rekeyRecoveryCodes") {
		if keyed, err = rekeyRecoveryCodes(tx, db.recoveryKey); err != nil {
			return 0, 0, err
		}
	}
	lap(&db.stats.Seal, owed("sealPlainTOTP") || owed("rekeyRecoveryCodes"))
	return sealed, keyed, nil
}

func stamp(tx *sql.Tx, v int) error {
	_, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, v))
	return err
}

// Close closes both handles and lets the serving lock go. The last
// connection to close checkpoints the WAL.
func (db *DB) Close() error {
	err := db.closeHandles()
	db.StopWithoutClosing()
	return err
}

// closeHandles closes both handles and keeps the serving lock.
func (db *DB) closeHandles() error {
	return errors.Join(db.r.Close(), db.w.Close())
}

// StopWithoutClosing lets the serving lock go and nothing else, which is
// what the kernel does for a process that ends without closing: the handles
// stay open, so the write-ahead log stays, and whatever record the volume
// holds stays. The tests' stand-in for a killed server.
func (db *DB) StopWithoutClosing() {
	db.lockMu.Lock()
	defer db.lockMu.Unlock()
	unlock(db.lock)
	db.lock = nil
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

// editShare is the frame of a share mutation that moves modified_at: in one
// committed write it reads the share's head (ErrNotFound for an id naming no
// share), runs fn, then finishes the write (finishShareWrite) and answers the
// share read back with at most maxFiles file entries, every one for 0 or less. An
// error from fn rolls the whole write back.
func (db *DB) editShare(id string, maxFiles int, fn func(tx *sql.Tx, h shareHead) error) (d Share, err error) {
	return db.editShareWith(recordChange, id, maxFiles, fn)
}

// editOwnShare is editShare for a change only the share's owner sees: its
// journal row is recordOwnerChange's.
func (db *DB) editOwnShare(id string, maxFiles int, fn func(tx *sql.Tx, h shareHead) error) (d Share, err error) {
	return db.editShareWith(recordOwnerChange, id, maxFiles, fn)
}

// editShareWith is editShare recording the change with record.
func (db *DB) editShareWith(record changeRecorder, id string, maxFiles int, fn func(tx *sql.Tx, h shareHead) error) (d Share, err error) {
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, id)
		if err != nil {
			return err
		}
		if err := fn(tx, h); err != nil {
			return err
		}
		d, err = finishShareWrite(tx, h, id, maxFiles, record)
		return err
	})
	return
}

// execCount runs one statement in a write transaction and answers how many
// rows it affected.
func (db *DB) execCount(query string, args ...any) (n int, err error) {
	err = db.write(func(tx *sql.Tx) error {
		res, err := tx.Exec(query, args...)
		if err != nil {
			return err
		}
		c, err := res.RowsAffected()
		n = int(c)
		return err
	})
	return
}

// readConns is the read pool's size, and pieceConns how many of its
// connections the pieces of listings and searches may hold at once. The rest
// are never held by a piece, so a short read (an /api/me, a sign-in, a
// visitor's page) waits behind other short reads and the long readers (the
// daily copy, the integrity scan), never behind the listings that wait for
// their pieces.
const (
	readConns  = 16
	pieceConns = readConns - 4
)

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

// queryStrings runs a query answering one string column and drains it.
func queryStrings(tx *sql.Tx, query string, args ...any) ([]string, error) {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	return scanStrings(rows)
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
