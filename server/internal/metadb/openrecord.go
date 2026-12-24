package metadb

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"

	"hyperdrop/server/internal/fsatomic"
)

// The open record is what CleanCloseFile holds while a server serves the
// volume: {"generation","keyTables","open":{"run","boot","strikes","dev",
// "ino","list"}}, with no file measured (size, mtimeNs and inode 0). A serving open writes
// it once the schema is settled and its repairs are committed, and a clean
// close replaces it with the clean-close record. A serving open that finds
// one knows the last process to serve the volume stopped without closing
// it, and that a build of the record's generation and key tables had
// repaired the volume: every serving open of this release and of the
// previous one takes CleanCloseFile before anything else, so a record a
// boot finds was written by the last process that served. The previous
// release reads it as a clean-close record of a generation that is not its
// own and checks and repairs in full.
//
// What the open then skips depends on what stopped:
//
//   - The process alone (the kernel's boot id is the record's, which the
//     kernel changes at every start): every byte the process wrote is in the
//     kernel, so the file is what SQLite's write-ahead log makes it and is
//     not checked, and the repairs are not run again.
//   - The machine (another boot id), or a state the open cannot tell apart
//     from it (no boot id on this system, another device under the data
//     directory, a check owed, strikeLimit stops in a row): the file is
//     checked before anything serves it. The repairs are still skipped when
//     the check passes.
//
// Either way the record must name the files that are there, and the
// database must hold the record's run token (openRunKey). A file put in the
// volume's place holds another token (a copy from elsewhere) or sits in
// another inode than the record's "ino" (a restore that writes files anew,
// even of this run's own files), and so does a stage list put back
// ("list"); each is checked and repaired in full, and every share directory
// visited. What the record cannot tell is a file overwritten in place, in
// the same inode, with bytes of the same run, while the machine stayed up.
// Only an open that holds the serving lock (servinglock.go), on a
// filesystem no other machine can have mounted, writes an open record or
// trusts one.
type openRecord struct {
	Run     string `json:"run"`
	Boot    string `json:"boot"`
	Strikes int    `json:"strikes"`
	Dev     uint64 `json:"dev,omitempty"`
	// Ino is the database file's inode and List the share store's stage
	// list (NoteStageList), absent until that file is written.
	Ino  uint64     `json:"ino,omitempty"`
	List *boundFile `json:"list,omitempty"`
}

// boundFile names a file of the data directory by its base name and inode.
type boundFile struct {
	Name string `json:"name"`
	Ino  uint64 `json:"ino"`
}

// inodeAt answers the inode of the file at path, 0 when there is none to
// name (no file, or a system without inodes).
func inodeAt(path string) uint64 {
	fi, err := os.Stat(path)
	if err != nil {
		return 0
	}
	inode, _ := fileIdentity(fi)
	return inode
}

// is reports whether the data directory still holds the very file b names.
func (b boundFile) is(dataDir string) bool {
	return b.Ino != 0 && b.Name == filepath.Base(b.Name) && inodeAt(filepath.Join(dataDir, b.Name)) == b.Ino
}

// NoteStageList binds the open record to the stage list the share store
// wrote at path, a file of the data directory: the record is written again
// with the file's name and inode, durably. The share store calls it each
// time it puts a new file under that name, after the file is in place; a
// process that stops between the two leaves a record naming another inode,
// which the next open does not trust. An open that does not hold the
// serving lock, or is closing, notes nothing.
func (db *DB) NoteStageList(path string) {
	db.lockMu.Lock()
	defer db.lockMu.Unlock()
	if !db.stats.Exclusive || db.lock == nil || db.closing {
		return
	}
	db.list = &boundFile{Name: filepath.Base(path), Ino: inodeAt(path)}
	writeOpenRecord(db.dataDir, db.stats.Run, db.strikes, db.list)
}

// openRunKey is the meta key of the run token: 32 hex characters a serving
// open writes in the transaction that settles the schema, and into its open
// record afterwards. No other release reads it.
const openRunKey = "open_run"

// strikeLimit is how many stops in a row without a clean close end in a
// check: the open that finds the record of the strikeLimit-th such stop
// checks the file, so damage that is itself what stops the server is found.
const strikeLimit = 3

// Why an open that did not trust a clean close ran no check
// (OpenStats.Skipped).
const (
	skipCleanClose  = "closed cleanly by a build of other repairs"
	skipProcessStop = "the server stopped and the machine stayed up"
)

// Why an open record did not spare the check (OpenStats.Distrust).
const (
	distrustNoBootID      = "no kernel boot id"
	distrustRestarted     = "the machine restarted"
	distrustDevice        = "the data directory is on another device"
	distrustOtherDatabase = "the record names another database"
	distrustReplaced      = "the database file was replaced"
	distrustListReplaced  = "the stage list was replaced"
)

// errOtherDatabase is what settling the schema answers when the check was
// skipped for an open record and the database holds another run token.
var errOtherDatabase = errors.New(distrustOtherDatabase)

// generationLacks names, for each RepairGeneration before this build's, the
// boot repairs a build of that generation does not run, which an open owes
// a file such a build closed cleanly. A generation it does not list owes
// every repair.
var generationLacks = map[int][]string{
	1: {"restartGrantFeed"},
}

// keyRepairs are the boot repairs whose result depends on the build's key
// tables (keyTables).
var keyRepairs = []string{"rekeyNames", "rekeyFolds"}

// openSeam is called at each named point of a serving open; an error stops
// the open there, as a process ending at that point would. The tests' seam.
var openSeam = func(point string) error { return nil }

// openPlan is what a serving open decided from the record it took.
type openPlan struct {
	// check runs quick_check before the database is opened.
	check bool
	// owed answers whether the open runs the named boot repair.
	owed func(repair string) bool
	// wantRun, when set, is the run token the database must hold for the
	// plan to stand: without it every repair is owed and, when the check
	// was skipped, the open starts over with it.
	wantRun string
	// strikes is the count the open's own record carries.
	strikes int
}

func allRepairs(string) bool { return true }
func noRepairs(string) bool  { return false }

// fullPlan is the open that trusts nothing.
func fullPlan() openPlan { return openPlan{check: true, owed: allRepairs} }

// planOpen decides a serving open from the record it took (found false:
// none; unreadable: one it could not read or remove) and how it stands to
// the serving lock: an open another server holds the lock against trusts
// nothing, and one that holds no lock trusts no open record. It fills what stats
// says of it: Trusted, Distrust, Skipped, Volume and PriorRun.
func planOpen(dataDir string, rec cleanClose, found, unreadable bool, locked lockState, stats *OpenStats) openPlan {
	switch {
	case locked == lockBusy:
		stats.Distrust = distrustBusy
		return fullPlan()
	case unreadable:
		stats.Distrust = "record unreadable"
		return fullPlan()
	case !found:
		stats.Distrust = "no record"
		return fullPlan()
	}
	generation := ""
	if rec.Generation != RepairGeneration {
		generation = fmt.Sprintf("generation %d, this build repairs to %d", rec.Generation, RepairGeneration)
	}
	tables := ""
	if kt := keyTables(); kt == "" || rec.KeyTables != kt {
		tables = distrustKeyTables
	}
	owed := filepath.Join(dataDir, CheckOwedFile)
	if rec.Open == nil {
		file := judgeFile(dataDir, rec)
		stats.Distrust = cmpOr(generation, tables, file)
		switch {
		case file != "":
			return fullPlan()
		case stats.Distrust == "":
			stats.Trusted, stats.Volume = true, rec.Volume
			return openPlan{owed: noRepairs}
		}
		// The file is what a clean close left; the build that closed it ran
		// other repairs or keyed with other tables.
		stats.Skipped = skipCleanClose
		lacks, known := generationLacks[rec.Generation]
		if rec.Generation == RepairGeneration {
			known = true
		}
		if !known {
			return openPlan{owed: allRepairs}
		}
		return openPlan{owed: func(repair string) bool {
			return slices.Contains(lacks, repair) || tables != "" && slices.Contains(keyRepairs, repair)
		}}
	}
	// An open record: the last process to serve stopped without closing.
	if locked != lockHeld {
		stats.Distrust = distrustNoLock
		if locked == lockShared {
			stats.Distrust = distrustShared
		}
		return fullPlan()
	}
	if d := cmpOr(generation, tables); d != "" {
		stats.Distrust = d
		return fullPlan()
	}
	if rec.Open.Run == "" {
		stats.Distrust = "record unreadable"
		return fullPlan()
	}
	checked := openPlan{check: true, owed: noRepairs, wantRun: rec.Open.Run}
	boot := kernelBootID()
	switch {
	case existsAt(owed):
		stats.Distrust = "a check is owed"
	case boot == "" || rec.Open.Boot == "":
		stats.Distrust = distrustNoBootID
	case rec.Open.Boot != boot:
		stats.Distrust = distrustRestarted
	case rec.Open.Dev != dirDevice(dataDir):
		stats.Distrust = distrustDevice
	case !(boundFile{Name: FileName, Ino: rec.Open.Ino}).is(dataDir):
		// Another file under the database's name: a restore or a copy,
		// whose pages and whose share directories no process of this boot
		// vouches for.
		stats.Distrust = distrustReplaced
		return fullPlan()
	case rec.Open.List != nil && !rec.Open.List.is(dataDir):
		stats.Distrust = distrustListReplaced
		return fullPlan()
	case rec.Open.Strikes+1 >= strikeLimit:
		stats.Distrust = fmt.Sprintf("%d stops in a row without a clean close", strikeLimit)
	default:
		stats.Skipped, stats.PriorRun = skipProcessStop, rec.Open.Run
		return openPlan{owed: noRepairs, wantRun: rec.Open.Run, strikes: rec.Open.Strikes + 1}
	}
	return checked
}

// cmpOr answers the first of reasons that is not empty.
func cmpOr(reasons ...string) string {
	for _, r := range reasons {
		if r != "" {
			return r
		}
	}
	return ""
}

// existsAt reports whether anything is at path; a path that cannot be
// looked at counts as there.
func existsAt(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

// newRun answers a fresh run token.
func newRun() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// heldRun reads the run token the database holds, "" for none.
func heldRun(tx *sql.Tx) (string, error) {
	var v string
	err := tx.QueryRow(`SELECT value FROM meta WHERE key = ?`, openRunKey).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// writeOpenRecord leaves the open record of a serving open whose schema is
// settled: this build's generation and key tables, the run token the
// database now holds, the kernel's boot id, the device under the data
// directory, the database file's inode, the stage list when one is noted
// (NoteStageList) and the strikes. It is written durably. One that cannot be
// written is logged and the open goes on: the volume then holds no record,
// and the next open checks and repairs in full.
func writeOpenRecord(dataDir, run string, strikes int, list *boundFile) {
	data, err := json.Marshal(cleanClose{Generation: RepairGeneration, KeyTables: keyTables(),
		Open: &openRecord{Run: run, Boot: kernelBootID(), Strikes: strikes, Dev: dirDevice(dataDir),
			Ino: inodeAt(filepath.Join(dataDir, FileName)), List: list}})
	if err == nil {
		err = fsatomic.Write(filepath.Join(dataDir, CleanCloseFile), data)
	}
	if err != nil {
		log.Printf("database: recording the open: %v; the next start checks the file", err)
	}
}

// dirDevice answers the device the directory is on, 0 when it cannot say.
func dirDevice(dir string) uint64 {
	fi, err := os.Stat(dir)
	if err != nil {
		return 0
	}
	return fileDevice(fi)
}
