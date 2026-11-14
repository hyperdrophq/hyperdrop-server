package metadb

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"

	"hyperdrop/server/internal/fsatomic"
)

// CleanCloseFile is the record a clean close leaves in the data directory,
// {"generation","size","mtimeNs","inode"} of hyperdrop.db as the close left
// it. A serving open reads and removes it before it opens the database, and
// trusts it, skipping the integrity check and the boot repairs, only when
// the file is still exactly what the record describes.
const CleanCloseFile = "clean-close.json"

// RepairGeneration names the set of repairs the serving open runs
// (rekeyNames, rekeyFolds, sealPlainTOTP, rekeyRecoveryCodes); a release that
// adds or changes one raises it, so a record written by a build that did
// not run that repair is not trusted.
const RepairGeneration = 1

// bootRepairs is the list RepairGeneration names, in the order ensureSchema
// runs them; TestTheRepairGenerationNamesEveryBootRepair holds ensureSchema
// to it.
var bootRepairs = [...]string{"rekeyNames", "rekeyFolds", "sealPlainTOTP", "rekeyRecoveryCodes"}

// distrustDamaged is OpenStats.Distrust for a trusted open that met
// SQLite's corruption codes and checked the file after all.
const distrustDamaged = "damaged after a clean close"

// cleanClose is CleanCloseFile's content.
type cleanClose struct {
	Generation int    `json:"generation"`
	Size       int64  `json:"size"`
	MtimeNs    int64  `json:"mtimeNs"`
	Inode      uint64 `json:"inode"`
}

// CloseClean closes the database and, when the close returned nil, the
// file exists and its write-ahead log does not, records the file in
// CleanCloseFile, answering whether it did. The last connection's close
// checkpoints the log and removes it, so a log still there is a connection
// still open somewhere (a request that outlived the shutdown grace, a copy
// under way), and such a close records nothing. The log is looked for
// before the file is measured: once it is gone no connection is left to
// change the file. The record is written durably (fsatomic.Write); an error
// closing or writing is answered.
func (db *DB) CloseClean() (recorded bool, err error) {
	if err := db.Close(); err != nil {
		return false, err
	}
	path := filepath.Join(db.dataDir, FileName)
	if _, err := os.Lstat(path + "-wal"); !errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return false, nil
	}
	inode, _ := fileIdentity(fi)
	data, err := json.Marshal(cleanClose{Generation: RepairGeneration, Size: fi.Size(), MtimeNs: fi.ModTime().UnixNano(), Inode: inode})
	if err != nil {
		return false, err
	}
	if err := fsatomic.Write(filepath.Join(db.dataDir, CleanCloseFile), data); err != nil {
		return false, fmt.Errorf("recording the clean close: %w", err)
	}
	return true, nil
}

// takeCleanClose reads CleanCloseFile and removes it, syncing the directory,
// before anything opens the database: whatever this process then does to
// the file, it leaves no record behind until its own clean close writes
// one. It answers why the record is not trusted, "" when it is. A record
// that cannot be removed is not trusted either, since it would outlive a
// crash of this process.
func takeCleanClose(dataDir string) (distrust string) {
	recPath := filepath.Join(dataDir, CleanCloseFile)
	data, readErr := os.ReadFile(recPath)
	if errors.Is(readErr, fs.ErrNotExist) {
		return "no record"
	}
	if err := os.Remove(recPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Printf("database: removing %s: %v", CleanCloseFile, err)
		return "record unreadable"
	}
	syncDir(dataDir)
	var rec cleanClose
	if readErr != nil || json.Unmarshal(data, &rec) != nil {
		return "record unreadable"
	}
	return judgeCleanClose(dataDir, rec)
}

// judgeCleanClose answers why rec does not describe the database file as it
// is now, "" when it does: the same repair generation, an inode to compare,
// the same size, modification time to the nanosecond and inode, no
// write-ahead log and no check owed. Any file another process wrote since
// the close (an older release after a rollback, an operator subcommand, a
// restore) moves its modification time or replaces it, and a crash leaves a
// log. A file that cannot be measured is taken as changed in size.
func judgeCleanClose(dataDir string, rec cleanClose) string {
	if rec.Generation != RepairGeneration {
		return fmt.Sprintf("generation %d, this build repairs to %d", rec.Generation, RepairGeneration)
	}
	path := filepath.Join(dataDir, FileName)
	fi, err := os.Stat(path)
	if err != nil {
		return "size differs"
	}
	inode, ok := fileIdentity(fi)
	switch {
	case !ok:
		return "no inode"
	case fi.Size() != rec.Size:
		return "size differs"
	case fi.ModTime().UnixNano() != rec.MtimeNs:
		return "modification time differs"
	case inode != rec.Inode:
		return "inode differs"
	}
	if _, err := os.Lstat(path + "-wal"); !errors.Is(err, fs.ErrNotExist) {
		return "-wal present"
	}
	if _, err := os.Lstat(filepath.Join(dataDir, CheckOwedFile)); !errors.Is(err, fs.ErrNotExist) {
		return "a check is owed"
	}
	return ""
}
