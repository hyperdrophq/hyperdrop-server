package metadb

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"unicode"

	"hyperdrop/server/internal/fsatomic"
)

// CleanCloseFile is the record a clean close leaves in the data directory,
// {"generation","keyTables","size","mtimeNs","inode"} of hyperdrop.db as the
// close left it, and "volume", what the share store recorded at the same
// close (sharefs.FS.CloseRecord), opaque here. A serving open reads and
// removes it before it opens the database, and trusts it, skipping the
// integrity check and the boot repairs, only when the file is still exactly
// what the record describes and this build keys with the tables the record
// names; a record that describes the file but names another generation or
// other tables spares the check alone, and the open runs the repairs that
// build lacks (planOpen). Every serving open takes it, an older release's
// included, and a release from before the field (olderrelease) writes its
// own record without "volume" (it ignores the field when it reads one), so
// a "volume" a trusted open answers was written by the last
// process that served the volume, at its close. While a server serves, the
// same file holds its open record (openrecord.go).
const CleanCloseFile = "clean-close.json"

// RepairGeneration names the set of repairs a trusted boot skips: the ones
// the serving open runs (restartGrantFeed, rekeyNames, rekeyFolds,
// sealPlainTOTP, rekeyRecoveryCodes) and the sealed-password sweep the
// serving process runs after it (api.SweepSealed, server/boot.go). A
// release that adds or changes one, or changes the sealed-password scheme
// the sweep judges copies by, raises it, so a record written by a build
// that did not run that repair is not trusted. Generation 2 is the first
// whose builds keep the grantee journal: a record of generation 1 is the
// close of a release that writes no row to it. Generation 3 is the first
// whose fold keys are normalized whole (shareid.FoldPath).
const RepairGeneration = 3

// bootRepairs is the serving open's part of the list RepairGeneration
// names, in the order ensureSchema runs them;
// TestTheRepairGenerationNamesEveryBootRepair holds ensureSchema to it.
var bootRepairs = [...]string{"restartGrantFeed", "rekeyNames", "rekeyFolds", "sealPlainTOTP", "rekeyRecoveryCodes"}

// trustedBootSkips is the rest of the list RepairGeneration names: the boot
// steps outside this package that a boot trusting a record skips, each with
// the file that calls it, which TestTheRepairGenerationNamesEveryBootRepair
// reads.
var trustedBootSkips = [...]struct{ call, file string }{{"api.SweepSealed", "boot.go"}}

// keyTables names the tables the keys rekeyFolds and rekeyNames write come
// from: Go's Unicode tables (unicode.Version, which unicode.ToUpper and
// strings.ToLower read) and the golang.org/x/text module this build links
// (shareid.FoldPath's cases.Fold and norm.NFC). A build of another Go or
// x/text can key a character differently with neither repair's code
// changed, so a record names the tables its build keyed with, and a record
// naming other tables is not trusted. It answers "" when the build info or
// the module is missing or names no version: such a build's tables are
// unknown, and an unknown never matches. A variable so a test can stand in
// for another build.
var keyTables = sync.OnceValue(func() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, m := range info.Deps {
		if m.Path != "golang.org/x/text" {
			continue
		}
		if m.Replace != nil {
			m = m.Replace
		}
		if m.Version == "" || m.Version == "(devel)" {
			return ""
		}
		return "unicode " + unicode.Version + ", golang.org/x/text " + m.Version
	}
	return ""
})

// distrustDamaged is OpenStats.Distrust for a trusted open that met
// SQLite's corruption codes and checked the file after all.
const distrustDamaged = "damaged after a clean close"

// distrustKeyTables is OpenStats.Distrust for a record whose build keyed
// with other tables than this one's, or with tables it could not name.
const distrustKeyTables = "key tables differ"

// cleanClose is CleanCloseFile's content.
type cleanClose struct {
	Generation int             `json:"generation"`
	KeyTables  string          `json:"keyTables"`
	Size       int64           `json:"size"`
	MtimeNs    int64           `json:"mtimeNs"`
	Inode      uint64          `json:"inode"`
	Volume     json.RawMessage `json:"volume,omitempty"`
	// Open marks the open record (openrecord.go), which measures no file.
	Open *openRecord `json:"open,omitempty"`
}

// CloseClean closes the database and, when the close returned nil, the
// file exists and its write-ahead log does not, records the file in
// CleanCloseFile, with volume (the share store's record, nil for none) beside
// it, answering whether it did. A serving open records nothing when another
// server served the volume beside it (stillSole): what that one staged and
// wrote is not in this close's account. The last connection's close
// checkpoints the log and removes it, so a log still there is a connection
// still open somewhere (a request that outlived the shutdown grace, a copy
// under way), and such a close records nothing. The log is looked for
// before the file is measured: once it is gone no connection is left to
// change the file. The record is written durably (fsatomic.Write); an error
// closing or writing is answered.
func (db *DB) CloseClean(volume json.RawMessage) (recorded bool, err error) {
	defer db.StopWithoutClosing()
	db.lockMu.Lock()
	db.closing = true
	db.lockMu.Unlock()
	sole := db.stillSole()
	if err := db.closeHandles(); err != nil {
		return false, err
	}
	if !sole {
		return false, nil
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
	data, err := json.Marshal(cleanClose{Generation: RepairGeneration, KeyTables: keyTables(), Size: fi.Size(), MtimeNs: fi.ModTime().UnixNano(), Inode: inode, Volume: volume})
	if err != nil {
		return false, err
	}
	if err := fsatomic.Write(filepath.Join(db.dataDir, CleanCloseFile), data); err != nil {
		return false, fmt.Errorf("recording the clean close: %w", err)
	}
	return true, nil
}

// stillSole reports whether a serving open's close may leave a record: no
// other server held the serving lock against it, and the database still
// holds its run token, which every later serving open replaces. An open
// that is not a serving one has no token to compare.
func (db *DB) stillSole() bool {
	if db.stats.Run == "" {
		return true
	}
	if db.stats.Distrust == distrustBusy {
		return false
	}
	var held string
	if err := db.r.QueryRow(`SELECT value FROM meta WHERE key = ?`, openRunKey).Scan(&held); err != nil {
		return false
	}
	return held == db.stats.Run
}

// takeRecord reads CleanCloseFile and removes it, syncing the directory,
// before anything opens the database: whatever this process then does to
// the file, the record it found is gone, and the volume holds none until
// the open writes its own (writeOpenRecord). It answers the record, whether
// one was there, and whether it could not be read or removed: a record that
// cannot be removed would outlive a crash of this process.
func takeRecord(dataDir string) (rec cleanClose, found, unreadable bool) {
	recPath := filepath.Join(dataDir, CleanCloseFile)
	data, readErr := os.ReadFile(recPath)
	if errors.Is(readErr, fs.ErrNotExist) {
		return cleanClose{}, false, false
	}
	if err := os.Remove(recPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Printf("database: removing %s: %v", CleanCloseFile, err)
		return cleanClose{}, true, true
	}
	syncDir(dataDir)
	if readErr != nil || json.Unmarshal(data, &rec) != nil {
		return cleanClose{}, true, true
	}
	return rec, true, false
}

// judgeFile answers why a clean-close record does not describe the database
// file as it is now, "" when it does: an inode to compare, the same size,
// modification time to the nanosecond and inode, no write-ahead log and no
// check owed. Any file another process wrote since the close (an older
// release after a rollback, an operator subcommand, a restore) moves its
// modification time or replaces it, and a crash leaves a log. A file that
// cannot be measured is taken as changed in size.
func judgeFile(dataDir string, rec cleanClose) string {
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
	if existsAt(path + "-wal") {
		return "-wal present"
	}
	if existsAt(filepath.Join(dataDir, CheckOwedFile)) {
		return "a check is owed"
	}
	return ""
}
