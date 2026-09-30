package metadb

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// KeepBackups bounds the backup directory: the newest this many copies stay.
const KeepBackups = 3

// RecoveredMarker is the file the data directory holds after a boot restored
// the database from a backup, until an operator restarts once or a week
// passes; /api/usage's health verdict reads it.
const RecoveredMarker = "recovered.json"

// ErrNoUsableDatabase is what Open answers when the database fails its
// check and no backup passes it: the server refuses to start on an empty
// database over a directory that held one.
var ErrNoUsableDatabase = errors.New("the database is damaged and no usable backup exists: the damaged file is kept beside it as hyperdrop.db.corrupt-<time>")

// Recovered records one boot-time restore.
type Recovered struct {
	At      time.Time `json:"at"`
	Backup  string    `json:"backup"`  // the copy restored, by path
	Corrupt string    `json:"corrupt"` // where the damaged file was moved
}

// Backup writes a consistent copy of the database (VACUUM INTO, which reads
// through the same connection as every query and needs no lock on writers)
// to <dir>/hyperdrop-<UTC time>.db and prunes the directory to KeepBackups.
func Backup(db *DB, dir string, now time.Time) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	name := filepath.Join(dir, "hyperdrop-"+now.UTC().Format("20060102T150405Z")+".db")
	tmp := name + ".part"
	os.Remove(tmp)
	// VACUUM refuses to run inside a transaction, so this is the one
	// statement that bypasses db.read.
	_, err := db.r.Exec(`VACUUM INTO ?`, tmp)
	if err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("backup: %w", err)
	}
	if err := os.Rename(tmp, name); err != nil {
		os.Remove(tmp)
		return "", err
	}
	all := backups(dir)
	for _, old := range all[:max(0, len(all)-KeepBackups)] {
		os.Remove(old)
	}
	return name, nil
}

// backups lists the directory's copies oldest first; the names sort by time.
func backups(dir string) []string {
	names, _ := filepath.Glob(filepath.Join(dir, "hyperdrop-*.db"))
	sort.Strings(names)
	return names
}

// NewestBackup answers the newest copy's path, or "" with none.
func NewestBackup(dir string) string {
	all := backups(dir)
	if len(all) == 0 {
		return ""
	}
	return all[len(all)-1]
}

// QuickCheck opens the file read-only and runs PRAGMA quick_check. A file
// that does not exist passes: there is nothing to check.
func QuickCheck(path string) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	rows, err := db.Query(`PRAGMA quick_check`)
	if err != nil {
		return fmt.Errorf("quick_check: %w", err)
	}
	lines, err := scanStrings(rows)
	if err != nil {
		return fmt.Errorf("quick_check: %w", err)
	}
	if len(lines) != 1 || lines[0] != "ok" {
		return fmt.Errorf("quick_check: %s", strings.Join(lines, "; "))
	}
	return nil
}

// recover moves a database that failed its check aside and puts the newest
// backup that passes in its place, recording the restore in the marker. With
// no passing backup it answers ErrNoUsableDatabase and creates nothing.
func recoverDatabase(dataDir string, now time.Time) error {
	main := filepath.Join(dataDir, FileName)
	corrupt := main + ".corrupt-" + now.UTC().Format("20060102T150405Z")
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Rename(main+suffix, corrupt+suffix); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	log.Printf("database: %s failed its check; moved to %s", main, corrupt)
	all := backups(filepath.Join(dataDir, "backups"))
	for i := len(all) - 1; i >= 0; i-- {
		if err := QuickCheck(all[i]); err != nil {
			log.Printf("database: backup %s: %v", all[i], err)
			continue
		}
		if err := copyFile(all[i], main); err != nil {
			return err
		}
		rec := Recovered{At: now.UTC(), Backup: all[i], Corrupt: corrupt}
		data, _ := json.Marshal(rec)
		if err := os.WriteFile(filepath.Join(dataDir, RecoveredMarker), data, 0o644); err != nil {
			return err
		}
		log.Printf("database: restored from %s", all[i])
		return nil
	}
	return ErrNoUsableDatabase
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".restore"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// ReadRecovered answers the marker, and whether one exists.
func ReadRecovered(dataDir string) (Recovered, bool) {
	data, err := os.ReadFile(filepath.Join(dataDir, RecoveredMarker))
	if err != nil {
		return Recovered{}, false
	}
	var rec Recovered
	if json.Unmarshal(data, &rec) != nil {
		return Recovered{}, false
	}
	return rec, true
}

// ClearRecovered removes the marker.
func ClearRecovered(dataDir string) { os.Remove(filepath.Join(dataDir, RecoveredMarker)) }
