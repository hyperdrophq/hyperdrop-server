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
	"strconv"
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
// check and no backup passes it. The damaged file stays where it is, so the
// next boot meets the same refusal: an empty database over a directory that
// held one is the one outcome worse than a stopped service.
var ErrNoUsableDatabase = errors.New("the database is damaged and no usable backup exists: it is left in place for an operator")

// ErrCorrupt wraps a quick_check verdict or SQLite's own corruption codes,
// the only failures that move a database aside. A file that cannot be
// opened or read is refused as it is.
var ErrCorrupt = errors.New("database is damaged")

// Recovered records one boot-time restore. At is when it ran (the marker's
// age); BackupAt is the restored copy's own time, which is what the owner
// needs: shares made after it are the ones to share again.
type Recovered struct {
	At       time.Time `json:"at"`
	BackupAt time.Time `json:"backupAt"`
	Backup   string    `json:"backup"`  // the copy restored, by path
	Corrupt  string    `json:"corrupt"` // where the damaged file was moved
}

// backupTimeLayout names a copy by its UTC time; BackupTime reads it back.
const backupTimeLayout = "20060102T150405Z"

func backupName(dir string, at time.Time) string {
	return filepath.Join(dir, "hyperdrop-"+at.UTC().Format(backupTimeLayout)+".db")
}

// BackupTime answers the time a copy's name carries; zero for another name.
func BackupTime(path string) time.Time {
	base := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), "hyperdrop-"), ".db")
	t, err := time.Parse(backupTimeLayout, base)
	if err != nil {
		return time.Time{}
	}
	return t
}

// Backup writes a consistent copy of the database (VACUUM INTO, which reads
// through the same connection as every query and needs no lock on writers)
// to <dir>/hyperdrop-<UTC time>.db and prunes the directory to KeepBackups.
func Backup(db *DB, dir string, now time.Time) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name := backupName(dir, now)
	tmp := name + ".part"
	os.Remove(tmp)
	// VACUUM INTO writes into an empty file it is given, which keeps the
	// copy owner-only like the database it copies.
	if err := createOwnerOnly(tmp); err != nil {
		return "", err
	}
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
// that does not exist passes: there is nothing to check. A damaged file
// answers ErrCorrupt; a file that cannot be opened or read answers that
// error, which is not a reason to move it.
func QuickCheck(path string) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil
	}
	db, err := sql.Open("sqlite", fileURI(path)+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	rows, err := db.Query(`PRAGMA quick_check`)
	if err != nil {
		if isCorruptionError(err) {
			return fmt.Errorf("%w: %v", ErrCorrupt, err)
		}
		return fmt.Errorf("quick_check: %w", err)
	}
	lines, err := scanStrings(rows)
	if err != nil {
		if isCorruptionError(err) {
			return fmt.Errorf("%w: %v", ErrCorrupt, err)
		}
		return fmt.Errorf("quick_check: %w", err)
	}
	if len(lines) != 1 || lines[0] != "ok" {
		return fmt.Errorf("%w: quick_check: %s", ErrCorrupt, strings.Join(lines, "; "))
	}
	return nil
}

// isCorruptionError recognises SQLite's own verdicts on a damaged file:
// SQLITE_CORRUPT (11) and SQLITE_NOTADB (26), by the messages the driver
// carries them in.
func isCorruptionError(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "malformed") || strings.Contains(msg, "not a database") ||
		strings.Contains(msg, "(11)") || strings.Contains(msg, "(26)")
}

// recoverDatabase puts the newest backup that passes its check in place of
// a damaged database, moving the damaged file aside first and recording the
// restore in the marker. With no passing backup nothing moves and it answers
// ErrNoUsableDatabase, so the next boot refuses the same way.
func recoverDatabase(dataDir string, now time.Time) error {
	all := backups(filepath.Join(dataDir, "backups"))
	chosen := ""
	for i := len(all) - 1; i >= 0; i-- {
		if err := QuickCheck(all[i]); err != nil {
			log.Printf("database: backup %s: %v", all[i], err)
			continue
		}
		chosen = all[i]
		break
	}
	if chosen == "" {
		return ErrNoUsableDatabase
	}
	main := filepath.Join(dataDir, FileName)
	corrupt := main + ".corrupt-" + now.UTC().Format(backupTimeLayout)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Rename(main+suffix, corrupt+suffix); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	log.Printf("database: %s failed its check; moved to %s", main, corrupt)
	if err := copyFile(chosen, main); err != nil {
		return err
	}
	rec := Recovered{At: now.UTC(), BackupAt: BackupTime(chosen), Backup: chosen, Corrupt: corrupt}
	data, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(dataDir, RecoveredMarker), data, 0o644); err != nil {
		return err
	}
	log.Printf("database: restored from %s", chosen)
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".restore"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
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

// forgetJournal is what a restore does to the change journal: the rows
// describe a timeline the restore ended, and every cursor a client holds
// belongs to it. The journal is emptied and its sequence moved past
// anything the old timeline could have reached (the current Unix time, far
// above any real count), with the pruned watermark set there, so every
// old cursor answers Reset and the walk that follows starts a fresh
// timeline from the restored rows.
func (db *DB) forgetJournal(now time.Time) error {
	return db.write(func(tx *sql.Tx) error {
		var seq sql.NullInt64
		if err := tx.QueryRow(`SELECT seq FROM sqlite_sequence WHERE name = 'changes'`).Scan(&seq); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		head := max(seq.Int64, now.Unix())
		if _, err := tx.Exec(`DELETE FROM changes`); err != nil {
			return err
		}
		// sqlite_sequence has no unique key to upsert on.
		if _, err := tx.Exec(`DELETE FROM sqlite_sequence WHERE name = 'changes'`); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO sqlite_sequence(name, seq) VALUES('changes', ?)`, head); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			prunedKey, strconv.FormatInt(head, 10))
		return err
	})
}
