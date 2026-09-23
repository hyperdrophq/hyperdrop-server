package metadb

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"hyperdrop/server/internal/metadb/metadbtest"
)

func TestOpenStampsAFreshDirectoryAndReopensIt(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	var v int
	if err := db.read(func(tx *sql.Tx) error { return tx.QueryRow(`PRAGMA user_version`).Scan(&v) }); err != nil {
		t.Fatal(err)
	}
	if v != SchemaVersion {
		t.Fatalf("user_version = %d, want %d", v, SchemaVersion)
	}
	db.Close()
	if _, err := os.Stat(filepath.Join(dir, "hyperdrop.db")); err != nil {
		t.Fatalf("database file: %v", err)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	db.Close()
}

func TestOpenRefusesOtherStamps(t *testing.T) {
	for _, tc := range []struct {
		stamp int
		want  error
	}{{7, ErrSchemaTooNew}, {3, ErrSchemaTooOld}, {1, ErrSchemaTooOld}} {
		dir := t.TempDir()
		db, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		db.Close()
		raw, err := sql.Open("sqlite", filepath.Join(dir, "hyperdrop.db"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`PRAGMA user_version = ` + itoa(tc.stamp)); err != nil {
			t.Fatal(err)
		}
		raw.Close()
		if _, err := Open(dir); !errors.Is(err, tc.want) {
			t.Errorf("stamp %d: Open error = %v, want %v", tc.stamp, err, tc.want)
		}
	}
}

func TestOpenRefusesAnOldVolume(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "schema"), []byte("3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrOldVolume) {
		t.Fatalf("Open error = %v, want ErrOldVolume", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "hyperdrop.db")); !os.IsNotExist(err) {
		t.Fatalf("a refused Open must not create the database file (stat err %v)", err)
	}
}

func TestOpenSetsThePragmas(t *testing.T) {
	db := openTest(t)
	var mode string
	var sync, fk int
	err := db.read(func(tx *sql.Tx) error {
		if err := tx.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
			return err
		}
		if err := tx.QueryRow(`PRAGMA synchronous`).Scan(&sync); err != nil {
			return err
		}
		return tx.QueryRow(`PRAGMA foreign_keys`).Scan(&fk)
	})
	if err != nil {
		t.Fatal(err)
	}
	if mode != "wal" || sync != 2 || fk != 1 {
		t.Fatalf("journal_mode=%s synchronous=%d foreign_keys=%d, want wal 2 1", mode, sync, fk)
	}
}

func TestSubscribeWakesOnNotify(t *testing.T) {
	db := openTest(t)
	ch, cancel := db.Subscribe()
	defer cancel()
	db.notify()
	select {
	case <-ch:
	default:
		t.Fatal("no wake after notify")
	}
	db.notify()
	db.notify() // coalesces: a slow subscriber sees one pending wake, never blocks the writer
	select {
	case <-ch:
	default:
		t.Fatal("no wake after repeated notify")
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// seedStamp4Rows puts one user, one drop and one committed file into a
// stamp-4 volume through its own column set.
func seedStamp4Rows(t *testing.T, dir string) {
	t.Helper()
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "hyperdrop.db")+"?_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for _, q := range []string{
		`INSERT INTO users(username, password_hash, role, created_at) VALUES('alice', 'x', 'user', 1)`,
		`INSERT INTO drops(id, owner, name, name_lower, created_at) VALUES('abcdefghjk', 'alice', 'N', 'n', 1)`,
		`INSERT INTO files(drop_id, path, slug, size, sha256, pending, committed_at) VALUES('abcdefghjk', 'a.txt', 's1', 5, 'h', 0, 1)`,
	} {
		if _, err := raw.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

func stampOf(t *testing.T, db *DB) int {
	t.Helper()
	var v int
	if err := db.read(func(tx *sql.Tx) error { return tx.QueryRow(`PRAGMA user_version`).Scan(&v) }); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestOpenUpgradesAStamp4VolumeInPlace(t *testing.T) {
	dir := t.TempDir()
	if err := metadbtest.WriteStamp4Volume(dir); err != nil {
		t.Fatal(err)
	}
	seedStamp4Rows(t, dir)
	db, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()
	if got := stampOf(t, db); got != SchemaVersion {
		t.Fatalf("user_version = %d, want %d", got, SchemaVersion)
	}
	// The rows and their trigger-kept counters survive, and the new columns
	// read as their defaults.
	var files int
	var bytes int64
	var visitors, text int
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT files, bytes, visitors, text FROM drops WHERE id = 'abcdefghjk'`).
			Scan(&files, &bytes, &visitors, &text)
	})
	if err != nil {
		t.Fatal(err)
	}
	if files != 1 || bytes != 5 || visitors != 0 || text != 0 {
		t.Fatalf("files=%d bytes=%d visitors=%d text=%d", files, bytes, visitors, text)
	}
	// The visitors trigger keeps the counter on the upgraded volume too.
	if err := db.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO visitors(drop_id, token) VALUES('abcdefghjk', X'01')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT visitors FROM drops WHERE id = 'abcdefghjk'`).Scan(&visitors)
	}); err != nil {
		t.Fatal(err)
	}
	if visitors != 1 {
		t.Fatalf("visitors after one row = %d, want 1", visitors)
	}
}

// TestATextDropRefusalHoldsOnAnUpgradedVolume proves the Go-enforced text
// drop rules hold on a volume that reached the current stamp through the
// upgrade ladder, not only on one Open created fresh: a stamp-4 table has
// no way to gain a CHECK constraint, so nothing in the schema itself tells
// the two volumes apart and only running the same refusal table against
// both catches a rule that quietly depended on a freshly created table.
func TestATextDropRefusalHoldsOnAnUpgradedVolume(t *testing.T) {
	dir := t.TempDir()
	if err := metadbtest.WriteStamp4Volume(dir); err != nil {
		t.Fatal(err)
	}
	db, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	seedUser(t, db, "alice")
	textDropRefusalCases(t, db, "alice")
}

func TestOpenAsIsLeavesAnUpgradableStampAlone(t *testing.T) {
	dir := t.TempDir()
	if err := metadbtest.WriteStamp4Volume(dir); err != nil {
		t.Fatal(err)
	}
	db, err := OpenAsIs(dir)
	if err != nil {
		t.Fatalf("OpenAsIs: %v", err)
	}
	if got := stampOf(t, db); got != 4 {
		t.Fatalf("OpenAsIs moved the stamp to %d", got)
	}
	if err := db.Check(); err != nil {
		t.Fatalf("Check on a stamp-4 volume: %v", err)
	}
	db.Close()
}

func TestSchemaTooOldNamesNoFreshDirectoryForAnUpgradableStamp(t *testing.T) {
	// Stamps the ladder cannot reach still refuse, and only those.
	dir := t.TempDir()
	if err := metadbtest.WriteStamp4Volume(dir); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", filepath.Join(dir, "hyperdrop.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`PRAGMA user_version = 3`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	_, err = Open(dir)
	if !errors.Is(err, ErrSchemaTooOld) {
		t.Fatalf("stamp 3: %v, want ErrSchemaTooOld", err)
	}
	if !strings.Contains(err.Error(), "no upgrade step") {
		t.Fatalf("message %q does not say the stamp has no step", err)
	}
}
