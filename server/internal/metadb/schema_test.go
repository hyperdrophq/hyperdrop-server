package metadb

import (
	"database/sql"
	"strings"
	"testing"

	"hyperdrop/server/internal/metadb/metadbtest"
)

func seedUser(t *testing.T, db *DB, name string) {
	t.Helper()
	err := db.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)`, name, "x", RoleUser, toNS(at))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func seedDrop(t *testing.T, db *DB, id, owner string) {
	t.Helper()
	err := db.write(func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO drops(id,owner,name,name_lower,created_at) VALUES(?,?,?,?,?)`, id, owner, "N", "n", toNS(at))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func counters(t *testing.T, db *DB, id string) (files, committed int, bytes int64) {
	t.Helper()
	err := db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT files, committed, bytes FROM drops WHERE id=?`, id).Scan(&files, &committed, &bytes)
	})
	if err != nil {
		t.Fatal(err)
	}
	return
}

func ownerStats(t *testing.T, db *DB, owner string) (drops int, bytes int64) {
	t.Helper()
	err := db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT drops, bytes FROM owner_stats WHERE owner=?`, owner).Scan(&drops, &bytes)
	})
	if err != nil {
		t.Fatal(err)
	}
	return
}

func TestFileTriggersKeepDropCounters(t *testing.T) {
	db := openTest(t)
	seedUser(t, db, "alice")
	seedDrop(t, db, "abcdefghjk", "alice")
	exec := func(q string, args ...any) {
		t.Helper()
		if err := db.write(func(tx *sql.Tx) error { _, err := tx.Exec(q, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO files(drop_id,path,slug,size,pending) VALUES('abcdefghjk','a',    'sa', 10, 1)`)
	exec(`INSERT INTO files(drop_id,path,slug,size,pending) VALUES('abcdefghjk','b',    'sb', 20, 0)`)
	if f, c, b := counters(t, db, "abcdefghjk"); f != 2 || c != 1 || b != 20 {
		t.Fatalf("after inserts: files=%d committed=%d bytes=%d, want 2 1 20", f, c, b)
	}
	exec(`UPDATE files SET pending=0, size=15 WHERE drop_id='abcdefghjk' AND path='a'`)
	if f, c, b := counters(t, db, "abcdefghjk"); f != 2 || c != 2 || b != 35 {
		t.Fatalf("after commit: files=%d committed=%d bytes=%d, want 2 2 35", f, c, b)
	}
	exec(`DELETE FROM files WHERE drop_id='abcdefghjk' AND path='b'`)
	if f, c, b := counters(t, db, "abcdefghjk"); f != 1 || c != 1 || b != 15 {
		t.Fatalf("after delete: files=%d committed=%d bytes=%d, want 1 1 15", f, c, b)
	}
	if d, b := ownerStats(t, db, "alice"); d != 1 || b != 15 {
		t.Fatalf("owner_stats: drops=%d bytes=%d, want 1 15", d, b)
	}
}

func TestDeletingADropCascadesAndSettlesOwnerStats(t *testing.T) {
	db := openTest(t)
	seedUser(t, db, "alice")
	seedDrop(t, db, "abcdefghjk", "alice")
	seedDrop(t, db, "abcdefghjm", "alice")
	err := db.write(func(tx *sql.Tx) error {
		for _, q := range []string{
			`INSERT INTO files(drop_id,path,slug,size) VALUES('abcdefghjk','a','sa',10)`,
			`INSERT INTO folders(drop_id,path) VALUES('abcdefghjk','d')`,
			`INSERT INTO scheduled(drop_id,kind,apply_at) VALUES('abcdefghjk','expiry',1)`,
			`INSERT INTO drop_sources(drop_id,source,position) VALUES('abcdefghjk','photos',0)`,
			`INSERT INTO source_paths(drop_id,source,kind,rel) VALUES('abcdefghjk','photos','hidden','x')`,
			`INSERT INTO linked_slugs(drop_id,rel,slug) VALUES('abcdefghjk','x','sx')`,
			`INSERT INTO gallery(drop_id,slug) VALUES('abcdefghjk','sa')`,
			`DELETE FROM drops WHERE id='abcdefghjk'`,
		} {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"files", "folders", "scheduled", "drop_sources", "source_paths", "linked_slugs", "gallery"} {
		var n int
		db.read(func(tx *sql.Tx) error { return tx.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n) })
		if n != 0 {
			t.Errorf("%s still holds %d rows after the drop was deleted", table, n)
		}
	}
	if d, b := ownerStats(t, db, "alice"); d != 1 || b != 0 {
		t.Fatalf("owner_stats: drops=%d bytes=%d, want 1 0", d, b)
	}
}

func TestADropCannotClaimTwoViewAnswers(t *testing.T) {
	db := openTest(t)
	seedUser(t, db, "alice")
	for _, cols := range []string{"entry='index.html', media=1", "media=1, listing=1", "entry='a', listing=1"} {
		err := db.write(func(tx *sql.Tx) error {
			_, err := tx.Exec(`INSERT INTO drops(id,owner,name,name_lower,created_at) VALUES('abcdefghjk','alice','N','n',1)`)
			if err != nil {
				return err
			}
			_, err = tx.Exec(`UPDATE drops SET ` + cols + ` WHERE id='abcdefghjk'`)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "CHECK") {
			t.Errorf("%s: err = %v, want a CHECK failure", cols, err)
		}
	}
}

func TestDeletingAUserWithDropsIsRefused(t *testing.T) {
	db := openTest(t)
	seedUser(t, db, "alice")
	seedDrop(t, db, "abcdefghjk", "alice")
	err := db.write(func(tx *sql.Tx) error { _, err := tx.Exec(`DELETE FROM users WHERE username='alice'`); return err })
	if err == nil || !strings.Contains(err.Error(), "FOREIGN KEY") {
		t.Fatalf("err = %v, want a foreign key failure", err)
	}
}

// A stamp-4 volume climbs to the current stamp and gains the columns the
// revoke and the client version are kept in.
func TestTheLadderReachesStampSixWithTheRevokeAndClientColumns(t *testing.T) {
	dir := t.TempDir()
	if err := metadbtest.WriteStamp4Volume(dir); err != nil {
		t.Fatal(err)
	}
	db, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if got := stampOf(t, db); got != 6 {
		t.Fatalf("stamp = %d, want 6", got)
	}
	err = db.read(func(tx *sql.Tx) error {
		for _, q := range []string{
			`SELECT revoked_at, revoked_files FROM drop_sources LIMIT 0`,
			`SELECT client_version, client_platform FROM tokens LIMIT 0`,
		} {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("columns missing after the ladder: %v", err)
	}
	err = db.read(func(tx *sql.Tx) error {
		_, err := tx.Exec(`SELECT max_drop_bytes FROM users LIMIT 0`)
		return err
	})
	if err == nil {
		t.Fatal("max_drop_bytes still exists after the ladder: an account has one storage limit, its quota")
	}
}
