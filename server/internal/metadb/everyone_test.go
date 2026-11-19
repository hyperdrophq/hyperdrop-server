package metadb

import (
	"database/sql"
	"testing"

	"hyperdrop/server/internal/metadb/prevrelease"
)

func countRows(t *testing.T, db *DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.w.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

func TestOpenSeedsNoGroup(t *testing.T) {
	fresh := openTest(t)
	if n := countRows(t, fresh, `SELECT count(*) FROM groups`); n != 0 {
		t.Fatalf("a fresh volume holds %d groups", n)
	}

	dir := t.TempDir()
	prev, err := prevrelease.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	if n := countRows(t, upgraded, `SELECT count(*) FROM groups`); n != 0 {
		t.Fatalf("an upgraded volume holds %d groups", n)
	}
}

func seedUsers(t *testing.T, db *DB, names ...string) {
	t.Helper()
	for _, n := range names {
		if _, err := db.CreateUser(n, "pw-"+n, RoleUser, Settings{}); err != nil {
			t.Fatal(err)
		}
	}
}

func seed(t *testing.T, db *DB, enabled bool, members []string) {
	t.Helper()
	if err := db.write(func(tx *sql.Tx) error {
		return seedEveryone(tx, enabled, members, "alice", at)
	}); err != nil {
		t.Fatal(err)
	}
}

func members(t *testing.T, db *DB) map[string]bool {
	t.Helper()
	r, err := db.w.Query(`SELECT username FROM group_members WHERE group_id = ?`, EveryoneID)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	out := map[string]bool{}
	for r.Next() {
		var u string
		if err := r.Scan(&u); err != nil {
			t.Fatal(err)
		}
		out[u] = true
	}
	return out
}

func TestSeedEveryoneAddsExactlyTheListedAccounts(t *testing.T) {
	db := openTest(t)
	seedUsers(t, db, "alice", "bob", "carol")
	seed(t, db, true, []string{"alice", "bob"})

	got := members(t, db)
	if len(got) != 2 || !got["alice"] || !got["bob"] {
		t.Fatalf("members = %v", got)
	}
	var name, fold, builtin, by string
	var enabled int
	var created int64
	if err := db.w.QueryRow(`SELECT name, name_fold, builtin, enabled, created_by, created_at FROM groups WHERE id = ?`, EveryoneID).
		Scan(&name, &fold, &builtin, &enabled, &by, &created); err != nil {
		t.Fatal(err)
	}
	if name != "Everyone" || fold != "everyone" || builtin != "everyone" || enabled != 1 || by != "alice" || created != toNS(at) {
		t.Fatalf("row = %q %q %q %d %q %d", name, fold, builtin, enabled, by, created)
	}
	var addedBy string
	if err := db.w.QueryRow(`SELECT added_by FROM group_members WHERE group_id = ? AND username = 'bob'`, EveryoneID).Scan(&addedBy); err != nil || addedBy != "alice" {
		t.Fatalf("added_by = %q, %v", addedBy, err)
	}

	other := openTest(t)
	seedUsers(t, other, "alice")
	seed(t, other, false, []string{"alice"})
	if n := countRows(t, other, `SELECT count(*) FROM groups WHERE enabled = 0`); n != 1 {
		t.Fatalf("a disabled seed holds %d disabled groups", n)
	}
}

func TestSeedingAgainKeepsARemovedMember(t *testing.T) {
	db := openTest(t)
	seedUsers(t, db, "alice", "bob", "carol")
	seed(t, db, false, []string{"alice", "bob"})
	if _, err := db.w.Exec(`DELETE FROM group_members WHERE group_id = ? AND username = 'bob'`, EveryoneID); err != nil {
		t.Fatal(err)
	}
	seed(t, db, true, []string{"alice", "carol"})

	got := members(t, db)
	if len(got) != 2 || !got["alice"] || !got["carol"] || got["bob"] {
		t.Fatalf("members = %v", got)
	}
	if n := countRows(t, db, `SELECT count(*) FROM groups WHERE id = ? AND enabled = 0`, EveryoneID); n != 1 {
		t.Fatalf("seeding again changed enabled")
	}
}
