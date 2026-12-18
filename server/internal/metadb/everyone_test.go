package metadb

import (
	"slices"
	"testing"

	"hyperdrop/server/internal/metadb/olderrelease"
)

func countRows(t *testing.T, db *DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.w.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

func TestEveryVolumeHoldsOneEnabledEveryone(t *testing.T) {
	one := func(db *DB, what string) {
		t.Helper()
		if n := countRows(t, db, `SELECT count(*) FROM groups`); n != 1 {
			t.Fatalf("%s holds %d groups, want Everyone alone", what, n)
		}
		if n := countRows(t, db, `SELECT count(*) FROM groups WHERE id = ? AND builtin = 'everyone' AND enabled = 1`, EveryoneID); n != 1 {
			t.Fatalf("%s holds no enabled Everyone", what)
		}
	}
	one(openTest(t), "a fresh volume")

	dir := t.TempDir()
	prev, err := olderrelease.Open(dir)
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
	one(upgraded, "an upgraded volume")
	seedUsers(t, upgraded, "alice")
	s := mustShare(t, upgraded, CreateOptions{Name: "plans", Owner: "alice"})
	seedUsers(t, upgraded, "bob")
	grantToGroup(t, upgraded, s.ID, EveryoneID)
	execRaw(t, upgraded, `UPDATE groups SET enabled = 0 WHERE id = ?`, EveryoneID)
	head := journalHead(t, upgraded)
	if err := upgraded.Close(); err != nil {
		t.Fatal(err)
	}
	asAnotherReleaseLeftIt(t, dir)
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	one(reopened, "a volume whose Everyone was off")
	// The open ends every cursor after it (restartGrantFeed): its marker
	// row follows.
	if got := journal(t, reopened, head); !slices.Equal(got, []string{"bob " + s.ID + " grant", "  reset"}) {
		t.Fatalf("enabling Everyone at open wrote %q, want bob's grant row and the open's marker", got)
	}
}

func seedUsers(t *testing.T, db *DB, names ...string) {
	t.Helper()
	for _, n := range names {
		if _, _, err := db.CreateUser(n, "pw-"+n, RoleUser, Settings{}); err != nil {
			t.Fatal(err)
		}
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
