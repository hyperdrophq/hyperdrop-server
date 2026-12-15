package metadb

import "testing"

// feedFrom reads grantee's whole feed after cursor and answers it with the
// cursor to read from next.
func feedFrom(t *testing.T, db *DB, cursor, grantee string) ([]GrantChange, string, bool) {
	t.Helper()
	b, err := db.GrantSince(cursor, grantee, 100)
	if err != nil {
		t.Fatal(err)
	}
	return b.Changes, b.Next, b.Reset
}

// TestAnOwnerLeavingAndRegainingStandingRewritesTheirSharesAlone pins the
// feed's side of a suspension: a viewer reads the suspended owner's shared
// share as Removed and, back in standing, as listed again, with no reset
// that would make it walk all of Shared with me, and nothing of another
// owner's share.
func TestAnOwnerLeavingAndRegainingStandingRewritesTheirSharesAlone(t *testing.T) {
	db, s := sharingServer(t)
	other := mustShare(t, db, CreateOptions{Name: "other", Owner: "carol"})
	put(t, db, s.ID, by("alice"), person("bob", Rights{}))
	put(t, db, other.ID, by("carol"), person("bob", Rights{}))
	cursor, err := db.GrantCursor()
	if err != nil {
		t.Fatal(err)
	}
	yes, no := true, false
	if _, err := db.UpdateUser("alice", Settings{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}
	got, next, reset := feedFrom(t, db, cursor, "bob")
	if reset || len(got) != 1 || got[0].ShareID != s.ID || !got[0].Removed || got[0].Reset {
		t.Fatalf("after alice's suspension bob read %+v (reset %v), want %s Removed alone", got, reset, s.ID)
	}
	if _, err := db.UpdateUser("alice", Settings{Disabled: &no}); err != nil {
		t.Fatal(err)
	}
	got, _, reset = feedFrom(t, db, next, "bob")
	if reset || len(got) != 1 || got[0].ShareID != s.ID || got[0].Removed || got[0].Reset {
		t.Fatalf("after alice's return bob read %+v (reset %v), want %s listed alone", got, reset, s.ID)
	}
}
