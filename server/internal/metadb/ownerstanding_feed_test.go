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

// TestWhoSeesWhomRewritesTheSharesAnotherPersonGranted pins that a change of
// who sees whom gives a viewer the shares a grant of someone other than the
// owner reached them through, whose row names that person only when the
// viewer sees them, and no reset.
func TestWhoSeesWhomRewritesTheSharesAnotherPersonGranted(t *testing.T) {
	db, s := sharingServer(t)
	own := mustShare(t, db, CreateOptions{Name: "own", Owner: "alice"})
	put(t, db, s.ID, by("alice"), person("bob", Rights{Share: true}))
	put(t, db, s.ID, by("bob"), person("carol", Rights{}))
	put(t, db, own.ID, by("alice"), person("carol", Rights{}))
	cursor, err := db.GrantCursor()
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetWhoSeesWhom(WhoGroup, at); err != nil {
		t.Fatal(err)
	}
	got, _, reset := feedFrom(t, db, cursor, "carol")
	if reset || len(got) != 1 || got[0].ShareID != s.ID || got[0].Removed || got[0].Reset {
		t.Fatalf("carol read %+v (reset %v), want %s alone, the share bob granted her", got, reset, s.ID)
	}
}
