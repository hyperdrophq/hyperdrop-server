package metadb

import (
	"errors"
	"testing"
)

// pausedShare is sharingServer's share with bob holding a View grant of his
// own on it.
func pausedShare(t *testing.T, r Rights) (*DB, Share) {
	t.Helper()
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", r))
	return db, s
}

func views(t *testing.T, db *DB, shareID, user string) bool {
	t.Helper()
	a, err := db.AccessOf(shareID, user)
	if err != nil {
		t.Fatal(err)
	}
	return a.View
}

func pause(t *testing.T, db *DB) {
	t.Helper()
	if err := db.PauseSharing(at); err != nil {
		t.Fatal(err)
	}
}

func resume(t *testing.T, db *DB) {
	t.Helper()
	if err := db.ResumeSharing(at); err != nil {
		t.Fatal(err)
	}
}

func TestPauseStopsEveryGrantAndResumeBringsItBack(t *testing.T) {
	db, s := pausedShare(t, Rights{})
	if !views(t, db, s.ID, "bob") {
		t.Fatal("bob does not view the share before the pause")
	}
	gen := grantGen(t, db, s.ID)
	pause(t, db)
	if paused, err := db.SharingPaused(); err != nil || !paused {
		t.Fatalf("SharingPaused = %v, %v", paused, err)
	}
	if views(t, db, s.ID, "bob") {
		t.Fatal("bob views the share while sharing is paused")
	}
	if rows, _ := sharedWith(t, db, SharedQuery{Grantee: "bob"}); len(rows) != 0 {
		t.Fatalf("Shared with me lists %d shares while paused", len(rows))
	}
	if n, _, err := db.SharedCount("bob"); err != nil || n != 0 {
		t.Fatalf("SharedCount = %d, %v while paused", n, err)
	}
	if !views(t, db, s.ID, "alice") {
		t.Fatal("the owner lost her own share")
	}
	gs, err := db.Grants(s.ID)
	if err != nil || len(gs) != 1 {
		t.Fatalf("Grants = %v, %v; the grant must survive the pause", gs, err)
	}
	resume(t, db)
	if paused, err := db.SharingPaused(); err != nil || paused {
		t.Fatalf("SharingPaused after Resume = %v, %v", paused, err)
	}
	if !views(t, db, s.ID, "bob") {
		t.Fatal("bob does not view the share after Resume")
	}
	if rows, _ := sharedWith(t, db, SharedQuery{Grantee: "bob"}); len(rows) != 1 {
		t.Fatalf("Shared with me lists %d shares after Resume", len(rows))
	}
	if got := grantGen(t, db, s.ID); got != gen+1 {
		t.Fatalf("grant_gen %d -> %d across a pause and a resume, want one step", gen, got)
	}
}

// Pause bumps the grant_gen of a share granted to a person or to a group,
// and leaves a share with no grant as it is; Resume bumps none.
func TestPauseBumpsOnlyTheSharesWithAGrant(t *testing.T) {
	db, personal := pausedShare(t, Rights{})
	ops := mustGroup(t, db, "Ops", "alice", "carol")
	grouped := mustShare(t, db, CreateOptions{Name: "plan", Owner: "alice"})
	put(t, db, grouped.ID, by("alice"), toGroup(ops.ID, Rights{}))
	if gs, err := db.Grants(grouped.ID); err != nil || len(gs) != 1 {
		t.Fatalf("Grants of the group's share = %v, %v", gs, err)
	}
	plain := mustShare(t, db, CreateOptions{Name: "notes", Owner: "alice"})
	before := map[string]int{}
	for _, id := range []string{personal.ID, grouped.ID, plain.ID} {
		before[id] = grantGen(t, db, id)
	}
	pause(t, db)
	resume(t, db)
	for id, want := range map[string]int{personal.ID: before[personal.ID] + 1, grouped.ID: before[grouped.ID] + 1, plain.ID: before[plain.ID]} {
		if got := grantGen(t, db, id); got != want {
			t.Errorf("share %s: grant_gen %d -> %d across a pause and a resume, want %d", id, before[id], got, want)
		}
	}
}

func TestPauseRefusesAddingAndWideningButNotNarrowing(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", Rights{}))
	put(t, db, s.ID, by("alice"), person("carol", Rights{Add: true, Edit: true}))
	pause(t, db)

	if _, _, _, err := db.PutGrants(s.ID, []GrantInput{person("root", Rights{})}, by("alice")); !errors.Is(err, ErrSharingPaused) {
		t.Fatalf("PutGrants with a new grantee: %v, want ErrSharingPaused", err)
	}
	if _, _, _, err := db.PutGrants(s.ID, []GrantInput{person("bob", Rights{Add: true})}, by("alice")); !errors.Is(err, ErrSharingPaused) {
		t.Fatalf("PutGrants widening bob: %v, want ErrSharingPaused", err)
	}
	yes, no := true, false
	if _, err := db.PatchGrant(s.ID, GrantUser, "bob", RightsPatch{Add: &yes}, "alice", at); !errors.Is(err, ErrSharingPaused) {
		t.Fatalf("PatchGrant Add on a View grant: %v, want ErrSharingPaused", err)
	}
	g, err := db.PatchGrant(s.ID, GrantUser, "carol", RightsPatch{Edit: &no}, "alice", at)
	if err != nil {
		t.Fatalf("PatchGrant Edit off: %v", err)
	}
	if g.Rights.Edit || !g.Rights.Add {
		t.Fatalf("carol's grant after narrowing = %+v", g.Rights)
	}
	if _, _, _, err := db.PutGrants(s.ID, []GrantInput{person("carol", Rights{})}, by("alice")); err != nil {
		t.Fatalf("PutGrants narrowing carol: %v", err)
	}
	if err := db.RemoveGrant(s.ID, GrantUser, "bob", "alice", at); err != nil {
		t.Fatalf("RemoveGrant: %v", err)
	}
	gs, err := db.Grants(s.ID)
	if err != nil || len(gs) != 1 || gs[0].Name != "carol" || gs[0].Rights != (Rights{}) {
		t.Fatalf("Grants after the pause = %+v, %v", gs, err)
	}
}

func TestPauseLetsAChangeOfOwnerThrough(t *testing.T) {
	db, s := sharingServer(t)
	pause(t, db)
	if err := db.ChangeOwner(OwnerChange{ShareID: s.ID, From: "alice", To: "bob", By: "alice", KeepGrant: true, Now: at}); err != nil {
		t.Fatalf("ChangeOwner while paused: %v", err)
	}
	if o := ownerOf(t, db, s.ID); o != "bob" {
		t.Fatalf("owner = %s", o)
	}
	gs, err := db.Grants(s.ID)
	if err != nil || len(gs) != 1 || gs[0].Name != "alice" {
		t.Fatalf("Grants = %+v, %v; want alice's grant", gs, err)
	}
	if views(t, db, s.ID, "alice") {
		t.Fatal("the old owner views the share while sharing is paused")
	}
	resume(t, db)
	if !views(t, db, s.ID, "alice") {
		t.Fatal("the old owner does not view the share after Resume")
	}
}

func TestTheGrantFeedResetsOnPauseAndResume(t *testing.T) {
	db, _ := pausedShare(t, Rights{})
	before, err := db.GrantCursor()
	if err != nil {
		t.Fatal(err)
	}
	pause(t, db)
	b, err := db.GrantSince(before, "bob", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !hasReset(b) {
		t.Fatalf("the feed after a pause = %+v, want a reset", b)
	}
	b, err = db.GrantSince(b.Next, "bob", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Changes) != 0 || b.Reset {
		t.Fatalf("the feed while paused = %+v, want nothing", b)
	}
	paused := b.Next
	resume(t, db)
	b, err = db.GrantSince(paused, "bob", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !hasReset(b) {
		t.Fatalf("the feed after Resume = %+v, want a reset", b)
	}
}

func hasReset(b GrantBatch) bool {
	for _, c := range b.Changes {
		if c.Reset {
			return true
		}
	}
	return false
}

func TestPauseAndResumeAreIdempotent(t *testing.T) {
	db, s := pausedShare(t, Rights{})
	gen := grantGen(t, db, s.ID)
	head := journalHead(t, db)
	pause(t, db)
	afterOne := journalHead(t, db)
	pause(t, db)
	if got := grantGen(t, db, s.ID); got != gen+1 {
		t.Fatalf("grant_gen %d -> %d after pausing twice, want one step", gen, got)
	}
	if journalHead(t, db) != afterOne || afterOne == head {
		t.Fatalf("journal heads %d, %d, %d: the second pause must write nothing", head, afterOne, journalHead(t, db))
	}
	resume(t, db)
	afterResume := journalHead(t, db)
	resume(t, db)
	if journalHead(t, db) != afterResume {
		t.Fatal("the second resume wrote the journal")
	}
	if got := grantGen(t, db, s.ID); got != gen+1 {
		t.Fatalf("grant_gen after resuming twice = %d, want %d", got, gen+1)
	}
}

func TestTheOwnerStillCountsPeopleWhilePaused(t *testing.T) {
	db, s := pausedShare(t, Rights{})
	put(t, db, s.ID, by("alice"), toGroup(EveryoneID, Rights{}))
	pause(t, db)
	if n, err := db.GrantCount(s.ID); err != nil || n != 2 {
		t.Fatalf("GrantCount while paused = %d, %v; want bob and Everyone", n, err)
	}
	resume(t, db)
	if n, err := db.GrantCount(s.ID); err != nil || n != 2 {
		t.Fatalf("GrantCount after Resume = %d, %v", n, err)
	}
}
