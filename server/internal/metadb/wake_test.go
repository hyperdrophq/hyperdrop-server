package metadb

import (
	"testing"
)

// tookWake reports whether ch holds a wake, taking it.
func tookWake(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// subscribed subscribes each account for the length of the test.
func subscribed(t *testing.T, db *DB, names ...string) map[string]<-chan struct{} {
	t.Helper()
	out := map[string]<-chan struct{}{}
	for _, n := range names {
		ch, cancel := db.SubscribeAccount(n)
		t.Cleanup(cancel)
		out[n] = ch
	}
	return out
}

// wantWoken holds the wakes of subs to exactly the accounts named, then
// clears them.
func wantWoken(t *testing.T, what string, subs map[string]<-chan struct{}, want ...string) {
	t.Helper()
	set := map[string]bool{}
	for _, n := range want {
		set[n] = true
	}
	for n, ch := range subs {
		if got := tookWake(ch); got != set[n] {
			t.Errorf("%s: %s woken %v, want %v", what, n, got, set[n])
		}
	}
}

// TestACommitWakesOnlyTheAccountsItConcerns pins that a change to a share
// nobody else views wakes its owner's subscribers alone, while a
// subscriber of every commit still wakes.
func TestACommitWakesOnlyTheAccountsItConcerns(t *testing.T) {
	db := openTest(t)
	for _, n := range []string{"alice", "bob"} {
		mustUser(t, db, n)
	}
	d := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice"})
	subs := subscribed(t, db, "alice", "bob")
	every, cancel := db.Subscribe()
	defer cancel()
	commit(t, db, d.ID, "a", 1)
	wantWoken(t, "a file committed into alice's share", subs, "alice")
	if !tookWake(every) {
		t.Fatal("a subscriber of every commit was not woken")
	}
}

// TestAGrantAndAContentChangeWakeEveryoneTheShareReaches pins the grantee
// journal's side: a grant wakes the people it reaches and the owner, whose
// journal it also writes, a change to a shared share's content wakes
// everyone it reaches, directly or through a group, and nobody else, and a
// change of a grant's level wakes the owner and the people that grant
// reaches.
func TestAGrantAndAContentChangeWakeEveryoneTheShareReaches(t *testing.T) {
	db, d := sharingServer(t)
	mustUser(t, db, "dave")
	g := mustGroup(t, db, "team", "alice", "carol")
	subs := subscribed(t, db, "alice", "bob", "carol", "dave")
	if res := put(t, db, d.ID, by("alice"), person("bob", Rights{})); res[0].Outcome != "added" {
		t.Fatalf("sharing with bob: %+v", res)
	}
	wantWoken(t, "alice shares with bob", subs, "alice", "bob")
	if res := put(t, db, d.ID, by("alice"), toGroup(g.ID, Rights{})); res[0].Outcome != "added" {
		t.Fatalf("sharing with the team: %+v", res)
	}
	wantWoken(t, "alice shares with the team", subs, "alice", "bob", "carol")
	commit(t, db, d.ID, "a", 1)
	wantWoken(t, "a file committed into the shared share", subs, "alice", "bob", "carol")
	yes := true
	if _, err := db.PatchGrant(d.ID, GrantUser, "bob", RightsPatch{Add: &yes}, "alice", at); err != nil {
		t.Fatal(err)
	}
	wantWoken(t, "bob's level changed", subs, "alice", "bob")
	if _, err := db.PatchGrant(d.ID, GrantGroup, g.ID, RightsPatch{Add: &yes}, "alice", at); err != nil {
		t.Fatal(err)
	}
	wantWoken(t, "the team's level changed", subs, "alice", "carol")
}

// TestAPruneWakesNobody pins that a commit after a prune wakes only the
// accounts its own rows concern.
func TestAPruneWakesNobody(t *testing.T) {
	db := openTest(t)
	for _, n := range []string{"alice", "bob"} {
		mustUser(t, db, n)
	}
	d := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice"})
	subs := subscribed(t, db, "alice", "bob")
	commit(t, db, d.ID, "a", 1)
	wantWoken(t, "a commit", subs, "alice")
	if _, err := db.PruneChanges(at.AddDate(10, 0, 0)); err != nil {
		t.Fatal(err)
	}
	commit(t, db, d.ID, "b", 1)
	wantWoken(t, "the first commit after a prune", subs, "alice")
}

// TestASubscriberAfterAQuietSpellIsWokenByTheNextCommit pins that the
// journal position a commit reads from is taken again when nobody was
// subscribed, so the first commit after a subscription is not missed.
func TestASubscriberAfterAQuietSpellIsWokenByTheNextCommit(t *testing.T) {
	db := openTest(t)
	for _, n := range []string{"alice", "bob"} {
		mustUser(t, db, n)
	}
	d := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice"})
	commit(t, db, d.ID, "a", 1)
	subs := subscribed(t, db, "alice", "bob")
	commit(t, db, d.ID, "b", 1)
	wantWoken(t, "a commit after a quiet spell", subs, "alice")
}

// TestAnOwnersSubscriberTakesTheOwnersTheCommitsNamed pins SubscribeOwners:
// its first take answers all, then each take answers the owners whose share
// journal rows were written since the last one (a grant writes the owner's),
// and nobody a shared share's content change named.
func TestAnOwnersSubscriberTakesTheOwnersTheCommitsNamed(t *testing.T) {
	db, d := sharingServer(t)
	wake, take, cancel := db.SubscribeOwners()
	defer cancel()
	if _, all := take(); !all {
		t.Fatal("the first take did not answer all")
	}
	if res := put(t, db, d.ID, by("alice"), person("bob", Rights{})); res[0].Outcome != "added" {
		t.Fatalf("sharing with bob: %+v", res)
	}
	if !tookWake(wake) {
		t.Fatal("a grant did not wake the owners subscriber")
	}
	if owners, all := take(); all || len(owners) != 1 {
		t.Fatalf("a grant named owners %v (all %v), want only alice", owners, all)
	} else if _, ok := owners["alice"]; !ok {
		t.Fatalf("a grant named owners %v, want alice", owners)
	}
	b := mustShare(t, db, CreateOptions{Name: "b", Owner: "bob"})
	commit(t, db, d.ID, "a", 1)
	commit(t, db, b.ID, "b", 1)
	owners, all := take()
	if all || len(owners) != 2 {
		t.Fatalf("two owners' commits named %v (all %v), want alice and bob", owners, all)
	}
	for _, n := range []string{"alice", "bob"} {
		if _, ok := owners[n]; !ok {
			t.Errorf("%s missing from %v", n, owners)
		}
	}
	if owners, all := take(); all || len(owners) != 0 {
		t.Fatalf("a second take answered %v (all %v), want nothing", owners, all)
	}
}
