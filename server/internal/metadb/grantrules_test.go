package metadb

import (
	"errors"
	"slices"
	"testing"
)

func TestAGroupGrantGivesNothingToThePersonWhoMadeIt(t *testing.T) {
	db, s := sharingServer(t)
	g := mustGroup(t, db, "Design", "bob", "carol")
	put(t, db, s.ID, by("alice"), person("bob", Rights{Share: true, Add: true}))
	head := journalHead(t, db)
	put(t, db, s.ID, by("bob"), toGroup(g.ID, Rights{Add: true}))
	if got, want := journal(t, db, head), []string{"carol " + s.ID + " grant", "* " + s.ID + " content"}; !slices.Equal(got, want) {
		t.Fatalf("journal of bob's group grant = %v, want %v", got, want)
	}
	if got, want := accessOf(t, db, s.ID, "bob"), (Access{View: true, Rights: Rights{Share: true, Add: true}}); got != want {
		t.Fatalf("bob = %+v, want %+v", got, want)
	}
	head = journalHead(t, db)
	if err := db.RemoveGrant(s.ID, GrantUser, "bob", "alice", at); err != nil {
		t.Fatal(err)
	}
	if got := accessOf(t, db, s.ID, "bob"); got != (Access{}) {
		t.Fatalf("bob after the owner removed his grant = %+v, want nothing", got)
	}
	if got, want := journal(t, db, head), []string{"bob " + s.ID + " remove", "* " + s.ID + " content"}; !slices.Equal(got, want) {
		t.Fatalf("journal = %v, want %v", got, want)
	}
	if got, want := accessOf(t, db, s.ID, "carol"), (Access{View: true, Rights: Rights{Add: true}}); got != want {
		t.Fatalf("carol = %+v, want %+v", got, want)
	}
	// Joining the group again announces nothing to bob: his grant gives him nothing.
	if err := db.RemoveGroupMember(g.ID, "bob", at); err != nil {
		t.Fatal(err)
	}
	head = journalHead(t, db)
	if err := db.AddGroupMember(g.ID, "bob", "root", at); err != nil {
		t.Fatal(err)
	}
	if got := journal(t, db, head); len(got) != 0 {
		t.Fatalf("journal of bob rejoining = %v, want nothing", got)
	}
}

func TestASharerFindsNoGrantOnAGranteeTheyDoNotSee(t *testing.T) {
	db := teamsServer(t, false)
	s := mustShare(t, db, CreateOptions{Name: "report", Owner: "alice"})
	mustUser(t, db, "dave")
	mustGroup(t, db, "Design", "alice", "bob")
	ops := mustGroup(t, db, "Ops", "alice", "dave")
	solo := mustGroup(t, db, "Solo", "carol")
	put(t, db, s.ID, by("alice"), person("bob", Rights{Share: true}), person("dave", Rights{}), toGroup(ops.ID, Rights{}))
	cases := []struct{ kind, name string }{
		{GrantUser, "dave"},     // a grant to a person bob does not see
		{GrantUser, "carol"},    // no grant, a person bob does not see
		{GrantGroup, ops.ID},    // a grant to a group bob is not in
		{GrantGroup, solo.ID},   // no grant, a group bob is not in
		{GrantUser, "nobody"},   // no account at all
		{GrantGroup, "no-such"}, // no group at all
	}
	for _, c := range cases {
		_, err := db.UpdateGrant(s.ID, c.kind, c.name, Rights{}, "bob", at)
		if !errors.Is(err, ErrNotFound) || errors.Is(err, ErrNotAllowed) {
			t.Errorf("bob updating %s %s: %v, want ErrNotFound", c.kind, c.name, err)
		}
		err = db.RemoveGrant(s.ID, c.kind, c.name, "bob", at)
		if !errors.Is(err, ErrNotFound) || errors.Is(err, ErrNotAllowed) {
			t.Errorf("bob removing %s %s: %v, want ErrNotFound", c.kind, c.name, err)
		}
	}
	if n := grantCount(t, db, s.ID); n != 3 {
		t.Fatalf("%d grants after refused calls, want 3", n)
	}
}

func TestRemovingAGrantTellsWhoStillViewsIt(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", Rights{Add: true}), toGroup(EveryoneID, Rights{}))
	head := journalHead(t, db)
	if err := db.RemoveGrant(s.ID, GrantUser, "bob", "alice", at); err != nil {
		t.Fatal(err)
	}
	if got, want := journal(t, db, head), []string{"bob " + s.ID + " grant", "* " + s.ID + " content"}; !slices.Equal(got, want) {
		t.Fatalf("journal = %v, want %v", got, want)
	}
}

func TestAnInvalidShareIDAnswersAsAnUnknownShare(t *testing.T) {
	db, _ := sharingServer(t)
	for _, id := range []string{"../etc", "a/b", ".", "0123456789abcdef0123456789abcdef"} {
		if _, err := db.AccessOf(id, "bob"); !errors.Is(err, ErrNotFound) {
			t.Errorf("AccessOf(%q) = %v, want ErrNotFound", id, err)
		}
		if evs, err := db.ShareEvents(id, 0, 10); err != nil || len(evs) != 0 {
			t.Errorf("ShareEvents(%q) = %v, %v; want nothing", id, evs, err)
		}
	}
	before := db.writeCount()
	if err := db.DropNotice("../etc", "bob", NoticeAdded); err != nil {
		t.Fatal(err)
	}
	if db.writeCount() != before {
		t.Fatal("DropNotice wrote for an invalid id")
	}
}

func TestANoticeIsOwedOnlyToWhoCanSignIn(t *testing.T) {
	db, s := sharingServer(t)
	mustUser(t, db, "dave")
	mustUser(t, db, "erin")
	yes := true
	if _, err := db.UpdateUser("dave", Settings{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSignInOff("erin", true, at); err != nil {
		t.Fatal(err)
	}
	put(t, db, s.ID, notifying("alice", false), toGroup(EveryoneID, Rights{}))
	want := []string{"bob added by alice on report", "carol added by alice on report", "root added by alice on report"}
	if got := noticeLines(t, db); !slices.Equal(got, want) {
		t.Fatalf("notices = %v, want %v", got, want)
	}
}

func TestAGrantOnOneShareGivesNothingOnAnother(t *testing.T) {
	db, a := sharingServer(t)
	b := mustShare(t, db, CreateOptions{Name: "other", Owner: "alice"})
	g := mustGroup(t, db, "Design", "alice", "carol")
	put(t, db, a.ID, by("alice"), person("bob", Rights{Add: true, Share: true}), toGroup(g.ID, Rights{Edit: true}))
	if !accessOf(t, db, a.ID, "carol").Rights.Edit {
		t.Fatal("carol holds no Edit through the group on the granted share")
	}
	for _, name := range []string{"bob", "carol"} {
		if got := accessOf(t, db, b.ID, name); got != (Access{}) {
			t.Fatalf("%s on the other share = %+v, want nothing", name, got)
		}
	}
	if _, _, _, err := db.PutGrants(b.ID, []GrantInput{person("carol", Rights{})}, by("bob")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob granting on the other share: %v, want ErrNotFound", err)
	}
}

// A suspended member's grant cookies stop through the session check, so
// the group's shares keep their generation and every other viewer's cookie.
func TestSuspendingAGroupMemberLeavesTheGroupsSharesGeneration(t *testing.T) {
	db, s := sharingServer(t)
	g := mustGroup(t, db, "Design", "alice", "carol")
	put(t, db, s.ID, by("alice"), toGroup(g.ID, Rights{}))
	if n := grantCount(t, db, s.ID); n != 1 {
		t.Fatalf("%d grants, want the group's", n)
	}
	before := grantGen(t, db, s.ID)
	yes := true
	if _, err := db.UpdateUser("carol", Settings{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}
	if got := grantGen(t, db, s.ID); got != before {
		t.Fatalf("grant_gen = %d, want %d", got, before)
	}
}

func TestTheOwnerReputtingAGrantKeepsWhoAddedIt(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", Rights{Add: true, Share: true}))
	put(t, db, s.ID, by("bob"), person("carol", Rights{Add: true}))
	res := put(t, db, s.ID, by("alice"), person("carol", Rights{Edit: true}))
	if got, want := outcomes(res), []string{"carol updated"}; !slices.Equal(got, want) {
		t.Fatalf("results = %v, want %v", got, want)
	}
	gs, err := db.Grants(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range gs {
		if g.Name == "carol" && (g.GrantedBy != "bob" || g.Rights != (Rights{Add: true, Edit: true})) {
			t.Fatalf("carol's grant = %+v, want bob's with Edit", g)
		}
	}
}

func TestUnderNobodyTheOwnerFindsNobodyToGrant(t *testing.T) {
	db, s := sharingServer(t)
	g := mustGroup(t, db, "Design", "alice", "bob")
	if err := db.SetWhoSeesWhom(WhoNobody, at); err != nil {
		t.Fatal(err)
	}
	res := put(t, db, s.ID, by("alice"), person("bob", Rights{}), person("root", Rights{}), toGroup(EveryoneID, Rights{}), toGroup(g.ID, Rights{}))
	want := []string{"bob not-found", "root not-found", EveryoneID + " not-found", g.ID + " not-found"}
	if got := outcomes(res); !slices.Equal(got, want) {
		t.Fatalf("results = %v, want %v", got, want)
	}
	if n := grantCount(t, db, s.ID); n != 0 {
		t.Fatalf("%d grants stored under Nobody", n)
	}
}
