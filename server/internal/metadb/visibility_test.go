package metadb

import (
	"errors"
	"slices"
	"testing"
)

func mustUserRow(t *testing.T, db *DB, name string) User {
	t.Helper()
	u, err := db.User(name)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func sees(t *testing.T, db *DB, viewer, other string) bool {
	t.Helper()
	ok, err := db.Sees(mustUserRow(t, db, viewer), other)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func personNames(ps []Person) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.Username
	}
	return out
}

func TestTwoAccountsSeeEachOtherThroughAnEnabledGroup(t *testing.T) {
	db := teamsServer(t, false)
	if sees(t, db, "alice", "bob") {
		t.Fatal("alice sees bob through a disabled Everyone")
	}
	g := mustGroup(t, db, "Design", "alice", "carol")
	if !sees(t, db, "alice", "carol") || !sees(t, db, "carol", "alice") {
		t.Fatal("alice and carol do not see each other through Design")
	}
	if sees(t, db, "alice", "bob") || sees(t, db, "bob", "carol") {
		t.Fatal("bob is seen without an enabled group in common")
	}
	for _, other := range []string{"alice", "bob", "carol"} {
		if !sees(t, db, "root", other) {
			t.Fatalf("the admin does not see %s", other)
		}
	}
	alice := mustUserRow(t, db, "alice")
	if ok, err := db.SeesGroup(alice, g.ID); err != nil || !ok {
		t.Fatalf("a member does not see her group: %v %v", ok, err)
	}
	if ok, err := db.SeesGroup(alice, EveryoneID); err != nil || ok {
		t.Fatalf("a member sees a disabled Everyone: %v %v", ok, err)
	}
	if ok, err := db.SeesGroup(mustUserRow(t, db, "bob"), g.ID); err != nil || ok {
		t.Fatalf("bob sees a group he is not in: %v %v", ok, err)
	}
	root := mustUserRow(t, db, "root")
	for _, id := range []string{g.ID, EveryoneID} {
		if ok, err := db.SeesGroup(root, id); err != nil || !ok {
			t.Fatalf("the admin does not see group %s: %v %v", id, ok, err)
		}
	}
	if ok, err := db.SeesGroup(root, "nope"); err != nil || ok {
		t.Fatalf("the admin sees an unknown group: %v %v", ok, err)
	}
	if err := db.SetEveryoneEnabled(true, at); err != nil {
		t.Fatal(err)
	}
	if !sees(t, db, "alice", "bob") {
		t.Fatal("alice does not see bob through an enabled Everyone")
	}
}

func TestAnUnseenPersonAndAnUnknownNameAnswerAlike(t *testing.T) {
	db := teamsServer(t, false)
	mustGroup(t, db, "Design", "alice", "carol")
	if err := db.BindIdentity(Identity{ProviderID: newProvider(t, db).ID, Subject: "U1", Username: "carol", DisplayName: "Carol Ann"}, false, loginNow); err != nil {
		t.Fatal(err)
	}
	alice := mustUserRow(t, db, "alice")
	p, err := db.VisiblePerson(alice, "carol")
	if err != nil || p != (Person{Username: "carol", DisplayName: "Carol Ann"}) {
		t.Fatalf("VisiblePerson(carol) = %+v, %v", p, err)
	}
	_, unseen := db.VisiblePerson(alice, "bob")
	_, unknown := db.VisiblePerson(alice, "nobody")
	for _, err := range []error{unseen, unknown} {
		if !errors.Is(err, ErrNotFound) || errors.Is(err, ErrUserNotFound) {
			t.Fatalf("VisiblePerson = %v, want ErrNotFound alone", err)
		}
	}
	if unseen.Error() != unknown.Error() {
		t.Fatalf("an unseen person answers %q and an unknown name %q", unseen, unknown)
	}
	yes := true
	if _, err := db.UpdateUser("carol", Settings{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.VisiblePerson(alice, "carol"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a suspended person = %v, want ErrNotFound", err)
	}
	if p, err := db.VisiblePerson(mustUserRow(t, db, "root"), "bob"); err != nil || p.Username != "bob" {
		t.Fatalf("the admin's VisiblePerson(bob) = %+v, %v", p, err)
	}
}

func TestPeopleSearchListsOnlyWhatTheViewerSees(t *testing.T) {
	db := teamsServer(t, false)
	design := mustGroup(t, db, "Design", "alice", "carol")
	mustGroup(t, db, "Sales", "bob")
	mustUser(t, db, "dave")
	if err := db.AddGroupMember(design.ID, "dave", "root", at); err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: newProvider(t, db).ID, Subject: "U1", Username: "carol", DisplayName: "Zoë Carter"}, false, loginNow); err != nil {
		t.Fatal(err)
	}
	yes := true
	if _, err := db.UpdateUser("dave", Settings{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}
	alice := mustUserRow(t, db, "alice")
	people, groups, err := db.People(alice, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	if got := personNames(people); !slices.Equal(got, []string{"carol"}) || people[0].DisplayName != "Zoë Carter" {
		t.Fatalf("alice's people = %+v", people)
	}
	if got := groupIDs(groups); !slices.Equal(got, []string{design.ID}) {
		t.Fatalf("alice's groups = %v", got)
	}
	for _, q := range []string{"CA", "zoË", "ZOË CAR"} {
		people, _, err := db.People(alice, q, 50)
		if err != nil || !slices.Equal(personNames(people), []string{"carol"}) {
			t.Fatalf("People(%q) = %v, %v", q, personNames(people), err)
		}
	}
	if people, groups, err := db.People(alice, "b", 50); err != nil || len(people) != 0 || len(groups) != 0 {
		t.Fatalf("People(b) = %v %v, %v", personNames(people), groupIDs(groups), err)
	}
	if _, groups, err := db.People(alice, "DES", 50); err != nil || !slices.Equal(groupIDs(groups), []string{design.ID}) {
		t.Fatalf("People(DES) groups = %v, %v", groupIDs(groups), err)
	}
	root := mustUserRow(t, db, "root")
	people, groups, err = db.People(root, "", 50)
	if err != nil {
		t.Fatal(err)
	}
	if got := personNames(people); !slices.Equal(got, []string{"alice", "bob", "carol"}) {
		t.Fatalf("the admin's people = %v", got)
	}
	if got := groupIDs(groups); len(got) != 3 || got[0] != EveryoneID {
		t.Fatalf("the admin's groups = %v", got)
	}
	people, groups, err = db.People(root, "", 1)
	if err != nil || len(people) != 1 || len(groups) != 1 {
		t.Fatalf("People limited to 1 = %v %v, %v", personNames(people), groupIDs(groups), err)
	}
}

func TestSeesAnyoneNeedsAnotherActiveAccountInView(t *testing.T) {
	db := teamsServer(t, false)
	check := func(name string, want bool) {
		t.Helper()
		ok, err := db.SeesAnyone(mustUserRow(t, db, name))
		if err != nil || ok != want {
			t.Fatalf("SeesAnyone(%s) = %v, %v; want %v", name, ok, err, want)
		}
	}
	check("alice", false)
	check("root", true)
	mustGroup(t, db, "Design", "alice", "bob")
	check("alice", true)
	yes := true
	if _, err := db.UpdateUser("bob", Settings{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}
	check("alice", false)

	solo := openTest(t)
	if _, err := solo.CreateUser("root", "pw-root", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := solo.TurnTeamsOn(true, nil, "root", at); err != nil {
		t.Fatal(err)
	}
	if ok, err := solo.SeesAnyone(mustUserRow(t, solo, "root")); err != nil || ok {
		t.Fatalf("an admin alone sees anyone: %v, %v", ok, err)
	}
}

func TestASimpleServerShowsNobody(t *testing.T) {
	db := teamsServer(t, true)
	g := mustGroup(t, db, "Design", "alice", "bob")
	if err := db.TurnTeamsOff(at); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"root", "alice"} {
		u := mustUserRow(t, db, name)
		if ok, err := db.Sees(u, "bob"); err != nil || ok {
			t.Fatalf("%s sees bob with Teams off: %v %v", name, ok, err)
		}
		if ok, err := db.SeesGroup(u, g.ID); err != nil || ok {
			t.Fatalf("%s sees a group with Teams off: %v %v", name, ok, err)
		}
		if _, err := db.VisiblePerson(u, "bob"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s's VisiblePerson with Teams off = %v", name, err)
		}
		if people, groups, err := db.People(u, "", 50); err != nil || len(people) != 0 || len(groups) != 0 {
			t.Fatalf("%s's People with Teams off = %v %v, %v", name, personNames(people), groupIDs(groups), err)
		}
		if ok, err := db.SeesAnyone(u); err != nil || ok {
			t.Fatalf("%s sees anyone with Teams off: %v %v", name, ok, err)
		}
	}
	mustUser(t, db, "dave")
	if got, err := db.GroupsOf("dave"); err != nil || len(got) != 0 {
		t.Fatalf("an account made with Teams off joined %v, %v", groupIDs(got), err)
	}
}

// SeenAmong answers, for every name it is asked, what seesTx and
// seesGroupTx answer for it alone.
func TestSeenAmongAgreesWithEachNameAlone(t *testing.T) {
	db := teamsServer(t, false)
	g := mustGroup(t, db, "Design", "alice", "carol")
	users := []string{"alice", "bob", "carol", "root", "nobody", "carol"}
	groups := []string{g.ID, EveryoneID, "nope"}
	for _, viewer := range []string{"alice", "bob", "root"} {
		v := mustUserRow(t, db, viewer)
		seenUsers, seenGroups, err := db.SeenAmong(v, users, groups)
		if err != nil {
			t.Fatal(err)
		}
		if len(seenUsers) != 5 || len(seenGroups) != 3 {
			t.Fatalf("%s: %d users and %d groups answered", viewer, len(seenUsers), len(seenGroups))
		}
		for _, u := range users {
			if want := sees(t, db, viewer, u); seenUsers[u] != want {
				t.Fatalf("%s sees %s = %v among others, %v alone", viewer, u, seenUsers[u], want)
			}
		}
		for _, id := range groups {
			want, err := db.SeesGroup(v, id)
			if err != nil {
				t.Fatal(err)
			}
			if seenGroups[id] != want {
				t.Fatalf("%s sees group %s = %v among others, %v alone", viewer, id, seenGroups[id], want)
			}
		}
	}
	if u, g, err := db.SeenAmong(mustUserRow(t, db, "alice"), nil, nil); err != nil || len(u) != 0 || len(g) != 0 {
		t.Fatalf("SeenAmong of nothing = %v %v %v", u, g, err)
	}
}
