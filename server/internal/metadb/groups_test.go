package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// teamsServer is root (admin), alice, bob and carol, all in Everyone, with
// who sees whom stored as everyone when everyone is true and as group
// otherwise, written straight to the setting so the journal holds no row.
func teamsServer(t *testing.T, everyone bool) *DB {
	t.Helper()
	db := openTest(t)
	if _, _, err := db.CreateUser("root", "pw-root", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	seedUsers(t, db, "alice", "bob", "carol")
	mode := WhoGroup
	if everyone {
		mode = WhoEveryone
	}
	if err := db.SetSetting(whoSeesWhomSetting, string(mode)); err != nil {
		t.Fatal(err)
	}
	return db
}

func mustGroup(t *testing.T, db *DB, name string, members ...string) Group {
	t.Helper()
	g, err := db.CreateGroup(name, "root", at)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range members {
		if err := db.AddGroupMember(g.ID, m, "root", at); err != nil {
			t.Fatal(err)
		}
	}
	return g
}

// grantToGroup stores a group grant made by the share's owner the way a
// granting transaction leaves it, without the journal rows.
func grantToGroup(t *testing.T, db *DB, shareID, groupID string) {
	t.Helper()
	execRaw(t, db, `INSERT INTO share_group_grants(share_id, group_id, can_add, can_edit, can_share, granted_by, granted_at)
		VALUES(?1, ?2, 0, 0, 0, (SELECT owner FROM shares WHERE id = ?1), 1)`, shareID, groupID)
}

func grantGen(t *testing.T, db *DB, shareID string) int {
	t.Helper()
	return countRows(t, db, `SELECT coalesce(grant_gen, 0) FROM shares WHERE id = ?`, shareID)
}

// journal is every grant_changes row after seq, as "grantee share kind".
func journal(t *testing.T, db *DB, after int) []string {
	t.Helper()
	rows, err := db.w.Query(`SELECT grantee, share_id, kind FROM grant_changes WHERE seq > ? ORDER BY seq`, after)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var g, s, k string
		if err := rows.Scan(&g, &s, &k); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%s %s %s", g, s, k))
	}
	return out
}

func journalHead(t *testing.T, db *DB) int {
	t.Helper()
	return countRows(t, db, `SELECT coalesce(max(seq), 0) FROM grant_changes`)
}

func groupIDs(gs []Group) []string {
	out := make([]string, len(gs))
	for i, g := range gs {
		out[i] = g.ID
	}
	return out
}

func memberNames(t *testing.T, db *DB, id string) []string {
	t.Helper()
	ps, err := db.GroupMembers(id)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.Username
	}
	return out
}

func TestGroupNamesAreUniqueIgnoringCase(t *testing.T) {
	db := teamsServer(t, true)
	g, err := db.CreateGroup("  Design ", "root", at)
	if err != nil {
		t.Fatal(err)
	}
	if g.Name != "Design" || g.Builtin != "" || !g.Enabled || g.CreatedBy != "root" || !g.CreatedAt.Equal(at) || g.Members != 0 {
		t.Fatalf("created %+v", g)
	}
	for _, name := range []string{"design", "DESIGN ", "everyone", "EveryOne"} {
		if _, err := db.CreateGroup(name, "root", at); !errors.Is(err, ErrGroupExists) {
			t.Fatalf("CreateGroup(%q) = %v, want ErrGroupExists", name, err)
		}
	}
	for _, name := range []string{"", "   ", strings.Repeat("é", 65)} {
		if _, err := db.CreateGroup(name, "root", at); !errors.Is(err, ErrBadName) {
			t.Fatalf("CreateGroup(%q) = %v, want ErrBadName", name, err)
		}
	}
	if _, err := db.CreateGroup(strings.Repeat("é", 64), "root", at); err != nil {
		t.Fatalf("a 64-character name: %v", err)
	}
	other := mustGroup(t, db, "Sales")
	if err := db.RenameGroup(other.ID, "dEsIgN"); !errors.Is(err, ErrGroupExists) {
		t.Fatalf("renaming onto another group's name = %v, want ErrGroupExists", err)
	}
	if err := db.RenameGroup(g.ID, "DESIGN"); err != nil {
		t.Fatalf("renaming a group to its own name in other case: %v", err)
	}
	if err := db.RenameGroup(g.ID, " "); !errors.Is(err, ErrBadName) {
		t.Fatalf("renaming to blank = %v, want ErrBadName", err)
	}
	if err := db.RenameGroup("nope", "Other"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("renaming an unknown group = %v, want ErrNotFound", err)
	}
	got, err := db.Group(g.ID)
	if err != nil || got.Name != "DESIGN" {
		t.Fatalf("Group = %+v, %v", got, err)
	}
	if _, err := db.Group("nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Group(unknown) = %v, want ErrNotFound", err)
	}
}

func TestGroupsListEveryoneFirstThenByName(t *testing.T) {
	db := teamsServer(t, true)
	b := mustGroup(t, db, "beta", "alice")
	a := mustGroup(t, db, "Alpha", "alice", "bob")
	gs, err := db.Groups()
	if err != nil {
		t.Fatal(err)
	}
	if got := groupIDs(gs); !slices.Equal(got, []string{EveryoneID, a.ID, b.ID}) {
		t.Fatalf("Groups = %v", got)
	}
	if gs[0].Name != "Everyone" || gs[0].Builtin != "everyone" || gs[0].Members != 4 || gs[1].Members != 2 || gs[2].Members != 1 {
		t.Fatalf("Groups = %+v", gs)
	}
	mine, err := db.GroupsOf("bob")
	if err != nil {
		t.Fatal(err)
	}
	if got := groupIDs(mine); !slices.Equal(got, []string{EveryoneID, a.ID}) {
		t.Fatalf("GroupsOf(bob) = %v", got)
	}
}

func TestEveryoneCannotBeRenamedOrDeleted(t *testing.T) {
	db := teamsServer(t, true)
	if err := db.RenameGroup(EveryoneID, "All"); !errors.Is(err, ErrBuiltinGroup) {
		t.Fatalf("rename = %v, want ErrBuiltinGroup", err)
	}
	if err := db.DeleteGroup(EveryoneID, "root", at); !errors.Is(err, ErrBuiltinGroup) {
		t.Fatalf("delete = %v, want ErrBuiltinGroup", err)
	}
	g, err := db.Group(EveryoneID)
	if err != nil || g.Name != "Everyone" || g.Members != 4 {
		t.Fatalf("Everyone = %+v, %v", g, err)
	}
	if err := db.DeleteGroup("nope", "root", at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleting an unknown group = %v, want ErrNotFound", err)
	}
}

func TestEveryGroupIsEnabled(t *testing.T) {
	db := teamsServer(t, true)
	g := mustGroup(t, db, "Design", "alice")
	if _, err := db.w.Exec(`UPDATE groups SET enabled = 0 WHERE id = ?`, g.ID); err == nil {
		t.Fatal("a raw update turned an admin-made group off")
	}
	for _, id := range []string{EveryoneID, g.ID} {
		if got, err := db.Group(id); err != nil || !got.Enabled {
			t.Fatalf("group %s = %+v, %v", id, got, err)
		}
	}
}

func TestNewAccountsJoinTheDefaultGroups(t *testing.T) {
	db := teamsServer(t, true)
	ids, err := db.DefaultGroups()
	if err != nil || len(ids) != 0 {
		t.Fatalf("DefaultGroups with none set = %v, %v", ids, err)
	}
	mustUser(t, db, "dave")
	if got, err := db.GroupsOf("dave"); err != nil || !slices.Equal(groupIDs(got), []string{EveryoneID}) {
		t.Fatalf("dave's groups = %v, %v", groupIDs(got), err)
	}
	g1 := mustGroup(t, db, "g1")
	if err := db.SetDefaultGroups([]string{g1.ID}); err != nil {
		t.Fatal(err)
	}
	if ids, err := db.DefaultGroups(); err != nil || !slices.Equal(ids, []string{g1.ID}) {
		t.Fatalf("DefaultGroups = %v, %v", ids, err)
	}
	mustUser(t, db, "erin")
	if got, err := db.GroupsOf("erin"); err != nil || !slices.Equal(groupIDs(got), []string{EveryoneID, g1.ID}) {
		t.Fatalf("erin's groups = %v, %v", groupIDs(got), err)
	}
	if err := db.SetDefaultGroups([]string{g1.ID, "nope"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown default group = %v, want ErrNotFound", err)
	}
	if ids, err := db.DefaultGroups(); err != nil || !slices.Equal(ids, []string{g1.ID}) {
		t.Fatalf("a refused SetDefaultGroups changed them: %v, %v", ids, err)
	}
	if err := db.SetDefaultGroups(nil); err != nil {
		t.Fatal(err)
	}
	mustUser(t, db, "fred")
	if got, err := db.GroupsOf("fred"); err != nil || !slices.Equal(groupIDs(got), []string{EveryoneID}) {
		t.Fatalf("fred joined %v with no default groups, %v", groupIDs(got), err)
	}
}

func TestAProviderAccountJoinsTheProvidersGroups(t *testing.T) {
	db := teamsServer(t, true)
	p := newProvider(t, db)
	readyProvider(t, db, p.ID)
	if got, err := db.LoginProvider(p.ID); err != nil || len(got.DefaultGroups) != 0 {
		t.Fatalf("a provider with no default groups set = %v, %v", got.DefaultGroups, err)
	}
	g1 := mustGroup(t, db, "g1")
	if err := db.SetProviderDefaultGroups(p.ID, []string{"nope"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown group = %v, want ErrNotFound", err)
	}
	if err := db.SetProviderDefaultGroups("nope", []string{g1.ID}); !errors.Is(err, ErrNoSuchProvider) {
		t.Fatalf("an unknown provider = %v, want ErrNoSuchProvider", err)
	}
	if err := db.SetProviderDefaultGroups(p.ID, []string{g1.ID, EveryoneID}); err != nil {
		t.Fatal(err)
	}
	if got, err := db.LoginProvider(p.ID); err != nil || !slices.Equal(got.DefaultGroups, []string{g1.ID, EveryoneID}) {
		t.Fatalf("DefaultGroups = %v, %v", got.DefaultGroups, err)
	}
	s := mustShare(t, db, CreateOptions{Name: "plans", Owner: "alice"})
	grantToGroup(t, db, s.ID, g1.ID)
	head := journalHead(t, db)
	u, _, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID, Identity: Identity{Subject: "U1", DisplayName: "Anna"}}, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	got, err := db.GroupsOf(u.Username)
	if err != nil || !slices.Equal(groupIDs(got), []string{EveryoneID, g1.ID}) {
		t.Fatalf("%s joined %v, %v", u.Username, groupIDs(got), err)
	}
	if got := journal(t, db, head); len(got) != 0 {
		t.Fatalf("creating the account wrote %q to the grantee journal", got)
	}
	if rows, _ := sharedWith(t, db, SharedQuery{Grantee: u.Username}); !slices.Equal(sharedIDs(rows), []string{s.ID}) {
		t.Fatalf("the new account's Shared with me = %v, want the group's share", sharedIDs(rows))
	}
}

func TestNewAccountsJoinTheirGroupsWhateverTheMode(t *testing.T) {
	db := teamsServer(t, true)
	g1 := mustGroup(t, db, "g1")
	p := newProvider(t, db)
	defaults := []string{g1.ID, EveryoneID}
	if err := db.SetDefaultGroups(defaults); err != nil {
		t.Fatal(err)
	}
	if err := db.SetProviderDefaultGroups(p.ID, defaults); err != nil {
		t.Fatal(err)
	}
	if err := db.SetWhoSeesWhom(WhoNobody, at); err != nil {
		t.Fatal(err)
	}
	if err := db.PauseSharing(at); err != nil {
		t.Fatal(err)
	}
	readyProvider(t, db, p.ID)
	mustUser(t, db, "dave")
	u, _, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID, Identity: Identity{Subject: "U1", DisplayName: "Anna"}}, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"dave", u.Username} {
		if got, err := db.GroupsOf(name); err != nil || !slices.Equal(groupIDs(got), []string{EveryoneID, g1.ID}) {
			t.Fatalf("%s joined %v under Nobody while paused, %v", name, groupIDs(got), err)
		}
	}
}

func TestSettingAnAccountsGroupsWakesSubscribers(t *testing.T) {
	db := teamsServer(t, true)
	g := mustGroup(t, db, "Design")
	wake, cancel := db.Subscribe()
	defer cancel()
	only := []string{g.ID}
	if _, err := db.UpdateUser("bob", Settings{Groups: &only}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-wake:
	default:
		t.Fatal("setting an account's groups woke no subscriber")
	}
}

func TestDeletingAGroupTakesItOutOfTheDefaults(t *testing.T) {
	db := teamsServer(t, true)
	g := mustGroup(t, db, "Design")
	keep := mustGroup(t, db, "Sales")
	p := newProvider(t, db)
	if err := db.SetDefaultGroups([]string{g.ID, keep.ID}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetProviderDefaultGroups(p.ID, []string{EveryoneID, g.ID}); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteGroup(g.ID, "root", at); err != nil {
		t.Fatal(err)
	}
	if ids, err := db.DefaultGroups(); err != nil || !slices.Equal(ids, []string{keep.ID}) {
		t.Fatalf("DefaultGroups = %v, %v", ids, err)
	}
	if got, err := db.LoginProvider(p.ID); err != nil || !slices.Equal(got.DefaultGroups, []string{EveryoneID}) {
		t.Fatalf("the login's default groups = %v, %v", got.DefaultGroups, err)
	}
	if err := db.DeleteGroup(keep.ID, "root", at); err != nil {
		t.Fatal(err)
	}
	if ids, err := db.DefaultGroups(); err != nil || len(ids) != 0 {
		t.Fatalf("DefaultGroups after deleting the last = %v, %v", ids, err)
	}
}

func TestJoiningAGroupShowsItsSharesToAnExistingCursor(t *testing.T) {
	db := teamsServer(t, true)
	g := mustGroup(t, db, "Design", "alice")
	s := mustShare(t, db, CreateOptions{Name: "plans", Owner: "alice"})
	own := mustShare(t, db, CreateOptions{Name: "mine", Owner: "bob"})
	grantToGroup(t, db, s.ID, g.ID)
	grantToGroup(t, db, own.ID, g.ID)
	cursor := journalHead(t, db)
	if err := db.AddGroupMember(g.ID, "bob", "root", at); err != nil {
		t.Fatal(err)
	}
	if got := journal(t, db, cursor); !slices.Equal(got, []string{"bob " + s.ID + " grant"}) {
		t.Fatalf("journal after the join = %q", got)
	}
	cursor = journalHead(t, db)
	if err := db.AddGroupMember(g.ID, "bob", "root", at); err != nil {
		t.Fatal(err)
	}
	if got := journal(t, db, cursor); len(got) != 0 {
		t.Fatalf("joining again wrote %q", got)
	}
	if err := db.AddGroupMember(g.ID, "nobody", "root", at); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("adding an unknown account = %v, want ErrUserNotFound", err)
	}
	if err := db.AddGroupMember("nope", "bob", "root", at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("adding to an unknown group = %v, want ErrNotFound", err)
	}
}

func TestAnAccountBeingCreatedIsToldNothingAndItsFirstWalkListsEveryShare(t *testing.T) {
	db := teamsServer(t, true)
	design := mustGroup(t, db, "Design", "alice")
	toAll := mustShare(t, db, CreateOptions{Name: "handbook", Owner: "alice"})
	toDesign := mustShare(t, db, CreateOptions{Name: "plans", Owner: "alice"})
	put(t, db, toAll.ID, by("alice"), toGroup(EveryoneID, Rights{}))
	put(t, db, toDesign.ID, by("alice"), toGroup(design.ID, Rights{Add: true}))
	if err := db.SetDefaultGroups([]string{design.ID}); err != nil {
		t.Fatal(err)
	}
	head := journalHead(t, db)
	mustUser(t, db, "dave")
	if got := journal(t, db, head); len(got) != 0 {
		t.Fatalf("creating an account wrote %q to the grantee journal", got)
	}
	if got := memberNames(t, db, design.ID); !slices.Equal(got, []string{"alice", "dave"}) {
		t.Fatalf("Design = %v", got)
	}
	// A client's first read has no cursor: it is told to walk, and the walk
	// lists what Everyone and the default group give the account.
	first := grantSince(t, db, "", "dave")
	if !first.Reset || len(first.Changes) != 0 || first.Next != fmt.Sprint(head) {
		t.Fatalf("the first read = %+v, want a reset continuing from %d", first, head)
	}
	rows, _ := sharedWith(t, db, SharedQuery{Grantee: "dave"})
	got := sharedIDs(rows)
	slices.Sort(got)
	want := []string{toAll.ID, toDesign.ID}
	slices.Sort(want)
	if !slices.Equal(got, want) || sharedCount(t, db, "dave") != 2 {
		t.Fatalf("the first walk lists %v, want %v", got, want)
	}
	if a := accessOf(t, db, toDesign.ID, "dave"); a != (Access{View: true, Rights: Rights{Add: true}}) {
		t.Fatalf("dave on the default group's share = %+v", a)
	}
	// From the cursor the walk continues from, every later change arrives.
	if _, err := db.UpdateShare(toAll.ID, UpdateOptions{SetName: true, Name: "handbook 2"}); err != nil {
		t.Fatal(err)
	}
	if got := feedLines(grantSince(t, db, first.Next, "dave")); !slices.Equal(got, []string{toAll.ID}) {
		t.Fatalf("the feed after the walk = %v", got)
	}
	// An existing account that joins a group is still told its shares.
	ops := mustGroup(t, db, "Ops", "alice")
	toOps := mustShare(t, db, CreateOptions{Name: "runbook", Owner: "alice"})
	put(t, db, toOps.ID, by("alice"), toGroup(ops.ID, Rights{}))
	head = journalHead(t, db)
	if err := db.AddGroupMember(ops.ID, "dave", "root", at); err != nil {
		t.Fatal(err)
	}
	if got := journal(t, db, head); !slices.Equal(got, []string{"dave " + toOps.ID + " grant"}) {
		t.Fatalf("journal after an existing account joined = %q", got)
	}
}

func TestLeavingAGroupResetsTheMemberAndMovesNoGeneration(t *testing.T) {
	db := teamsServer(t, true)
	g := mustGroup(t, db, "Design", "alice", "bob")
	quiet := mustGroup(t, db, "Quiet", "alice", "bob")
	s := mustShare(t, db, CreateOptions{Name: "plans", Owner: "alice"})
	other := mustShare(t, db, CreateOptions{Name: "other", Owner: "alice"})
	grantToGroup(t, db, s.ID, g.ID)
	head := journalHead(t, db)
	if err := db.RemoveGroupMember(quiet.ID, "bob", at); err != nil {
		t.Fatal(err)
	}
	if grantGen(t, db, s.ID) != 0 || len(journal(t, db, head)) != 0 {
		t.Fatal("leaving a group that holds no grant bumped or journaled")
	}
	if err := db.RemoveGroupMember(g.ID, "bob", at); err != nil {
		t.Fatal(err)
	}
	if got := memberNames(t, db, g.ID); !slices.Equal(got, []string{"alice"}) {
		t.Fatalf("members = %v", got)
	}
	if grantGen(t, db, s.ID) != 0 || grantGen(t, db, other.ID) != 0 {
		t.Fatalf("grant_gen = %d and %d, want 0 and 0", grantGen(t, db, s.ID), grantGen(t, db, other.ID))
	}
	if got := journal(t, db, head); !slices.Equal(got, []string{"bob  reset"}) {
		t.Fatalf("journal = %q", got)
	}
	if err := db.RemoveGroupMember(g.ID, "bob", at); err != nil {
		t.Fatalf("removing a non-member: %v", err)
	}
	if grantGen(t, db, s.ID) != 0 {
		t.Fatal("removing a non-member bumped")
	}
}

func TestDeletingAGroupResetsItsMembersAndMovesNoGeneration(t *testing.T) {
	db := teamsServer(t, true)
	g := mustGroup(t, db, "Design", "alice", "bob")
	s := mustShare(t, db, CreateOptions{Name: "plans", Owner: "alice"})
	grantToGroup(t, db, s.ID, g.ID)
	head := journalHead(t, db)
	if err := db.DeleteGroup(g.ID, "root", at); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Group(g.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Group after delete = %v", err)
	}
	if n := countRows(t, db, `SELECT count(*) FROM group_members WHERE group_id = ?`, g.ID) +
		countRows(t, db, `SELECT count(*) FROM share_group_grants WHERE group_id = ?`, g.ID); n != 0 {
		t.Fatalf("%d rows of the deleted group remain", n)
	}
	if n := grantGen(t, db, s.ID); n != 0 {
		t.Fatalf("grant_gen = %d, want 0", n)
	}
	if got := journal(t, db, head); !slices.Equal(got, []string{"alice  reset", "bob  reset"}) {
		t.Fatalf("journal = %q", got)
	}
}

func TestSetGroupMembersReplacesTheSet(t *testing.T) {
	db := teamsServer(t, true)
	g := mustGroup(t, db, "Design", "alice", "bob")
	s := mustShare(t, db, CreateOptions{Name: "plans", Owner: "root"})
	grantToGroup(t, db, s.ID, g.ID)
	head := journalHead(t, db)
	if _, _, err := db.SetGroupMembers(g.ID, []string{"bob", "nobody"}, "root", at); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("an unknown account = %v, want ErrUserNotFound", err)
	}
	if got := memberNames(t, db, g.ID); !slices.Equal(got, []string{"alice", "bob"}) || grantGen(t, db, s.ID) != 0 {
		t.Fatalf("a refused call changed the members to %v", got)
	}
	added, removed, err := db.SetGroupMembers(g.ID, []string{"carol", "bob", "carol"}, "root", at)
	if err != nil {
		t.Fatal(err)
	}
	if added != 1 || removed != 1 {
		t.Fatalf("added %d removed %d, want 1 and 1", added, removed)
	}
	if got := memberNames(t, db, g.ID); !slices.Equal(got, []string{"bob", "carol"}) {
		t.Fatalf("members = %v", got)
	}
	if n := grantGen(t, db, s.ID); n != 0 {
		t.Fatalf("grant_gen = %d, want 0", n)
	}
	got := journal(t, db, head)
	slices.Sort(got)
	if want := []string{"alice  reset", "carol " + s.ID + " grant"}; !slices.Equal(got, want) {
		t.Fatalf("journal = %q, want %q", got, want)
	}
	if _, _, err := db.SetGroupMembers("nope", nil, "root", at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown group = %v, want ErrNotFound", err)
	}
}

func TestAnAccountsGroupsAreSetExactly(t *testing.T) {
	db := teamsServer(t, true)
	g := mustGroup(t, db, "Design", "alice", "bob")
	sales := mustGroup(t, db, "Sales")
	s := mustShare(t, db, CreateOptions{Name: "plans", Owner: "root"})
	grantToGroup(t, db, s.ID, g.ID)
	head := journalHead(t, db)
	only := []string{sales.ID}
	if _, err := db.UpdateUser("bob", Settings{Groups: &only}); err != nil {
		t.Fatal(err)
	}
	if got, err := db.GroupsOf("bob"); err != nil || !slices.Equal(groupIDs(got), []string{EveryoneID, sales.ID}) {
		t.Fatalf("bob's groups = %v, %v", groupIDs(got), err)
	}
	if grantGen(t, db, s.ID) != 0 {
		t.Fatal("leaving Design moved the share's generation")
	}
	if got := journal(t, db, head); !slices.Equal(got, []string{"bob  reset"}) {
		t.Fatalf("journal = %q", got)
	}
	bad, yes := []string{g.ID, "nope"}, true
	if _, err := db.UpdateUser("bob", Settings{Groups: &bad, NoEmbed: &yes}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown group = %v, want ErrNotFound", err)
	}
	if u, err := db.User("bob"); err != nil || u.NoEmbed {
		t.Fatalf("a refused edit wrote the rest: %+v, %v", u, err)
	}
	none := []string{}
	if _, err := db.UpdateUser("bob", Settings{Groups: &none}); err != nil {
		t.Fatal(err)
	}
	if got, err := db.GroupsOf("bob"); err != nil || !slices.Equal(groupIDs(got), []string{EveryoneID}) {
		t.Fatalf("bob's groups = %v, %v; Everyone stays", groupIDs(got), err)
	}
}

func TestGrantChangesCoalesceTheNewestRow(t *testing.T) {
	db := teamsServer(t, true)
	head := journalHead(t, db)
	for _, r := range [][3]string{{"bob", "s1", "grant"}, {"bob", "s1", "grant"}, {"bob", "s1", "remove"}, {"carol", "s1", "remove"}, {"bob", "s1", "remove"}} {
		if err := db.write(func(tx *sql.Tx) error { return recordGrantChange(tx, r[0], r[1], r[2], false, at) }); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"bob s1 grant", "bob s1 remove", "carol s1 remove", "bob s1 remove"}
	if got := journal(t, db, head); !slices.Equal(got, want) {
		t.Fatalf("journal = %q, want %q", got, want)
	}
}

func TestDeletingAnAccountRemovesItsGrantsAndMovesNoGeneration(t *testing.T) {
	db := teamsServer(t, true)
	g := mustGroup(t, db, "Design", "bob")
	viaGroup := mustShare(t, db, CreateOptions{Name: "group", Owner: "alice"})
	viaUser := mustShare(t, db, CreateOptions{Name: "user", Owner: "alice"})
	other := mustShare(t, db, CreateOptions{Name: "other", Owner: "alice"})
	grantToGroup(t, db, viaGroup.ID, g.ID)
	execRaw(t, db, `INSERT INTO share_user_grants(share_id, username, can_add, can_edit, can_share, granted_by, granted_at)
		VALUES(?, 'bob', 0, 0, 0, 'alice', 1)`, viaUser.ID)
	if err := db.DeleteUser("bob"); err != nil {
		t.Fatal(err)
	}
	if a, b, c := grantGen(t, db, viaGroup.ID), grantGen(t, db, viaUser.ID), grantGen(t, db, other.ID); a != 0 || b != 0 || c != 0 {
		t.Fatalf("grant_gen = %d %d %d, want 0 0 0", a, b, c)
	}
	if n := countRows(t, db, `SELECT count(*) FROM group_members WHERE username = 'bob'`) +
		countRows(t, db, `SELECT count(*) FROM share_user_grants WHERE username = 'bob'`); n != 0 {
		t.Fatalf("%d rows of the deleted account remain", n)
	}
}

// A page of a group's members follows the cursor by username, and every
// account's group ids come back sorted.
func TestGroupMembersPageAndMembershipsByAccount(t *testing.T) {
	db := teamsServer(t, true)
	g := mustGroup(t, db, "Design", "carol", "alice", "bob")
	_, page, err := db.GroupMembersPage(g.ID, "", 2)
	if err != nil || len(page) != 2 || page[0].Username != "alice" || page[1].Username != "bob" {
		t.Fatalf("the first page = %v, %v", page, err)
	}
	_, page, err = db.GroupMembersPage(g.ID, "bob", 2)
	if err != nil || len(page) != 1 || page[0].Username != "carol" {
		t.Fatalf("the page after bob = %v, %v", page, err)
	}
	if _, _, err := db.GroupMembersPage("nope", "", 2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown group's page = %v, want ErrNotFound", err)
	}
	by, err := db.GroupIDsByAccount()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{EveryoneID, g.ID}
	slices.Sort(want)
	if !slices.Equal(by["alice"], want) {
		t.Fatalf("alice's groups = %v, want %v (Everyone and Design, sorted)", by["alice"], want)
	}
}

// An edit's memberships record who added them.
func TestSettingsGroupsRecordWhoAdded(t *testing.T) {
	db := teamsServer(t, true)
	g := mustGroup(t, db, "Ops")
	ids := []string{g.ID}
	if _, err := db.UpdateUser("alice", Settings{Groups: &ids, GroupsBy: "root"}); err != nil {
		t.Fatal(err)
	}
	var by string
	if err := db.w.QueryRow(`SELECT added_by FROM group_members WHERE group_id = ? AND username = 'alice'`, g.ID).Scan(&by); err != nil || by != "root" {
		t.Fatalf("added_by = %q, %v; want root", by, err)
	}
}

// Suspending an owner writes a reset row for everyone their shares are
// shared with, and deleting an account retags its feed: both wake the
// watchers at once.
func TestASuspensionAndADeletionWakeSubscribers(t *testing.T) {
	db, s := sharingServer(t)
	put(t, db, s.ID, by("alice"), person("bob", Rights{}))
	wake, cancel := db.Subscribe()
	defer cancel()
	drain := func() {
		select {
		case <-wake:
		default:
		}
	}
	drain()
	head := grantHead(t, db)
	off := true
	if _, err := db.UpdateUser("alice", Settings{Disabled: &off}); err != nil {
		t.Fatal(err)
	}
	if grantHead(t, db) == head {
		t.Fatal("suspending alice wrote no reset row")
	}
	select {
	case <-wake:
	default:
		t.Fatal("suspending an owner woke no subscriber")
	}
	if err := db.DeleteUser("bob"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-wake:
	default:
		t.Fatal("deleting an account woke no subscriber")
	}
}

// grantHead is the grantee journal's cursor.
func grantHead(t *testing.T, db *DB) string {
	t.Helper()
	c, err := db.GrantCursor()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Deleting a group records, on every share it was granted, that the group
// was removed, by whom.
func TestDeletingAGroupIsInEachSharesHistory(t *testing.T) {
	db, s := sharingServer(t)
	other := mustShare(t, db, CreateOptions{Name: "plans", Owner: "alice"})
	design := mustGroup(t, db, "Design", "alice", "carol")
	put(t, db, s.ID, by("alice"), toGroup(design.ID, Rights{}))
	put(t, db, other.ID, by("alice"), toGroup(design.ID, Rights{Edit: true}))
	if err := db.DeleteGroup(design.ID, "root", at); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{s.ID, other.ID} {
		got := eventLines(t, db, id)
		if len(got) != 2 || got[1] != "root remove Design" {
			t.Fatalf("history of %s = %v, want the grant then root removing Design", id, got)
		}
	}
}

// A deleted account leaves no standing behind: the grants it added are its
// shares' owners' from then on and the members it added name nobody, so an
// account later made under the same name inherits none of them.
func TestADeletedAccountLeavesNoStanding(t *testing.T) {
	db, s := sharingServer(t)
	design := mustGroup(t, db, "Design", "alice", "bob")
	put(t, db, s.ID, by("alice"), person("bob", Rights{Share: true}))
	put(t, db, s.ID, by("bob"), person("carol", Rights{}), toGroup(design.ID, Rights{}))
	if err := db.AddGroupMember(design.ID, "carol", "bob", at); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteUser("bob"); err != nil {
		t.Fatal(err)
	}
	gs, err := db.Grants(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, g := range gs {
		name := g.Name
		if g.Kind == GrantGroup {
			name = g.DisplayName
		}
		lines = append(lines, name+" by "+g.GrantedBy)
	}
	slices.Sort(lines)
	if want := []string{"Design by alice", "carol by alice"}; !slices.Equal(lines, want) {
		t.Fatalf("grants after bob's deletion = %v, want %v", lines, want)
	}
	if n := countRows(t, db, `SELECT count(*) FROM group_members WHERE added_by = 'bob'`); n != 0 {
		t.Fatalf("%d members are still recorded as added by bob", n)
	}
}

// A group's name holds no control or format character (Unicode Cc, Cf): a
// zero-width space or a direction override would make two names look alike.
func TestAGroupNameRefusesControlAndFormatCharacters(t *testing.T) {
	db := teamsServer(t, false)
	ops := mustGroup(t, db, "Ops")
	for _, name := range []string{"Ops\u200b", "Ops\x07", "De\u202esign", "Tab\tbed", "\ufeffOps"} {
		if _, err := db.CreateGroup(name, "root", at); !errors.Is(err, ErrBadName) {
			t.Errorf("CreateGroup(%q): err = %v, want ErrBadName", name, err)
		}
		if err := db.RenameGroup(ops.ID, name); !errors.Is(err, ErrBadName) {
			t.Errorf("RenameGroup(%q): err = %v, want ErrBadName", name, err)
		}
	}
	if _, err := db.CreateGroup("Café ops ✓", "root", at); err != nil {
		t.Fatalf("a name of letters, marks and symbols: %v", err)
	}
}

// A deleted account's uploads into other people's shares read as the
// owner's afterwards, and its pending rows as declared by nobody, so an
// account later made under its name takes up none of them; another
// account's marks stay.
func TestADeletedAccountLeavesNoUploadStanding(t *testing.T) {
	db, _ := sharingServer(t)
	seedUsers(t, db, "bobby")
	s := storedShare(t, db, "alice", "photos", 3, 4, 5)
	if err := db.commit(func(tx *sql.Tx) error {
		for _, row := range [][3]any{{"photos-a.bin", "11 bob", nil}, {"photos-b.bin", "12 bobby", nil}, {"photos-c.bin", nil, "bob"}} {
			if _, err := tx.Exec(`UPDATE files SET committed_by = ?, declared_by = ? WHERE share_id = ? AND path = ?`,
				row[1], row[2], s.ID, row[0]); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteUser("bob"); err != nil {
		t.Fatal(err)
	}
	want := map[string][2]sql.NullString{
		"photos-a.bin": {},
		"photos-b.bin": {{String: "12 bobby", Valid: true}, {}},
		"photos-c.bin": {},
	}
	for path, w := range want {
		var by, declared sql.NullString
		if err := db.read(func(tx *sql.Tx) error {
			return tx.QueryRow(`SELECT committed_by, declared_by FROM files WHERE share_id = ? AND path = ?`, s.ID, path).Scan(&by, &declared)
		}); err != nil {
			t.Fatal(err)
		}
		if by != w[0] || declared != w[1] {
			t.Errorf("%s: committed_by %v, declared_by %v, want %v", path, by, declared, w)
		}
	}
}
