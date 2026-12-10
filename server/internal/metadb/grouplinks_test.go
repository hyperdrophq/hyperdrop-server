package metadb

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// followed is teamsServer with a login and the group Design (alice and
// bob) following its user group T1/S1.
func followed(t *testing.T) (*DB, LoginProvider, Group) {
	t.Helper()
	db := teamsServer(t, true)
	p := newProvider(t, db)
	g := mustGroup(t, db, "Design", "alice", "bob")
	if err := db.FollowUserGroup(g.ID, p.ID, "T1/S1", "@design"); err != nil {
		t.Fatal(err)
	}
	return db, p, g
}

func mustGroupRow(t *testing.T, db *DB, id string) Group {
	t.Helper()
	g, err := db.Group(id)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestFollowingRecordsTheLink(t *testing.T) {
	db, p, g := followed(t)
	got := mustGroupRow(t, db, g.ID)
	if got.ProviderID != p.ID || got.ExternalID != "T1/S1" || got.ExternalLabel != "@design" || got.SyncedAt != nil ||
		got.SyncError != "" || got.Members != 2 {
		t.Fatalf("the followed group = %+v", got)
	}
	other := mustGroup(t, db, "Other")
	gs, err := db.FollowingGroups(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ids := groupIDs(gs); !slices.Equal(ids, []string{g.ID}) {
		t.Fatalf("FollowingGroups = %v, want only %s (not %s)", ids, g.ID, other.ID)
	}
	if gs, err := db.FollowingGroups("nope"); err != nil || len(gs) != 0 {
		t.Fatalf("FollowingGroups of an unknown login = %v, %v", gs, err)
	}
}

func TestSetGroupMembersAnswersTheDifference(t *testing.T) {
	db, p, g := followed(t)
	s := mustShare(t, db, CreateOptions{Name: "plans", Owner: "root"})
	grantToGroup(t, db, s.ID, g.ID)
	bobAdded := countRows(t, db, `SELECT added_at FROM group_members WHERE group_id = ? AND username = 'bob'`, g.ID)
	head := journalHead(t, db)
	later := at.Add(time.Hour)

	added, removed, err := db.SyncGroupMembers(g.ID, p.ID, "T1/S1", []string{"bob", "carol", "carol"}, later)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(added, []string{"carol"}) || !slices.Equal(removed, []string{"alice"}) {
		t.Fatalf("added %v removed %v, want carol and alice", added, removed)
	}
	if got := memberNames(t, db, g.ID); !slices.Equal(got, []string{"bob", "carol"}) {
		t.Fatalf("members = %v", got)
	}
	if n := countRows(t, db, `SELECT added_at FROM group_members WHERE group_id = ? AND username = 'bob'`, g.ID); n != bobAdded {
		t.Fatal("a member who stays was written again")
	}
	if n := countRows(t, db, `SELECT count(*) FROM group_members WHERE group_id = ? AND username = 'carol' AND added_by = ?`,
		g.ID, "provider:"+p.ID); n != 1 {
		t.Fatal("the sync's new member is not recorded as added by the login")
	}
	if a, err := db.AccessOf(s.ID, "alice"); err != nil || a.View {
		t.Fatalf("the member who left still reaches the group's share: %+v, %v", a, err)
	}
	if a, err := db.AccessOf(s.ID, "carol"); err != nil || !a.View {
		t.Fatalf("the new member does not reach the group's share: %+v, %v", a, err)
	}
	if n := grantGen(t, db, s.ID); n != 0 {
		t.Fatalf("grant_gen = %d, want 0", n)
	}
	got := journal(t, db, head)
	slices.Sort(got)
	if want := []string{"alice  reset", "carol " + s.ID + " grant"}; !slices.Equal(got, want) {
		t.Fatalf("journal = %q, want %q", got, want)
	}

	head = journalHead(t, db)
	added, removed, err = db.SyncGroupMembers(g.ID, p.ID, "T1/S1", []string{"carol", "bob"}, later.Add(time.Hour))
	if err != nil || len(added) != 0 || len(removed) != 0 {
		t.Fatalf("the same members again = %v, %v, %v; want nothing written", added, removed, err)
	}
	if grantGen(t, db, s.ID) != 0 || len(journal(t, db, head)) != 0 {
		t.Fatal("syncing the same members bumped or journaled")
	}
}

func TestOnlyTheLinkTheGroupFollowsSyncsIt(t *testing.T) {
	db, p, g := followed(t)
	plain := mustGroup(t, db, "Plain", "alice")
	for name, call := range map[string]func() error{
		"a group that follows nothing": func() error {
			_, _, err := db.SyncGroupMembers(plain.ID, p.ID, "T1/S1", []string{"bob"}, at)
			return err
		},
		"another user group": func() error {
			_, _, err := db.SyncGroupMembers(g.ID, p.ID, "T1/S2", []string{"carol"}, at)
			return err
		},
		"another login": func() error {
			_, _, err := db.SyncGroupMembers(g.ID, "other", "T1/S1", []string{"carol"}, at)
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrNotFollowing) {
			t.Fatalf("%s = %v, want ErrNotFollowing", name, err)
		}
	}
	if _, _, err := db.SyncGroupMembers("nope", p.ID, "T1/S1", nil, at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown group = %v, want ErrNotFound", err)
	}
	if _, _, err := db.SyncGroupMembers(g.ID, p.ID, "T1/S1", []string{"carol", "nobody"}, at); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("an unknown account = %v, want ErrUserNotFound", err)
	}
	if got := memberNames(t, db, g.ID); !slices.Equal(got, []string{"alice", "bob"}) {
		t.Fatalf("a refused sync changed the members to %v", got)
	}
	if got := memberNames(t, db, plain.ID); !slices.Equal(got, []string{"alice"}) {
		t.Fatalf("a refused sync changed the plain group to %v", got)
	}
}

func TestAFollowedGroupRefusesHandEdits(t *testing.T) {
	db, _, g := followed(t)
	other := mustGroup(t, db, "Other")
	for name, call := range map[string]func() error{
		"add":    func() error { return db.AddGroupMember(g.ID, "carol", "root", at) },
		"remove": func() error { return db.RemoveGroupMember(g.ID, "bob", at) },
		"set": func() error {
			_, _, err := db.SetGroupMembers(g.ID, []string{"carol"}, "root", at)
			return err
		},
		"an account joining it": func() error {
			_, err := db.UpdateUser("carol", Settings{Groups: &[]string{EveryoneID, g.ID}, GroupsBy: "root"})
			return err
		},
		"an account leaving it": func() error {
			_, err := db.UpdateUser("bob", Settings{Groups: &[]string{EveryoneID}, GroupsBy: "root"})
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrGroupFollows) {
			t.Fatalf("%s = %v, want ErrGroupFollows", name, err)
		}
	}
	if got := memberNames(t, db, g.ID); !slices.Equal(got, []string{"alice", "bob"}) {
		t.Fatalf("a refused edit changed the members to %v", got)
	}
	if _, err := db.UpdateUser("bob", Settings{Groups: &[]string{EveryoneID, g.ID, other.ID}, GroupsBy: "root"}); err != nil {
		t.Fatalf("an account edit that keeps the followed group: %v", err)
	}
	if got := memberNames(t, db, other.ID); !slices.Equal(got, []string{"bob"}) {
		t.Fatalf("Other = %v", got)
	}
	if err := db.UnfollowUserGroup(g.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.AddGroupMember(g.ID, "carol", "root", at); err != nil {
		t.Fatalf("adding to a group that no longer follows: %v", err)
	}
}

func TestFollowingTakesTheGroupOutOfTheDefaults(t *testing.T) {
	db := teamsServer(t, true)
	p := newProvider(t, db)
	g := mustGroup(t, db, "Design")
	other := mustGroup(t, db, "Other")
	if err := db.SetDefaultGroups([]string{EveryoneID, g.ID}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetProviderDefaultGroups(p.ID, []string{g.ID, other.ID}); err != nil {
		t.Fatal(err)
	}
	if err := db.FollowUserGroup(g.ID, p.ID, "T1/S1", "@design"); err != nil {
		t.Fatal(err)
	}
	if ids, err := db.DefaultGroups(); err != nil || !slices.Equal(ids, []string{EveryoneID}) {
		t.Fatalf("the server's default groups = %v, %v", ids, err)
	}
	lp, err := db.LoginProvider(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(lp.DefaultGroups, []string{other.ID}) {
		t.Fatalf("the login's default groups = %v", lp.DefaultGroups)
	}
	if err := db.SetDefaultGroups([]string{other.ID, g.ID}); !errors.Is(err, ErrGroupFollows) {
		t.Fatalf("a followed group as a server default = %v, want ErrGroupFollows", err)
	}
	if err := db.SetProviderDefaultGroups(p.ID, []string{g.ID}); !errors.Is(err, ErrGroupFollows) {
		t.Fatalf("a followed group as a login default = %v, want ErrGroupFollows", err)
	}
	if ids, _ := db.DefaultGroups(); !slices.Equal(ids, []string{EveryoneID}) {
		t.Fatalf("a refused call wrote the server's defaults: %v", ids)
	}
	if lp, _ := db.LoginProvider(p.ID); !slices.Equal(lp.DefaultGroups, []string{other.ID}) {
		t.Fatalf("a refused call wrote the login's defaults: %v", lp.DefaultGroups)
	}
}

func TestTheBuiltinGroupCannotFollow(t *testing.T) {
	db := teamsServer(t, true)
	p := newProvider(t, db)
	g := mustGroup(t, db, "Design")
	if err := db.FollowUserGroup(EveryoneID, p.ID, "T1/S1", "@all"); !errors.Is(err, ErrNotFollowable) {
		t.Fatalf("Everyone following = %v, want ErrNotFollowable", err)
	}
	if got := mustGroupRow(t, db, EveryoneID); got.ProviderID != "" || got.ExternalID != "" {
		t.Fatalf("Everyone after the refusal = %+v", got)
	}
	if err := db.FollowUserGroup("nope", p.ID, "T1/S1", "@x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown group = %v, want ErrNotFound", err)
	}
	if err := db.FollowUserGroup(g.ID, "nope", "T1/S1", "@x"); !errors.Is(err, ErrNoSuchProvider) {
		t.Fatalf("an unknown login = %v, want ErrNoSuchProvider", err)
	}
	if err := db.FollowUserGroup(g.ID, p.ID, "", "@x"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("no user group = %v, want ErrBadRequest", err)
	}
	if got := mustGroupRow(t, db, g.ID); got.ProviderID != "" {
		t.Fatalf("a refused follow linked the group: %+v", got)
	}
}

func TestFollowingAnotherUserGroupReplacesTheLink(t *testing.T) {
	db, p, g := followed(t)
	synced := at.Add(time.Hour)
	if err := db.RecordGroupSync(g.ID, p.ID, "T1/S1", synced, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.FollowUserGroup(g.ID, p.ID, "T1/S1", "@design-team"); err != nil {
		t.Fatal(err)
	}
	if got := mustGroupRow(t, db, g.ID); got.ExternalLabel != "@design-team" || got.SyncedAt == nil || !got.SyncedAt.Equal(synced) {
		t.Fatalf("following the same user group again = %+v, want the new label and the sync kept", got)
	}
	if err := db.RecordGroupSync(g.ID, p.ID, "T1/S1", synced, "boom"); err != nil {
		t.Fatal(err)
	}
	if err := db.FollowUserGroup(g.ID, p.ID, "T1/S2", "@ops"); err != nil {
		t.Fatal(err)
	}
	got := mustGroupRow(t, db, g.ID)
	if got.ProviderID != p.ID || got.ExternalID != "T1/S2" || got.ExternalLabel != "@ops" || got.SyncedAt != nil || got.SyncError != "" {
		t.Fatalf("after following another user group = %+v", got)
	}
	if m := memberNames(t, db, g.ID); !slices.Equal(m, []string{"alice", "bob"}) {
		t.Fatalf("members after the new link = %v, want them kept until the next sync", m)
	}
}

func TestRecordGroupSyncStampsOrRecordsTheError(t *testing.T) {
	db, p, g := followed(t)
	t1, t2 := at.Add(time.Hour), at.Add(2*time.Hour)
	if err := db.RecordGroupSync(g.ID, p.ID, "T1/S1", t1, ""); err != nil {
		t.Fatal(err)
	}
	if got := mustGroupRow(t, db, g.ID); got.SyncedAt == nil || !got.SyncedAt.Equal(t1) || got.SyncError != "" {
		t.Fatalf("after a sync = %+v", got)
	}
	if err := db.RecordGroupSync(g.ID, p.ID, "T1/S1", t2, "the user group is gone"); err != nil {
		t.Fatal(err)
	}
	if got := mustGroupRow(t, db, g.ID); got.SyncedAt == nil || !got.SyncedAt.Equal(t1) || got.SyncError != "the user group is gone" {
		t.Fatalf("after a failed sync = %+v, want the last good sync and the error", got)
	}
	if err := db.RecordGroupSync(g.ID, p.ID, "T1/S1", t2, ""); err != nil {
		t.Fatal(err)
	}
	if got := mustGroupRow(t, db, g.ID); got.SyncedAt == nil || !got.SyncedAt.Equal(t2) || got.SyncError != "" {
		t.Fatalf("after a sync that worked again = %+v", got)
	}
	if err := db.RecordGroupSync("nope", p.ID, "T1/S1", t2, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown group = %v, want ErrNotFound", err)
	}
	plain := mustGroup(t, db, "Plain")
	if err := db.RecordGroupSync(plain.ID, p.ID, "T1/S1", t2, ""); err != nil {
		t.Fatal(err)
	}
	if got := mustGroupRow(t, db, plain.ID); got.SyncedAt != nil {
		t.Fatalf("a group that follows nothing was stamped: %+v", got)
	}
}

// A sync's record is for the link it read: once the group follows another
// user group, or nothing, a late record of the old link writes nothing.
func TestRecordGroupSyncWritesOnlyTheLinkItWasFor(t *testing.T) {
	db, p, g := followed(t)
	if err := db.FollowUserGroup(g.ID, p.ID, "T1/S2", "@ops"); err != nil {
		t.Fatal(err)
	}
	for _, syncErr := range []string{"", "gone"} {
		if err := db.RecordGroupSync(g.ID, p.ID, "T1/S1", at.Add(time.Hour), syncErr); err != nil {
			t.Fatal(err)
		}
		if got := mustGroupRow(t, db, g.ID); got.SyncedAt != nil || got.SyncError != "" {
			t.Fatalf("a record %q of the old link wrote on the new one: %+v", syncErr, got)
		}
	}
	if err := db.RecordGroupSync(g.ID, p.ID, "T1/S2", at.Add(time.Hour), "gone"); err != nil {
		t.Fatal(err)
	}
	if got := mustGroupRow(t, db, g.ID); got.SyncError != "gone" {
		t.Fatalf("a record of the current link = %+v", got)
	}
	if err := db.UnfollowUserGroup(g.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordGroupSync(g.ID, p.ID, "T1/S2", at.Add(2*time.Hour), ""); err != nil {
		t.Fatal(err)
	}
	if got := mustGroupRow(t, db, g.ID); got.SyncedAt != nil || got.SyncError != "" {
		t.Fatalf("a record after unfollowing wrote: %+v", got)
	}
}

func TestUnfollowKeepsMembers(t *testing.T) {
	db, p, g := followed(t)
	if err := db.RecordGroupSync(g.ID, p.ID, "T1/S1", at, "boom"); err != nil {
		t.Fatal(err)
	}
	if err := db.UnfollowUserGroup(g.ID); err != nil {
		t.Fatal(err)
	}
	got := mustGroupRow(t, db, g.ID)
	if got.ProviderID != "" || got.ExternalID != "" || got.ExternalLabel != "" || got.SyncedAt != nil || got.SyncError != "" {
		t.Fatalf("after unfollowing = %+v", got)
	}
	if m := memberNames(t, db, g.ID); !slices.Equal(m, []string{"alice", "bob"}) {
		t.Fatalf("members after unfollowing = %v", m)
	}
	if gs, err := db.FollowingGroups(p.ID); err != nil || len(gs) != 0 {
		t.Fatalf("FollowingGroups after unfollowing = %v, %v", groupIDs(gs), err)
	}
	if err := db.UnfollowUserGroup(g.ID); err != nil {
		t.Fatalf("unfollowing a group that follows nothing: %v", err)
	}
	if err := db.UnfollowUserGroup("nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown group = %v, want ErrNotFound", err)
	}
}

func TestDeletingAProviderUnlinksItsGroups(t *testing.T) {
	db, p, g := followed(t)
	if err := db.RecordGroupSync(g.ID, p.ID, "T1/S1", at, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.StartSync(p.ID, at); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteLoginProvider(p.ID); err != nil {
		t.Fatal(err)
	}
	got := mustGroupRow(t, db, g.ID)
	if got.ProviderID != "" || got.ExternalID != "" || got.ExternalLabel != "" || got.SyncedAt != nil || got.SyncError != "" {
		t.Fatalf("the group after its login was deleted = %+v", got)
	}
	if m := memberNames(t, db, g.ID); !slices.Equal(m, []string{"alice", "bob"}) {
		t.Fatalf("members after the login was deleted = %v", m)
	}
	if n := countRows(t, db, `SELECT count(*) FROM login_syncs`); n != 0 {
		t.Fatalf("%d sync runs outlive their login", n)
	}
	if err := db.AddGroupMember(g.ID, "carol", "root", at); err != nil {
		t.Fatalf("a hand edit of the unlinked group: %v", err)
	}
}

func TestClearingCredentialsKeepsTheLink(t *testing.T) {
	db := teamsServer(t, true)
	p := provisioned(t, db)
	g := mustGroup(t, db, "Design", "alice")
	if err := db.FollowUserGroup(g.ID, p.ID, "T1/S1", "@design"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ClearProviderCredentials(p.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := mustGroupRow(t, db, g.ID); got.ProviderID != p.ID || got.ExternalID != "T1/S1" || got.ExternalLabel != "@design" {
		t.Fatalf("the group after the login's credentials were cleared = %+v", got)
	}
}

// A relabel writes the handle only while the group follows that user group
// of that login.
func TestARelabelWritesOnlyTheLinkItWasFor(t *testing.T) {
	db, p, g := followed(t)
	if err := db.RelabelFollowedGroup(g.ID, p.ID, "T1/S9", "@other"); err != nil {
		t.Fatal(err)
	}
	if got := mustGroupRow(t, db, g.ID).ExternalLabel; got != "@design" {
		t.Fatalf("a relabel of another user group wrote %q", got)
	}
	if err := db.RelabelFollowedGroup(g.ID, p.ID, "T1/S1", "@designers"); err != nil {
		t.Fatal(err)
	}
	if got := mustGroupRow(t, db, g.ID); got.ExternalLabel != "@designers" || got.ExternalID != "T1/S1" {
		t.Fatalf("after the relabel the group = %+v", got)
	}
	if err := db.RelabelFollowedGroup("0123456789abcdef", p.ID, "T1/S1", "@x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a relabel of no group: err = %v, want ErrNotFound", err)
	}
}
