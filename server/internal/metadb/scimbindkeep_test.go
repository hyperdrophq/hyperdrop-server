package metadb

import (
	"reflect"
	"slices"
	"testing"
	"time"
)

// groupRows is every row of the tables that hold the HyperDrop groups and
// what they reach.
func groupRows(t *testing.T, db *DB) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, table := range []string{"groups", "group_members", "share_group_grants", "scim_groups", "scim_group_members"} {
		rows := tableRows(t, db, table)
		slices.Sort(rows)
		out[table] = rows
	}
	return out
}

func TestADisconnectTakesTheAccountOutOfThePushedGroups(t *testing.T) {
	t.Parallel()
	s := newMemberPatchState(t, true, false, false)
	f := s.f
	gid := f.pushedGroupID(t, SCIMGroup{ID: s.sales})
	if !views(t, f.db, s.share, "ann") {
		t.Fatal("ann does not view the share Sales is granted")
	}
	if err := f.db.UnbindIdentity("ann", f.now); err != nil {
		t.Fatal(err)
	}
	if got := f.members(t, gid); slices.Contains(got, "ann") {
		t.Fatalf("after the disconnect Sales's HyperDrop group holds %q", got)
	}
	if views(t, f.db, s.share, "ann") {
		t.Fatal("after the disconnect ann views the share Sales is granted")
	}
	at := f.now.Add(time.Minute)
	if _, _, err := patchDelta(t, f.db, f.p.ID, s.sales, patchOps(t, `{"op":"remove","path":"members[value eq \"`+s.ann+`\"]"}`), at, AnySCIMToken); err != nil {
		t.Fatal(err)
	}
	if got := f.members(t, gid); slices.Contains(got, "ann") {
		t.Fatalf("after the directory removes ann Sales's HyperDrop group holds %q", got)
	}
	if views(t, f.db, s.share, "ann") {
		t.Fatal("after the directory removes ann she views the share Sales is granted")
	}
}

func TestAConnectPutsTheAccountIntoThePushedGroups(t *testing.T) {
	t.Parallel()
	s := newMemberPatchState(t, true, false, false)
	f := s.f
	gid := f.pushedGroupID(t, SCIMGroup{ID: s.sales})
	if err := f.db.UnbindIdentity("ann", f.now); err != nil {
		t.Fatal(err)
	}
	mustUser(t, f.db, "zed")
	if err := f.db.BindIdentity(Identity{ProviderID: f.p.ID, Subject: "s-ann", Username: "zed"}, true, limitedIf(true), f.now); err != nil {
		t.Fatal(err)
	}
	if got := f.members(t, gid); !slices.Equal(got, []string{"zed"}) {
		t.Fatalf("after zed is connected at ann's subject Sales's HyperDrop group holds %q", got)
	}
	if !views(t, f.db, s.share, "zed") || views(t, f.db, s.share, "ann") {
		t.Fatal("the share Sales is granted does not follow the connect")
	}
}

// While the directory is not active a connect adds the account to no
// group, and a disconnect only takes the account out of the groups that
// still follow their pushed groups (frozen by a deactivation): an unbound
// account keeps no pushed group's access in any state. A group a revoke made
// ordinary is the administrator's, and a disconnect leaves it alone.
func TestABindWhileTheDirectoryIsNotActiveKeepsNoGroup(t *testing.T) {
	t.Parallel()
	for _, state := range []struct {
		name           string
		active         bool
		revoke         bool
		leavesTheGroup bool
	}{
		{"connecting", false, false, false},
		{"connecting again after it was active", true, false, true},
		{"none after a revoke", true, true, false},
	} {
		s := newMemberPatchState(t, state.active, false, false)
		f := s.f
		var gid string
		if state.active {
			gid = f.pushedGroupID(t, SCIMGroup{ID: s.sales})
			if state.revoke {
				if err := f.db.RevokeSCIMToken(f.p.ID, f.now); err != nil {
					t.Fatal(err)
				}
			} else if err := f.db.SetDirectoryState(f.p.ID, DirectoryConnecting, f.now); err != nil {
				t.Fatal(err)
			}
		}
		mustUser(t, f.db, "zed")
		before := groupRows(t, f.db)
		groups, err := f.db.UnbindIdentityGroups("ann", f.now)
		if err != nil {
			t.Fatal(err)
		}
		after := groupRows(t, f.db)
		want := before
		if state.leavesTheGroup {
			if len(groups) != 1 || groups[0].GroupID != gid || groups[0].Name != "Sales" ||
				!slices.Equal(groups[0].Removed, []string{"ann"}) || len(groups[0].Added) != 0 || groups[0].Created ||
				groups[0].Deleted || groups[0].OldName != "" {
				t.Errorf("%s: the disconnect's changes = %+v, want ann out of Sales", state.name, groups)
			}
			if slices.Contains(f.members(t, gid), "ann") {
				t.Errorf("%s: after the disconnect Sales's HyperDrop group holds ann", state.name)
			}
			if views(t, f.db, s.share, "ann") {
				t.Errorf("%s: after the disconnect ann views the share Sales is granted", state.name)
			}
			want = map[string][]string{}
			for table, rows := range before {
				want[table] = rows
			}
			want["group_members"] = after["group_members"]
			if len(after["group_members"]) != len(before["group_members"])-1 {
				t.Errorf("%s: the disconnect took %d memberships, want one", state.name,
					len(before["group_members"])-len(after["group_members"]))
			}
		} else if groups != nil {
			t.Errorf("%s: the disconnect's changes = %+v, want none", state.name, groups)
		}
		if !reflect.DeepEqual(after, want) {
			t.Errorf("%s: a disconnect changed the groups:\n %v\n %v", state.name, before, after)
		}
		if err := f.db.BindIdentity(Identity{ProviderID: f.p.ID, Subject: "s-ann", Username: "zed"}, true, limitedIf(true), f.now); err != nil {
			t.Fatal(err)
		}
		if again := groupRows(t, f.db); !reflect.DeepEqual(again, after) {
			t.Errorf("%s: a connect changed the groups:\n %v\n %v", state.name, after, again)
		}
	}
}

// A resolve that unbinds the subject a conflict held keeps every pushed group
// a row holding that subject is a member of, not only the conflicted row's.
// Two rows holding one subject cannot be pushed; the second is written by
// hand.
func TestAResolveAsAnotherPersonTakesTheAccountOutOfThePushedGroups(t *testing.T) {
	t.Parallel()
	s := newMemberPatchState(t, true, false, false)
	f := s.f
	ops, _, err := f.db.SCIMGroups(f.p.ID, SCIMFilter{}, 1, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	opsID := ""
	for _, g := range ops {
		if g.DisplayName == "Ops" {
			opsID = g.ID
		}
	}
	twin := newSCIMID()
	execRaw(t, f.db, `INSERT INTO scim_users(provider_id, id, user_name, user_name_fold, active, subject, created_at, modified_at)
		VALUES(?, ?, 'ann2@acme.example', 'ann2@acme.example', 1, 's-ann', 1, 1)`, f.p.ID, twin)
	if _, _, err := patchWhole(f.db, f.p.ID, opsID, patchOps(t, `{"op":"add","path":"members","value":[{"value":"`+twin+`"}]}`), f.now, AnySCIMToken); err != nil {
		t.Fatal(err)
	}
	gid := f.pushedGroupID(t, SCIMGroup{ID: opsID})
	if got := f.members(t, gid); !slices.Equal(got, []string{"ann", "bob"}) {
		t.Fatalf("Ops's HyperDrop group holds %q", got)
	}
	f.setExternalID(t, s.ann, "s-ann-2")
	if _, err := f.db.ResolveSCIMConflict(f.p.ID, s.ann, false, f.now); err != nil {
		t.Fatal(err)
	}
	if got := f.members(t, gid); slices.Contains(got, "ann") {
		t.Fatalf("after ann's subject is unbound Ops's HyperDrop group holds %q", got)
	}
}

// woken reports whether the change watchers sub were woken, draining it.
func woken(sub <-chan struct{}) bool {
	select {
	case <-sub:
		return true
	default:
		return false
	}
}

// A person an administrator disconnected and picked again signs in to a new
// account, which joins the pushed groups the person's row is a member of.
func TestANewAccountForAPushedPersonJoinsTheirGroups(t *testing.T) {
	t.Parallel()
	s := newMemberPatchState(t, true, false, false)
	f := s.f
	gid := f.pushedGroupID(t, SCIMGroup{ID: s.sales})
	if err := f.db.UnbindIdentity("ann", f.now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.PutPick(Pick{ProviderID: f.p.ID, Subject: "s-ann", DisplayName: "Ann", Email: "ann@acme.example",
		PickedBy: "boss", PickedAt: f.now}); err != nil {
		t.Fatal(err)
	}
	sub, done := f.db.Subscribe()
	defer done()
	u, _, groups, err := f.db.CreateBoundAccountGroups(NewBoundAccount{ProviderID: f.p.ID,
		Identity: Identity{Subject: "s-ann", Email: "ann@acme.example", DisplayName: "Ann"}, PickKey: "s-ann"}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if u.Username == "ann" {
		t.Fatalf("the new account took the disconnected account's name")
	}
	if got := f.members(t, gid); !slices.Equal(got, []string{u.Username}) {
		t.Fatalf("Sales's HyperDrop group holds %q, want %q", got, u.Username)
	}
	if !views(t, f.db, s.share, u.Username) {
		t.Fatal("the new account does not view the share Sales is granted")
	}
	if len(groups) != 1 || groups[0].GroupID != gid || !slices.Equal(groups[0].Added, []string{u.Username}) {
		t.Fatalf("the changes = %+v", groups)
	}
	if !woken(sub) {
		t.Fatal("the change watchers were not woken")
	}
}

// A disconnect and a connect answer the changes they made to the HyperDrop
// groups and wake the change watchers; one that changed none answers none.
func TestABindAndAnUnbindAnswerTheirGroupChanges(t *testing.T) {
	t.Parallel()
	s := newMemberPatchState(t, true, false, false)
	f := s.f
	gid := f.pushedGroupID(t, SCIMGroup{ID: s.sales})
	sub, done := f.db.Subscribe()
	defer done()
	groups, err := f.db.UnbindIdentityGroups("ann", f.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 || groups[0].GroupID != gid || groups[0].Name != "Sales" || !slices.Equal(groups[0].Removed, []string{"ann"}) ||
		len(groups[0].Added) != 0 {
		t.Fatalf("the disconnect's changes = %+v", groups)
	}
	if !woken(sub) {
		t.Fatal("the disconnect did not wake the change watchers")
	}
	groups, err = f.db.BindIdentityGroups(Identity{ProviderID: f.p.ID, Subject: "s-ann", Username: "ann"}, true, limitedIf(true), f.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 || groups[0].GroupID != gid || !slices.Equal(groups[0].Added, []string{"ann"}) {
		t.Fatalf("the connect's changes = %+v", groups)
	}
	if !woken(sub) {
		t.Fatal("the connect did not wake the change watchers")
	}
	// No row holds s-zed: binding it changes no group.
	mustUser(t, f.db, "zed")
	if groups, err = f.db.BindIdentityGroups(Identity{ProviderID: f.p.ID, Subject: "s-zed", Username: "zed"}, true, limitedIf(true), f.now); err != nil || groups != nil {
		t.Fatalf("a connect of a person in no group = %+v, %v", groups, err)
	}
}
