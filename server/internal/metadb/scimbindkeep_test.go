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

func TestABindWhileTheDirectoryIsNotActiveKeepsNoGroup(t *testing.T) {
	t.Parallel()
	for _, state := range []struct {
		name   string
		active bool
	}{
		{"connecting", false},
		{"connecting again after it was active", true},
	} {
		s := newMemberPatchState(t, state.active, false, false)
		f := s.f
		if state.active {
			if err := f.db.SetDirectoryState(f.p.ID, DirectoryConnecting, f.now); err != nil {
				t.Fatal(err)
			}
		}
		mustUser(t, f.db, "zed")
		before := groupRows(t, f.db)
		if err := f.db.UnbindIdentity("ann", f.now); err != nil {
			t.Fatal(err)
		}
		if after := groupRows(t, f.db); !reflect.DeepEqual(after, before) {
			t.Errorf("%s: a disconnect changed the groups:\n %v\n %v", state.name, before, after)
		}
		if err := f.db.BindIdentity(Identity{ProviderID: f.p.ID, Subject: "s-ann", Username: "zed"}, true, limitedIf(true), f.now); err != nil {
			t.Fatal(err)
		}
		if after := groupRows(t, f.db); !reflect.DeepEqual(after, before) {
			t.Errorf("%s: a connect changed the groups:\n %v\n %v", state.name, before, after)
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
