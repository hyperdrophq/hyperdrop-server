package metadb

import (
	"database/sql"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/scim"
)

// cloneTest answers a database opened on a copy of db as it stands: the
// volume's other files copied, the database written by VACUUM INTO.
func cloneTest(t *testing.T, db *DB) *DB {
	t.Helper()
	dir := t.TempDir()
	entries, err := os.ReadDir(db.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || strings.HasPrefix(e.Name(), FileName) {
			continue
		}
		if err := copyFile(filepath.Join(db.dataDir, e.Name()), filepath.Join(dir, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.w.Exec(`VACUUM INTO ?`, filepath.Join(dir, FileName)); err != nil {
		t.Fatal(err)
	}
	c, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// everyRow is every row of every table of db, each table's rows sorted.
func everyRow(t *testing.T, db *DB) map[string][]string {
	t.Helper()
	tables, err := queryStringsDB(db, `SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, table := range tables {
		rows := tableRows(t, db, table)
		slices.Sort(rows)
		out[table] = rows
	}
	return out
}

// rowChanges is, by table, each row in after and not in before marked "+",
// and each row in before and not in after marked "-". A clone's open writes
// rows of its own (its run's id, the reset of the grant journal), which a
// comparison of two clones' changes leaves out.
func rowChanges(before, after map[string][]string) map[string][]string {
	out := map[string][]string{}
	for table, rows := range after {
		for _, r := range rows {
			if !slices.Contains(before[table], r) {
				out[table] = append(out[table], "+"+r)
			}
		}
		for _, r := range before[table] {
			if !slices.Contains(rows, r) {
				out[table] = append(out[table], "-"+r)
			}
		}
	}
	return out
}

func queryStringsDB(db *DB, query string, args ...any) (out []string, err error) {
	err = db.read(func(tx *sql.Tx) error {
		out, err = queryStrings(tx, query, args...)
		return err
	})
	return out, err
}

// patchWhole applies ops to the group id as the endpoint applies any PATCH:
// SCIMUpdateGroup running scim.ApplyGroupPatch.
func patchWhole(db *DB, providerID, id string, ops []scim.Op, now time.Time, held SCIMHeld) (SCIMGroup, SCIMEffect, error) {
	return db.SCIMUpdateGroup(providerID, id, func(in *SCIMGroupInput) error {
		cur := scim.Group{DisplayName: in.DisplayName, ExternalID: in.ExternalID, Members: in.Members}
		if err := scim.ApplyGroupPatch(&cur, ops); err != nil {
			return err
		}
		*in = SCIMGroupInput{DisplayName: cur.DisplayName, ExternalID: cur.ExternalID, Members: cur.Members, Sent: cur.Sent}
		return nil
	}, now, held)
}

// patchDelta applies ops, which scim.GroupMemberPatch takes, through
// SCIMPatchGroupMembers, answering the group with its members.
func patchDelta(t *testing.T, db *DB, providerID, id string, ops []scim.Op, now time.Time, held SCIMHeld) (SCIMGroup, SCIMEffect, error) {
	t.Helper()
	p, ok := scim.GroupMemberPatch(ops)
	if !ok {
		t.Fatal("scim.GroupMemberPatch did not take the patch")
	}
	return db.SCIMPatchGroupMembers(providerID, id, p, true, now, held)
}

func patchOps(t *testing.T, ops string) []scim.Op {
	t.Helper()
	out, err := scim.DecodePatch([]byte(`{"schemas":["` + scim.SchemaPatchOp + `"],"Operations":[` + ops + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// memberPatchState is a directory with pushed people ann and bob, bound
// members; cat, pushed with no account; dan, pushed and then inactive; and
// boss, the administrator. Sales holds ann and dan, Ops holds bob; a share
// of boss's, share, is granted to Sales's HyperDrop group. active activates the
// directory; drifted also gives Sales's HyperDrop group another label; twin
// adds a second row holding ann's subject, a member of Sales, which no push
// can make (a subject is held by one row) and stands for rows written by
// hand.
type memberPatchState struct {
	f                  actFixture
	ann, bob, cat, dan string
	sales              string
	share              string
}

func newMemberPatchState(t *testing.T, active, drifted, twin bool) memberPatchState {
	t.Helper()
	f := newActFixture(t)
	f.member(t, "ann", "s-ann", "Ann")
	f.member(t, "bob", "s-bob", "Bob")
	f.push(t, "boss@acme.example", "s-admin", "Boss")
	s := memberPatchState{f: f}
	s.ann = f.push(t, "ann@acme.example", "s-ann", "Ann").ID
	s.bob = f.push(t, "bob@acme.example", "s-bob", "Bob").ID
	s.cat = f.push(t, "cat@acme.example", "s-cat", "Cat").ID
	s.dan = f.push(t, "dan@acme.example", "s-dan", "Dan").ID
	f.setActive(t, s.dan, false, f.now)
	sales, _ := f.pushGroup(t, "Sales", s.ann, s.dan)
	f.pushGroup(t, "Ops", s.bob)
	s.sales = sales.ID
	if !active {
		return s
	}
	f.activate(t, 0)
	gid := f.pushedGroupID(t, sales)
	share := mustShare(t, f.db, CreateOptions{Name: "Plans", Owner: "boss"})
	execRaw(t, f.db, `INSERT INTO share_group_grants(share_id, group_id, can_add, can_edit, can_share, granted_by, granted_at)
		VALUES(?, ?, 0, 0, 0, 'boss', 1)`, share.ID, gid)
	s.share = share.ID
	if drifted {
		execRaw(t, f.db, `UPDATE groups SET external_label = 'Old' WHERE id = ?`, gid)
	}
	if twin {
		id := newSCIMID()
		execRaw(t, f.db, `INSERT INTO scim_users(provider_id, id, user_name, user_name_fold, active, subject, created_at, modified_at)
			VALUES(?, ?, 'ann2@acme.example', 'ann2@acme.example', 1, 's-ann', 1, 1)`, f.p.ID, id)
		execRaw(t, f.db, `INSERT INTO scim_group_members(provider_id, scim_group_id, scim_user_id) VALUES(?, ?, ?)`, f.p.ID, s.sales, id)
	}
	return s
}

func TestAMemberPatchWritesWhatTheWholeGroupWrites(t *testing.T) {
	t.Parallel()
	add := func(ids ...string) string {
		var vs []string
		for _, id := range ids {
			vs = append(vs, `{"value":"`+id+`"}`)
		}
		return `{"op":"add","path":"members","value":[` + strings.Join(vs, ",") + `]}`
	}
	removeList := func(id string) string {
		return `{"op":"Remove","path":"members","value":[{"value":"` + id + `"}]}`
	}
	removeFilter := func(id string) string { return `{"op":"remove","path":"members[value eq \"` + id + `\"]"}` }
	phantom := newSCIMID()
	shapes := []struct {
		name string
		ops  func(s memberPatchState) string
	}{
		{"an add", func(s memberPatchState) string { return add(s.bob) }},
		{"an add of a person with no account", func(s memberPatchState) string { return add(s.cat) }},
		{"an add of several", func(s memberPatchState) string { return add(s.ann, s.bob, s.cat) }},
		{"a remove by a filter", func(s memberPatchState) string { return removeFilter(s.ann) }},
		{"a remove by a list", func(s memberPatchState) string { return removeList(s.ann) }},
		{"a remove and an add", func(s memberPatchState) string { return removeFilter(s.ann) + "," + add(s.bob) }},
		{"an add of a member", func(s memberPatchState) string { return add(s.ann) }},
		{"a remove of an inactive member", func(s memberPatchState) string { return removeList(s.dan) }},
		{"a remove of no member", func(s memberPatchState) string { return removeFilter(s.bob) }},
		{"an add of nobody", func(s memberPatchState) string { return add(phantom, s.sales) }},
		{"an add then a remove", func(s memberPatchState) string { return add(s.bob) + "," + removeFilter(s.bob) }},
		{"a remove then an add", func(s memberPatchState) string { return removeList(s.ann) + "," + add(s.ann) }},
		{"a refusal", func(s memberPatchState) string { return add(s.bob) + `,{"op":"add","path":"members","value":"x"}` }},
	}
	for _, state := range []struct {
		name                              string
		active, drifted, twin, disconnect bool
	}{
		{"connecting", false, false, false, false},
		{"active", true, false, false, false},
		{"active, its group's label moved", true, true, false, false},
		{"active, two rows holding ann's subject", true, false, true, false},
		{"active, ann's account disconnected", true, false, false, true},
	} {
		base := newMemberPatchState(t, state.active, state.drifted, state.twin)
		if state.disconnect {
			if err := base.f.db.UnbindIdentity("ann", base.f.now); err != nil {
				t.Fatal(err)
			}
		}
		for _, shape := range shapes {
			name := state.name + ", " + shape.name
			ops := patchOps(t, shape.ops(base))
			whole, delta := cloneTest(t, base.f.db), cloneTest(t, base.f.db)
			wbefore, dbefore := everyRow(t, whole), everyRow(t, delta)
			at := base.f.now.Add(time.Minute)
			wg, weff, werr := patchWhole(whole, base.f.p.ID, base.sales, ops, at, AnySCIMToken)
			dg, deff, derr := patchDelta(t, delta, base.f.p.ID, base.sales, ops, at, AnySCIMToken)
			if !reflect.DeepEqual(derr, werr) {
				t.Errorf("%s: the delta answered %#v, the whole group %#v", name, derr, werr)
			}
			if !reflect.DeepEqual(dg, wg) {
				t.Errorf("%s: the delta answered\n %+v\nthe whole group\n %+v", name, dg, wg)
			}
			if !reflect.DeepEqual(deff, weff) {
				t.Errorf("%s: the delta's effect\n %+v\nthe whole group's\n %+v", name, deff, weff)
			}
			wrote, drote := rowChanges(wbefore, everyRow(t, whole)), rowChanges(dbefore, everyRow(t, delta))
			if !reflect.DeepEqual(drote, wrote) {
				t.Errorf("%s: the delta wrote\n %v\nthe whole group\n %v", name, drote, wrote)
			}
		}
	}
}

func TestAMemberPatchRefusesAsTheWholeGroupRefuses(t *testing.T) {
	t.Parallel()
	s := newMemberPatchState(t, true, false, false)
	ops := patchOps(t, `{"op":"add","path":"members","value":[{"value":"`+s.bob+`"}]}`)
	for _, tc := range []struct {
		name string
		id   string
		held SCIMHeld
	}{
		{"an unknown group", newSCIMID(), AnySCIMToken},
		{"a malformed id", "x", AnySCIMToken},
		{"a token the login does not hold", s.sales, HeldToken("hash-2")},
		{"no token", s.sales, SCIMHeld{}},
	} {
		before := everyRow(t, s.f.db)
		_, _, werr := patchWhole(s.f.db, s.f.p.ID, tc.id, ops, s.f.now, tc.held)
		_, _, derr := patchDelta(t, s.f.db, s.f.p.ID, tc.id, ops, s.f.now, tc.held)
		if werr == nil || !reflect.DeepEqual(derr, werr) {
			t.Errorf("%s: the delta refused %v, the whole group %v", tc.name, derr, werr)
		}
		if after := everyRow(t, s.f.db); !reflect.DeepEqual(after, before) {
			t.Errorf("%s: a refused patch wrote", tc.name)
		}
	}
}

// totalChanges is how many rows the database's writes have inserted,
// updated or deleted since it opened, those of triggers included.
func totalChanges(t *testing.T, db *DB) int {
	t.Helper()
	var n int
	if err := db.w.QueryRow(`SELECT total_changes()`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// wholeGroupReads answers how many reads of a whole group's members
// (groupMemberReads) fn made. groupMemberReads counts every database of the
// process, so a test that calls it does not run in parallel.
func wholeGroupReads(fn func()) int64 {
	before := groupMemberReads.Load()
	fn()
	return groupMemberReads.Load() - before
}

// The member patch reads no group's whole member list but the answer's,
// and none when the answer leaves the members out; the whole-group write
// reads several. Not parallel: wholeGroupReads.
func TestAMemberPatchReadsNoWholeGroup(t *testing.T) {
	s := newMemberPatchState(t, true, false, false)
	f := s.f
	swap := func(out, in string) scim.MemberPatch {
		p, ok := scim.GroupMemberPatch(patchOps(t, `{"op":"remove","path":"members[value eq \"`+out+`\"]"},{"op":"add","path":"members","value":[{"value":"`+in+`"}]}`))
		if !ok {
			t.Fatal("scim.GroupMemberPatch did not take the patch")
		}
		return p
	}
	var g SCIMGroup
	var err error
	if n := wholeGroupReads(func() {
		g, _, err = f.db.SCIMPatchGroupMembers(f.p.ID, s.sales, swap(s.ann, s.bob), true, f.now, AnySCIMToken)
	}); err != nil || n != 1 {
		t.Fatalf("the member patch answering the members read %d whole groups (%v)", n, err)
	}
	if !slices.Contains(g.Members, s.bob) || slices.Contains(g.Members, s.ann) {
		t.Fatalf("the answer lists %q", g.Members)
	}
	if n := wholeGroupReads(func() {
		g, _, err = f.db.SCIMPatchGroupMembers(f.p.ID, s.sales, swap(s.bob, s.ann), false, f.now, AnySCIMToken)
	}); err != nil || n != 0 {
		t.Fatalf("the member patch leaving the members out read %d whole groups (%v)", n, err)
	}
	if g.Members != nil || g.ID != s.sales || g.DisplayName != "Sales" {
		t.Fatalf("the answer without members = %+v", g)
	}
	if n := wholeGroupReads(func() {
		_, _, err = patchWhole(f.db, f.p.ID, s.sales, patchOps(t, `{"op":"remove","path":"members[value eq \"`+s.ann+`\"]"}`), f.now, AnySCIMToken)
	}); err != nil || n < 3 {
		t.Fatalf("the whole-group write read %d whole groups (%v)", n, err)
	}
}

// Not parallel: wholeGroupReads.
func TestAMemberPatchOfTheLargestGroupWritesOnlyItsChange(t *testing.T) {
	s := newMemberPatchState(t, true, false, false)
	f := s.f
	big, _ := f.pushGroup(t, "Everyone at Acme", s.ann)
	// The rest of the group's members are pushed people with no subject, so
	// the group's HyperDrop group holds ann alone.
	execRaw(t, f.db, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO scim_users(provider_id, id, user_name, user_name_fold, active, created_at, modified_at)
		SELECT ?, printf('%08x-0000-4000-8000-%012x', i, i), 'p' || i || '@acme.example', 'p' || i || '@acme.example', 1, 1, 1 FROM n`,
		scim.MaxMembers-1, f.p.ID)
	execRaw(t, f.db, `INSERT INTO scim_group_members(provider_id, scim_group_id, scim_user_id)
		SELECT provider_id, ?, id FROM scim_users WHERE provider_id = ? AND user_name LIKE 'p%'`, big.ID, f.p.ID)
	gid := f.pushedGroupID(t, big)
	if got := f.members(t, gid); !slices.Equal(got, []string{"ann"}) {
		t.Fatalf("the HyperDrop group holds %q", got)
	}

	swap := func(out, in string) []scim.Op {
		return patchOps(t, `{"op":"remove","path":"members[value eq \"`+out+`\"]"},{"op":"add","path":"members","value":[{"value":"`+in+`"}]}`)
	}
	before := totalChanges(t, f.db)
	var g SCIMGroup
	var eff SCIMEffect
	var err error
	deltaReads := wholeGroupReads(func() { g, eff, err = patchDelta(t, f.db, f.p.ID, big.ID, swap(s.ann, s.bob), f.now, AnySCIMToken) })
	if err != nil {
		t.Fatal(err)
	}
	writes := totalChanges(t, f.db) - before
	if len(g.Members) != scim.MaxMembers || slices.Contains(g.Members, s.ann) || !slices.Contains(g.Members, s.bob) {
		t.Fatalf("the answer lists %d members", len(g.Members))
	}
	if len(eff.Groups) != 1 || !slices.Equal(eff.Groups[0].Added, []string{"bob"}) || !slices.Equal(eff.Groups[0].Removed, []string{"ann"}) {
		t.Fatalf("the effect = %+v", eff.Groups)
	}
	if got := f.members(t, gid); !slices.Equal(got, []string{"bob"}) {
		t.Fatalf("the HyperDrop group holds %q", got)
	}
	// The stored group's modified time, a member row out and one in, a
	// HyperDrop member out and one in, and the journal rows of those two
	// accounts: a bound that does not grow with the group.
	const most = 12
	if writes > most {
		t.Errorf("the patch wrote %d rows, more than %d", writes, most)
	}
	// The one read of the whole group is the answer's members.
	if deltaReads != 1 {
		t.Errorf("the member patch read %d whole groups", deltaReads)
	}

	before = totalChanges(t, f.db)
	wholeReads := wholeGroupReads(func() { _, _, err = patchWhole(f.db, f.p.ID, big.ID, swap(s.bob, s.ann), f.now, AnySCIMToken) })
	if err != nil {
		t.Fatal(err)
	}
	if wholeReads <= deltaReads {
		t.Errorf("the whole-group write read %d whole groups, the member patch %d", wholeReads, deltaReads)
	}
	t.Logf("one member out and one in, of %d: the member patch wrote %d rows and read %d whole groups; the whole-group write wrote %d rows and read %d",
		scim.MaxMembers, writes, deltaReads, totalChanges(t, f.db)-before, wholeReads)
}

func TestAMemberPatchOfAGroupWithNoHyperDropGroupMakesIt(t *testing.T) {
	t.Parallel()
	s := newMemberPatchState(t, true, false, false)
	f := s.f
	execRaw(t, f.db, `UPDATE scim_groups SET group_id = NULL WHERE id = ?`, s.sales)
	_, eff, err := patchDelta(t, f.db, f.p.ID, s.sales, patchOps(t, `{"op":"add","path":"members","value":[{"value":"`+s.bob+`"}]}`), f.now, AnySCIMToken)
	if err != nil {
		t.Fatal(err)
	}
	if len(eff.Groups) != 1 || !eff.Groups[0].Created || !slices.Equal(eff.Groups[0].Added, []string{"ann", "bob"}) {
		t.Fatalf("the effect = %+v", eff.Groups)
	}
	g := mustGroupRow(t, f.db, eff.Groups[0].GroupID)
	if g.ExternalID != SCIMGroupPrefix+s.sales || g.ExternalLabel != "Sales" {
		t.Fatalf("the made group = %+v", g)
	}
	if got := f.members(t, g.ID); !slices.Equal(got, []string{"ann", "bob"}) {
		t.Fatalf("the made group holds %q", got)
	}
}
