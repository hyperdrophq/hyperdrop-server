package metadb

import (
	"database/sql"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb/prevrelease"
)

// teamOf is a volume holding the admin adm and the accounts names, with
// who sees whom set to mode, or absent when mode is "".
func teamOf(t *testing.T, mode WhoSeesWhom, names ...string) *DB {
	t.Helper()
	db := openTest(t)
	if _, _, err := db.CreateUser("adm", "pw-adm", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	seedUsers(t, db, names...)
	if mode == "" {
		if err := db.DeleteSetting(whoSeesWhomSetting); err != nil {
			t.Fatal(err)
		}
	} else {
		setMode(t, db, mode)
	}
	return db
}

func setMode(t *testing.T, db *DB, mode WhoSeesWhom) {
	t.Helper()
	if err := db.SetWhoSeesWhom(mode, at); err != nil {
		t.Fatal(err)
	}
}

func modeOf(t *testing.T, db *DB) (WhoSeesWhom, bool) {
	t.Helper()
	mode, asked, err := db.WhoSeesWhomSetting()
	if err != nil {
		t.Fatal(err)
	}
	return mode, asked
}

func seesGroup(t *testing.T, db *DB, viewer, group string) bool {
	t.Helper()
	v := mustUserRow(t, db, viewer)
	var ok bool
	if err := db.read(func(tx *sql.Tx) (err error) { ok, err = seesGroupTx(tx, v, group); return err }); err != nil {
		t.Fatal(err)
	}
	return ok
}

func peopleOf(t *testing.T, db *DB, viewer string) []string {
	t.Helper()
	people, _, err := db.People(mustUserRow(t, db, viewer), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range people {
		out = append(out, p.Username)
	}
	return out
}

func createAsking(t *testing.T, db *DB, name string) bool {
	t.Helper()
	_, asked, err := db.CreateUser(name, "pw-"+name, RoleUser, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	return asked
}

func TestNobodySeesNobodyButTheAdminSeesAll(t *testing.T) {
	for _, mode := range []WhoSeesWhom{"", WhoNobody} {
		db := teamOf(t, mode, "ann", "ben")
		g := mustGroup(t, db, "Crew", "ann", "ben")
		if got, _ := modeOf(t, db); got != WhoNobody {
			t.Fatalf("mode %q reads as %q, want nobody", mode, got)
		}
		if sees(t, db, "ann", "ben") {
			t.Fatalf("mode %q: ann sees ben", mode)
		}
		if got := peopleOf(t, db, "ann"); len(got) != 0 {
			t.Fatalf("mode %q: ann's people = %v", mode, got)
		}
		if seesGroup(t, db, "ann", g.ID) || seesGroup(t, db, "ann", EveryoneID) {
			t.Fatalf("mode %q: ann may name a group", mode)
		}
		if !sees(t, db, "adm", "ben") || !seesGroup(t, db, "adm", g.ID) || !seesGroup(t, db, "adm", EveryoneID) {
			t.Fatalf("mode %q: the admin does not see everyone", mode)
		}
		if got := peopleOf(t, db, "adm"); !slices.Equal(got, []string{"ann", "ben"}) {
			t.Fatalf("mode %q: the admin's people = %v", mode, got)
		}
		ann := mustUserRow(t, db, "ann")
		_, hidden := db.VisiblePerson(ann, "ben")
		_, absent := db.VisiblePerson(ann, "nosuch")
		if !errors.Is(hidden, ErrNotFound) || hidden == nil || absent == nil || hidden.Error() != absent.Error() {
			t.Fatalf("mode %q: a hidden person answers %v, no account %v", mode, hidden, absent)
		}
		if ok, err := db.SeesAnyone(ann); err != nil || ok {
			t.Fatalf("mode %q: SeesAnyone(ann) = %v, %v", mode, ok, err)
		}
	}
}

func TestSameGroupIgnoresEveryone(t *testing.T) {
	db := teamOf(t, WhoGroup, "ann", "ben")
	if sees(t, db, "ann", "ben") {
		t.Fatal("ann sees ben through Everyone alone")
	}
	if seesGroup(t, db, "ann", EveryoneID) {
		t.Fatal("ann may name Everyone in Same group")
	}
	g := mustGroup(t, db, "Crew", "ann", "ben")
	if !sees(t, db, "ann", "ben") || !slices.Equal(peopleOf(t, db, "ann"), []string{"ben"}) {
		t.Fatal("ann does not see ben in a group they share")
	}
	if !seesGroup(t, db, "ann", g.ID) {
		t.Fatal("ann may not name her own group")
	}
	if seesGroup(t, db, "ann", EveryoneID) {
		t.Fatal("ann may name Everyone in Same group")
	}
	_, groups, err := db.People(mustUserRow(t, db, "ann"), "", 0)
	if err != nil || !slices.Equal(groupIDs(groups), []string{g.ID}) {
		t.Fatalf("ann's groups = %v, %v", groupIDs(groups), err)
	}
}

func TestEveryoneSeesEveryoneWhoCanSignIn(t *testing.T) {
	db := teamOf(t, WhoEveryone, "ann", "ben", "cat")
	disabled := true
	if _, err := db.UpdateUser("ben", Settings{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	if got := peopleOf(t, db, "ann"); !slices.Equal(got, []string{"adm", "cat"}) {
		t.Fatalf("ann's people = %v, want adm and cat", got)
	}
	if !seesGroup(t, db, "ann", EveryoneID) {
		t.Fatal("ann may not name Everyone in Everyone mode")
	}
	other := mustGroup(t, db, "Other", "cat")
	if seesGroup(t, db, "ann", other.ID) {
		t.Fatal("ann may name a group she is not in")
	}
}

func TestAModeChangeNeverChangesWhatAGrantOpens(t *testing.T) {
	db := teamOf(t, WhoEveryone, "ann", "ben")
	s := mustShare(t, db, CreateOptions{Name: "plans", Owner: "adm"})
	put(t, db, s.ID, by("adm"), toGroup(EveryoneID, Rights{}))
	for _, mode := range []WhoSeesWhom{WhoEveryone, WhoNobody, WhoGroup, WhoEveryone} {
		setMode(t, db, mode)
		if !views(t, db, s.ID, "ben") {
			t.Fatalf("in mode %s ben does not view the share given to Everyone", mode)
		}
		if rows, _ := sharedWith(t, db, SharedQuery{Grantee: "ben"}); len(rows) != 1 || rows[0].Share.ID != s.ID {
			t.Fatalf("in mode %s ben's Shared with me = %v", mode, rows)
		}
	}
}

// A mode change rewrites only the shares reached through a grant someone
// other than the owner added (TestWhoSeesWhomRewritesTheSharesAnotherPersonGranted):
// with none, it writes nothing.
func TestAModeChangeWithNoOtherGranterWritesNothing(t *testing.T) {
	db := teamOf(t, WhoNobody, "ann")
	head := journalHead(t, db)
	setMode(t, db, WhoEveryone)
	if got := journal(t, db, head); len(got) != 0 {
		t.Fatalf("journal after a mode change = %q", got)
	}
	head = journalHead(t, db)
	setMode(t, db, WhoEveryone)
	if got := journal(t, db, head); len(got) != 0 {
		t.Fatalf("setting the same mode wrote %q", got)
	}
	if err := db.SetWhoSeesWhom("teams", at); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("an unknown mode = %v, want ErrBadRequest", err)
	}
	if got, asked := modeOf(t, db); got != WhoEveryone || !asked {
		t.Fatalf("mode = %q asked %v after a refused set", got, asked)
	}
}

func TestEveryAccountIsInEveryone(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, db, `SELECT count(*) FROM groups WHERE id = ? AND builtin = 'everyone' AND enabled = 1`, EveryoneID); n != 1 {
		t.Fatal("a fresh volume has no enabled Everyone")
	}
	if _, _, err := db.CreateUser("adm", "pw-adm", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	g := mustGroup(t, db, "Crew")
	if _, _, err := db.CreateUser("ann", "pw-ann", RoleUser, Settings{Groups: &[]string{g.ID}}); err != nil {
		t.Fatal(err)
	}
	if err := db.write(func(tx *sql.Tx) error {
		_, err := createUser(tx, "ben", "pw-ben", RoleUser, Settings{Groups: &[]string{g.ID}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	p := newProvider(t, db)
	readyProvider(t, db, p.ID)
	bound, _, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID, Identity: Identity{Subject: "U1", DisplayName: "Dee"}}, loginNow)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"adm", "ann", "ben", bound.Username}
	slices.Sort(want)
	if got := members(t, db); len(got) != len(want) {
		t.Fatalf("Everyone holds %v, want %v", got, want)
	}
	for _, u := range want {
		if !members(t, db)[u] {
			t.Fatalf("%s is not in Everyone", u)
		}
	}
	if n := countRows(t, db, `SELECT count(*) FROM group_members WHERE group_id = ? AND username = 'ann'`, g.ID); n != 1 {
		t.Fatal("ann is not in the group she was created in")
	}
	if _, err := db.UpdateUser("ann", Settings{Groups: &[]string{}}); err != nil {
		t.Fatal(err)
	}
	if !members(t, db)["ann"] {
		t.Fatal("setting ann's groups to none took her out of Everyone")
	}

	seedUsers(t, db, "cat")
	execRaw(t, db, `DELETE FROM group_members WHERE group_id = ? AND username = 'cat'`, EveryoneID)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if !members(t, db)["cat"] {
		t.Fatal("the serving open did not put cat in Everyone")
	}
}

func TestThePreviousReleaseKeepsTheModeAndItsAccountsJoinEveryone(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.CreateUser("adm", "pw-adm", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	setMode(t, db, WhoEveryone)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	prev, err := prevrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", prevrelease.Version, err)
	}
	if v, ok, err := prev.Setting(whoSeesWhomSetting); err != nil || !ok || v != string(WhoEveryone) {
		t.Fatalf("server %s reads the setting as %q %v %v", prevrelease.Version, v, ok, err)
	}
	if _, err := prev.CreateUser("dan", "pw-dan", prevrelease.RoleUser, prevrelease.Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := prev.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got, _ := modeOf(t, db); got != WhoEveryone {
		t.Fatalf("mode after the previous release served the volume = %q", got)
	}
	if got := members(t, db); !got["adm"] || !got["dan"] {
		t.Fatalf("Everyone holds %v, want adm and dan", got)
	}
}

func TestTheSecondAccountAsksOnce(t *testing.T) {
	db := openTest(t)
	if _, asked, err := db.CreateUser("adm", "pw-adm", RoleAdmin, Settings{}); err != nil || asked {
		t.Fatalf("the first account: asked %v, %v", asked, err)
	}
	if _, asked := modeOf(t, db); asked {
		t.Fatal("one account wrote the setting")
	}
	if !createAsking(t, db, "ann") {
		t.Fatal("the second account did not ask")
	}
	if mode, asked := modeOf(t, db); mode != WhoNobody || !asked {
		t.Fatalf("after the question the setting is %q asked %v, want nobody written", mode, asked)
	}
	if createAsking(t, db, "ben") {
		t.Fatal("the third account asked")
	}
	for _, u := range []string{"ben", "ann"} {
		if err := db.DeleteUser(u); err != nil {
			t.Fatal(err)
		}
	}
	if createAsking(t, db, "cat") {
		t.Fatal("going from one account to two again asked again")
	}
}

func TestAnExistingTeamIsNeverAsked(t *testing.T) {
	db := teamOf(t, "", "ann")
	if createAsking(t, db, "cat") {
		t.Fatal("a server that already had two accounts asked")
	}
	if mode, asked := modeOf(t, db); mode != WhoNobody || asked {
		t.Fatalf("setting = %q asked %v, want absent", mode, asked)
	}
}

func TestTwoConcurrentCreatesAskAtMostOnce(t *testing.T) {
	db := openTest(t)
	if _, _, err := db.CreateUser("adm", "pw-adm", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	asked := make([]bool, 2)
	errs := make([]error, 2)
	for i, name := range []string{"ann", "ben"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, asked[i], errs[i] = db.CreateUser(name, "pw-"+name, RoleUser, Settings{})
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if asked[0] == asked[1] {
		t.Fatalf("asked = %v, want exactly one", asked)
	}
}

func TestEveryoneCannotBeLeftOrSwitched(t *testing.T) {
	db := teamOf(t, WhoEveryone, "ann")
	if err := db.RemoveGroupMember(EveryoneID, "ann", at); !errors.Is(err, ErrBuiltinGroup) {
		t.Fatalf("removing a member of Everyone = %v, want ErrBuiltinGroup", err)
	}
	if !members(t, db)["ann"] {
		t.Fatal("ann left Everyone")
	}
}

// The question's Yes writes everyone only while the setting still reads
// nobody: a mode someone chose after the question stays as they chose it.
func TestTheAnswerAppliesOnlyWhileNobody(t *testing.T) {
	db := openTest(t)
	now := time.Now()
	if err := db.SetWhoSeesWhom(WhoNobody, now); err != nil {
		t.Fatal(err)
	}
	if changed, err := db.AnswerWhoSeesWhom(now); err != nil || !changed {
		t.Fatalf("the answer over nobody: changed %v, %v", changed, err)
	}
	if mode, _ := modeOf(t, db); mode != WhoEveryone {
		t.Fatalf("after the answer the mode is %q, want everyone", mode)
	}
	for _, mode := range []WhoSeesWhom{WhoGroup, WhoEveryone} {
		if err := db.SetWhoSeesWhom(mode, now); err != nil {
			t.Fatal(err)
		}
		if changed, err := db.AnswerWhoSeesWhom(now); err != nil || changed {
			t.Fatalf("the answer over %s: changed %v, %v, want unchanged", mode, changed, err)
		}
		if got, _ := modeOf(t, db); got != mode {
			t.Fatalf("the answer over %s left %q", mode, got)
		}
	}
}
