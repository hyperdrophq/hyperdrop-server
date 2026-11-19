package metadb

import (
	"errors"
	"slices"
	"testing"

	"hyperdrop/server/internal/metadb/prevrelease"
)

func teamsOn(t *testing.T, db *DB) bool {
	t.Helper()
	on, err := db.TeamsOn()
	if err != nil {
		t.Fatal(err)
	}
	return on
}

func everyoneMembers(t *testing.T, db *DB) []string {
	t.Helper()
	rows, err := db.w.Query(`SELECT username FROM group_members WHERE group_id = ? ORDER BY username`, EveryoneID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			t.Fatal(err)
		}
		out = append(out, u)
	}
	return out
}

func teamsFixture(t *testing.T) *DB {
	t.Helper()
	db := openTest(t)
	if _, err := db.CreateUser("root", "pw-root", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	seedUsers(t, db, "alice", "bob", "carol")
	return db
}

func TestAnUpgradedServerHasTeamsOff(t *testing.T) {
	fresh := openTest(t)
	if teamsOn(t, fresh) {
		t.Fatal("a fresh volume has Teams on")
	}
	dir, _ := olderVolume(t)
	upgraded, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	if teamsOn(t, upgraded) {
		t.Fatal("an older volume has Teams on")
	}
	for _, db := range []*DB{fresh, upgraded} {
		if n := countRows(t, db, `SELECT count(*) FROM groups`); n != 0 {
			t.Fatalf("a volume with Teams off holds %d groups", n)
		}
	}
}

func TestTurningTeamsOnAddsOnlyTheTickedAccounts(t *testing.T) {
	db := teamsFixture(t)
	if err := db.TurnTeamsOn(false, []string{"alice", "bob"}, "root", at); err != nil {
		t.Fatal(err)
	}
	if !teamsOn(t, db) {
		t.Fatal("Teams is off after turning it on")
	}
	if got := everyoneMembers(t, db); !slices.Equal(got, []string{"alice", "bob", "root"}) {
		t.Fatalf("Everyone holds %v, want alice, bob and the admin", got)
	}
	if n := countRows(t, db, `SELECT count(*) FROM groups WHERE id = ? AND enabled = 0`, EveryoneID); n != 1 {
		t.Fatalf("Everyone is not a disabled row (%d)", n)
	}
	if n := countRows(t, db, `SELECT count(*) FROM group_members WHERE username = 'carol'`); n != 0 {
		t.Fatal("an unticked account is a member")
	}
}

func TestTurningTeamsOnRefusesAnUnknownAccount(t *testing.T) {
	db := teamsFixture(t)
	err := db.TurnTeamsOn(true, []string{"alice", "nobody"}, "root", at)
	if !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("TurnTeamsOn with an unknown account = %v, want ErrUserNotFound", err)
	}
	if teamsOn(t, db) {
		t.Fatal("Teams is on after a refused call")
	}
	if n := countRows(t, db, `SELECT count(*) FROM groups`) + countRows(t, db, `SELECT count(*) FROM group_members`); n != 0 {
		t.Fatalf("a refused call wrote %d rows", n)
	}
}

func TestTurningTeamsOnAgainKeepsMembersAndTheEveryoneSwitch(t *testing.T) {
	db := teamsFixture(t)
	if err := db.TurnTeamsOn(true, []string{"alice"}, "root", at); err != nil {
		t.Fatal(err)
	}
	if _, err := db.w.Exec(`UPDATE groups SET enabled = 0 WHERE id = ?`, EveryoneID); err != nil {
		t.Fatal(err)
	}
	if err := db.TurnTeamsOn(true, []string{"bob"}, "root", at); err != nil {
		t.Fatal(err)
	}
	if !teamsOn(t, db) {
		t.Fatal("Teams is off after turning it on again")
	}
	if got := everyoneMembers(t, db); !slices.Equal(got, []string{"alice", "bob", "root"}) {
		t.Fatalf("Everyone holds %v, want alice, bob and the admin", got)
	}
	if n := countRows(t, db, `SELECT count(*) FROM groups WHERE id = ? AND enabled = 0`, EveryoneID); n != 1 {
		t.Fatal("turning on again changed Everyone's switch")
	}
}

func enableProvider(t *testing.T, db *DB, on int) {
	t.Helper()
	if _, err := db.w.Exec(`INSERT INTO login_providers (id, kind, label, issuer, default_quota_bytes, enabled, created_at)
		VALUES ('p1', 'slack', 'Slack', 'https://slack.com', 0, ?, 1)`, on); err != nil {
		t.Fatal(err)
	}
}

func TestTeamsOffIsRefusedWhileAProviderIsOn(t *testing.T) {
	db := teamsFixture(t)
	if err := db.TurnTeamsOn(true, nil, "root", at); err != nil {
		t.Fatal(err)
	}
	enableProvider(t, db, 1)
	if err := db.TurnTeamsOff(at); !errors.Is(err, ErrProviderOn) {
		t.Fatalf("TurnTeamsOff with a provider on = %v, want ErrProviderOn", err)
	}
	if !teamsOn(t, db) {
		t.Fatal("a refused call turned Teams off")
	}
	if _, err := db.w.Exec(`UPDATE login_providers SET enabled = 0`); err != nil {
		t.Fatal(err)
	}
	if err := db.TurnTeamsOff(at); err != nil {
		t.Fatalf("TurnTeamsOff with the provider off: %v", err)
	}
	if teamsOn(t, db) {
		t.Fatal("Teams is still on")
	}
}

func TestTeamsOffKeepsEveryRowAndBumpsEveryShare(t *testing.T) {
	db := teamsFixture(t)
	if err := db.TurnTeamsOn(true, []string{"alice", "bob"}, "root", at); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, name := range []string{"one", "two"} {
		d, err := db.CreateShare(CreateOptions{Name: name, Owner: "alice"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, d.ID)
	}
	if _, err := db.w.Exec(`UPDATE shares SET grant_gen = 3 WHERE id = ?`, ids[1]); err != nil {
		t.Fatal(err)
	}
	counts := func() [3]int {
		return [3]int{countRows(t, db, `SELECT count(*) FROM users`), countRows(t, db, `SELECT count(*) FROM groups`),
			countRows(t, db, `SELECT count(*) FROM group_members`)}
	}
	before := counts()
	if err := db.TurnTeamsOff(at); err != nil {
		t.Fatal(err)
	}
	if after := counts(); after != before {
		t.Fatalf("rows changed: %v then %v", before, after)
	}
	for id, want := range map[string]int{ids[0]: 1, ids[1]: 4} {
		if n := countRows(t, db, `SELECT COALESCE(grant_gen, 0) FROM shares WHERE id = ?`, id); n != want {
			t.Fatalf("grant_gen of %s = %d, want %d", id, n, want)
		}
	}
}

func TestThePreviousReleaseKeepsTheTeamsSetting(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateUser("root", "pw-root", RoleAdmin, Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := db.TurnTeamsOn(true, nil, "root", at); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	prev, err := prevrelease.Open(dir)
	if err != nil {
		t.Fatalf("server %s serving open: %v", prevrelease.Version, err)
	}
	if v, ok, err := prev.Setting("teams"); err != nil || !ok || v != "1" {
		t.Fatalf("server %s reads the setting as %q %v %v", prevrelease.Version, v, ok, err)
	}
	if err := prev.SetSetting("other", "x"); err != nil {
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
	if !teamsOn(t, db) {
		t.Fatal("Teams reads off after the previous release wrote the volume")
	}
	if n := countRows(t, db, `SELECT count(*) FROM group_members`); n != 1 {
		t.Fatalf("Everyone holds %d members, want 1", n)
	}
}

func TestSeedEveryoneRefusesAClashWithAnotherGroupsName(t *testing.T) {
	db := teamsFixture(t)
	if _, err := db.w.Exec(`INSERT INTO groups (id, name, name_fold, enabled, created_by, created_at)
		VALUES ('g1', 'Everyone', 'everyone', 1, 'root', 1)`); err != nil {
		t.Fatal(err)
	}
	if err := db.TurnTeamsOn(true, nil, "root", at); err == nil {
		t.Fatal("a group already named Everyone did not refuse the switch")
	}
	if teamsOn(t, db) {
		t.Fatal("the refused call left Teams on")
	}
}

func TestTurningTeamsOffWhenAlreadyOffChangesNothing(t *testing.T) {
	db := teamsFixture(t)
	d, err := db.CreateShare(CreateOptions{Name: "one", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.TurnTeamsOff(at); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, db, `SELECT count(*) FROM shares WHERE id = ? AND grant_gen IS NULL`, d.ID); n != 1 {
		t.Fatal("turning off an off server rewrote a share")
	}
}

func TestTheTeamsSwitchResetsTheFeedsOfThePeopleItTouches(t *testing.T) {
	db := teamsFixture(t)
	if err := db.TurnTeamsOn(true, []string{"alice"}, "root", at); err != nil {
		t.Fatal(err)
	}
	s := mustShare(t, db, CreateOptions{Name: "plans", Owner: "root"})
	direct := mustShare(t, db, CreateOptions{Name: "direct", Owner: "alice"})
	grantToGroup(t, db, s.ID, EveryoneID)
	execRaw(t, db, `INSERT INTO share_user_grants(share_id, username, can_add, can_edit, can_delete, can_share, granted_by, granted_at)
		VALUES(?, 'carol', 0, 0, 0, 0, 'alice', 1)`, direct.ID)

	head := journalHead(t, db)
	if err := db.TurnTeamsOn(true, []string{"bob"}, "root", at); err != nil {
		t.Fatal(err)
	}
	if got := journal(t, db, head); !slices.Equal(got, []string{"bob " + s.ID + " grant"}) {
		t.Fatalf("journal after bob joined through the switch = %q", got)
	}

	head = journalHead(t, db)
	if err := db.TurnTeamsOff(at); err != nil {
		t.Fatal(err)
	}
	resets := []string{"alice  reset", "bob  reset", "carol  reset", "root  reset"}
	if got := journal(t, db, head); !slices.Equal(got, resets) {
		t.Fatalf("journal after Teams off = %q, want %q", got, resets)
	}

	head = journalHead(t, db)
	if err := db.TurnTeamsOn(true, nil, "root", at); err != nil {
		t.Fatal(err)
	}
	if got := journal(t, db, head); !slices.Equal(got, resets) {
		t.Fatalf("journal after Teams on again = %q, want %q", got, resets)
	}
}

func TestJoiningADisabledEveryoneThroughTheSwitchAnnouncesNothing(t *testing.T) {
	db := teamsFixture(t)
	if err := db.TurnTeamsOn(false, []string{"alice"}, "root", at); err != nil {
		t.Fatal(err)
	}
	s := mustShare(t, db, CreateOptions{Name: "plans", Owner: "root"})
	grantToGroup(t, db, s.ID, EveryoneID)
	head := journalHead(t, db)
	if err := db.TurnTeamsOn(false, []string{"bob"}, "root", at); err != nil {
		t.Fatal(err)
	}
	if got := journal(t, db, head); len(got) != 0 {
		t.Fatalf("joining a disabled Everyone wrote %q", got)
	}
}
