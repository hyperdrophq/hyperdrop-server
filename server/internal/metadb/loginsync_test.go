package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

// signedIn gives name a device token and a web session.
func signedIn(t *testing.T, db *DB, name string) {
	t.Helper()
	if _, err := db.MintToken(name, "Mac"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MintWebSession(name, "Safari", false, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestRecordChecksRevokesOnlyNonMembers(t *testing.T) {
	db := teamsServer(t, true)
	p := newProvider(t, db)
	for _, n := range []string{"alice", "bob", "carol"} {
		if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U-" + n, Username: n}, true, loginNow); err != nil {
			t.Fatal(err)
		}
		signedIn(t, db, n)
	}
	reached := mustShare(t, db, CreateOptions{Name: "plans", Owner: "root"})
	grantToGroup(t, db, reached.ID, EveryoneID)
	owned := mustShare(t, db, CreateOptions{Name: "bob's", Owner: "bob"})
	before := grantGen(t, db, reached.ID)

	ids, err := db.IdentitiesOf(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	var subjects []string
	for _, id := range ids {
		subjects = append(subjects, id.Subject)
	}
	if !slices.Equal(subjects, []string{"U-alice", "U-bob", "U-carol"}) {
		t.Fatalf("IdentitiesOf = %v", subjects)
	}

	when := loginNow.Add(time.Hour)
	revoked, err := db.RecordChecks(p.ID, []CheckResult{
		{Subject: "U-alice", Status: "member"},
		{Subject: "U-bob", Status: "deactivated"},
		{Subject: "U-carol", Status: "not_in_tenant"},
		{Subject: "U-gone", Status: "deactivated"},
	}, when)
	if err != nil {
		t.Fatal(err)
	}
	if revoked != 2 {
		t.Fatalf("revoked = %d, want 2", revoked)
	}
	for name, want := range map[string]int{"alice": 2, "bob": 0, "carol": 0} {
		if n := providerTokenCount(t, db, name); n != want {
			t.Fatalf("%s holds %d tokens and sessions, want %d", name, n, want)
		}
	}
	for name, status := range map[string]string{"alice": "member", "bob": "deactivated", "carol": "not_in_tenant"} {
		id, err := db.IdentityOf(name)
		if err != nil {
			t.Fatal(err)
		}
		if id.LastCheck != status || id.LastCheckAt == nil || !id.LastCheckAt.Equal(when) {
			t.Fatalf("%s's identity = %+v, want %s at %v", name, id, status, when)
		}
		if u, err := db.User(name); err != nil || !u.Active(when) {
			t.Fatalf("%s after the check: %+v, %v", name, u, err)
		}
	}
	if _, err := db.Share(owned.ID); err != nil {
		t.Fatalf("the leaver's share: %v", err)
	}
	if a, err := db.AccessOf(reached.ID, "bob"); err != nil || !a.View {
		t.Fatalf("the leaver's grant through Everyone: %+v, %v", a, err)
	}
	if got := grantGen(t, db, reached.ID); got != before+2 {
		t.Fatalf("grant_gen = %d, want %d: each revoke ends the cookies of the shares the account reaches, as RecordCheck does",
			got, before+2)
	}
}

func TestRecordChecksLeavesAdminPasswords(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	admin, err := db.CreateUser("root", "a-long-password", RoleAdmin, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	mustUser(t, db, "anna")
	for _, n := range []string{"root", "anna"} {
		if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U-" + n, Username: n}, true, loginNow); err != nil {
			t.Fatal(err)
		}
		signedIn(t, db, n)
	}
	revoked, err := db.RecordChecks(p.ID, []CheckResult{{Subject: "U-root", Status: "guest"}, {Subject: "U-anna", Status: "guest"}},
		loginNow.Add(time.Hour))
	if err != nil || revoked != 2 {
		t.Fatalf("RecordChecks = %d, %v", revoked, err)
	}
	u, err := db.User("root")
	if err != nil {
		t.Fatal(err)
	}
	if u.PasswordHash != admin.PasswordHash || !u.IsAdmin() || len(u.Tokens) != 0 {
		t.Fatalf("the administrator after the check: password kept %v, admin %v, %d tokens",
			u.PasswordHash == admin.PasswordHash, u.IsAdmin(), len(u.Tokens))
	}
	if u, err := db.User("anna"); err != nil || !u.SlackOnly() || len(u.Tokens) != 0 {
		t.Fatalf("the provider-only account after the check: %+v, %v", u, err)
	}
}

func TestRecordChecksSkipsAStatusItDoesNotKnow(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	mustUser(t, db, "anna")
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "anna"}, true, loginNow); err != nil {
		t.Fatal(err)
	}
	signedIn(t, db, "anna")
	for _, status := range []string{"unknown", "bot", "", "Member"} {
		revoked, err := db.RecordChecks(p.ID, []CheckResult{{Subject: "U1", Status: status}}, loginNow.Add(time.Hour))
		if err != nil || revoked != 0 {
			t.Fatalf("status %q: RecordChecks = %d, %v", status, revoked, err)
		}
		if n := providerTokenCount(t, db, "anna"); n != 2 {
			t.Fatalf("status %q signed anna out", status)
		}
		if id, err := db.IdentityOf("anna"); err != nil || id.LastCheckAt != nil || id.LastCheck != "" {
			t.Fatalf("status %q was recorded: %+v, %v", status, id, err)
		}
	}
}

func TestRecordChecksWritesFiveHundredRowsPerTransaction(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	if err := db.write(func(tx *sql.Tx) error {
		for i := range 1201 {
			name := fmt.Sprintf("u%04d", i)
			if _, err := tx.Exec(`INSERT INTO users(username, password_hash, role, created_at) VALUES(?, '!provider', 'user', 1)`,
				name); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO user_identities(provider_id, subject, username, bound_at) VALUES(?, ?, ?, 1)`,
				p.ID, "S"+name, name); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rs := make([]CheckResult, 1201)
	for i := range rs {
		rs[i] = CheckResult{Subject: fmt.Sprintf("Su%04d", i), Status: "member"}
	}
	writes := db.writeCount()
	if _, err := db.RecordChecks(p.ID, rs, loginNow); err != nil {
		t.Fatal(err)
	}
	if n := db.writeCount() - writes; n != 3 {
		t.Fatalf("1201 results took %d write transactions, want 3", n)
	}
	if n := countRows(t, db, `SELECT count(*) FROM user_identities WHERE last_check = 'member'`); n != 1201 {
		t.Fatalf("%d identities recorded, want 1201", n)
	}
}

func TestMarkPicksSetsAndClears(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	for _, s := range []string{"U1", "U2", "U3"} {
		if _, err := db.PutPick(Pick{ProviderID: p.ID, Subject: s, PickedBy: "root", PickedAt: loginNow}); err != nil {
			t.Fatal(err)
		}
	}
	left := func() map[string]*time.Time {
		t.Helper()
		ps, err := db.Picks(p.ID)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]*time.Time{}
		for _, pk := range ps {
			out[pk.Subject] = pk.LeftAt
		}
		return out
	}
	if got := left(); got["U1"] != nil || got["U2"] != nil || got["U3"] != nil {
		t.Fatalf("a new pick has left: %v", got)
	}
	t1, t2 := loginNow.Add(time.Hour), loginNow.Add(2*time.Hour)
	if err := db.MarkPicks(p.ID, []string{"U1", "U2", "U-none"}, nil, t1); err != nil {
		t.Fatal(err)
	}
	got := left()
	if got["U1"] == nil || !got["U1"].Equal(t1) || got["U2"] == nil || !got["U2"].Equal(t1) || got["U3"] != nil {
		t.Fatalf("after marking U1 and U2 left: %v", got)
	}
	if err := db.MarkPicks(p.ID, []string{"U1"}, []string{"U2", "U3"}, t2); err != nil {
		t.Fatal(err)
	}
	got = left()
	if got["U1"] == nil || !got["U1"].Equal(t1) {
		t.Fatalf("U1 marked left again reads %v, want the first time it left, %v", got["U1"], t1)
	}
	if got["U2"] != nil || got["U3"] != nil {
		t.Fatalf("after U2 came back: %v", got)
	}
	if pk, err := db.PickOf(p.ID, "U1"); err != nil || pk.LeftAt == nil || !pk.LeftAt.Equal(t1) {
		t.Fatalf("PickOf = %+v, %v", pk, err)
	}
	if err := db.MarkPicks("nope", []string{"U1"}, nil, t2); !errors.Is(err, ErrNoSuchProvider) {
		t.Fatalf("an unknown provider = %v, want ErrNoSuchProvider", err)
	}
}

func TestSyncHistoryKeepsSixty(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	if _, err := db.SyncRuns(p.ID, 0); err != nil {
		t.Fatal(err)
	}
	for i := range 65 {
		start := loginNow.Add(time.Duration(i) * time.Hour)
		run, err := db.StartSync(p.ID, start)
		if err != nil {
			t.Fatal(err)
		}
		if run.ProviderID != p.ID || !run.StartedAt.Equal(start) || run.FinishedAt != nil || run.Complete {
			t.Fatalf("a started run = %+v", run)
		}
		if i == 64 {
			break // the newest run stays unfinished
		}
		end := start.Add(time.Minute)
		run.FinishedAt, run.Complete = &end, i%2 == 0
		run.Members, run.SignedOut, run.PicksLeft = 100+i, i, 2*i
		if i%2 == 1 {
			run.Error = fmt.Sprintf("failure %d", i)
		}
		if err := db.FinishSync(run); err != nil {
			t.Fatal(err)
		}
	}
	runs, err := db.SyncRuns(p.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 60 {
		t.Fatalf("%d runs kept, want 60", len(runs))
	}
	if !runs[0].StartedAt.Equal(loginNow.Add(64*time.Hour)) || runs[0].FinishedAt != nil {
		t.Fatalf("the newest run = %+v", runs[0])
	}
	if oldest := runs[59]; !oldest.StartedAt.Equal(loginNow.Add(5 * time.Hour)) {
		t.Fatalf("the oldest run kept started %v, want %v", oldest.StartedAt, loginNow.Add(5*time.Hour))
	}
	r := runs[1] // the run started at hour 63
	if !r.StartedAt.Equal(loginNow.Add(63*time.Hour)) || r.FinishedAt == nil || !r.FinishedAt.Equal(loginNow.Add(63*time.Hour+time.Minute)) ||
		r.Complete || r.Members != 163 || r.SignedOut != 63 || r.PicksLeft != 126 || r.Error != "failure 63" {
		t.Fatalf("run 63 reads back as %+v", r)
	}
	if r := runs[2]; !r.Complete || r.Error != "" || r.Members != 162 {
		t.Fatalf("run 62 reads back as %+v", r)
	}
	if few, err := db.SyncRuns(p.ID, 3); err != nil || len(few) != 3 || !few[2].StartedAt.Equal(runs[2].StartedAt) {
		t.Fatalf("SyncRuns(3) = %d runs, %v", len(few), err)
	}
	if _, err := db.StartSync("nope", loginNow); !errors.Is(err, ErrNoSuchProvider) {
		t.Fatalf("StartSync for an unknown provider = %v, want ErrNoSuchProvider", err)
	}
	if err := db.FinishSync(SyncRun{ProviderID: p.ID, StartedAt: loginNow.Add(-time.Hour)}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("finishing a run that was never started = %v, want ErrNotFound", err)
	}
}
