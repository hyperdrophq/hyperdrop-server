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
		if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U-" + n, Username: n}, true, false, loginNow); err != nil {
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
	execRaw(t, db, `UPDATE login_providers SET enabled = 1 WHERE id = ?`, p.ID)
	admin, _, err := db.CreateUser("root", "a-long-password", RoleAdmin, Settings{})
	if err != nil {
		t.Fatal(err)
	}
	mustUser(t, db, "anna")
	for _, n := range []string{"root", "anna"} {
		if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U-" + n, Username: n}, true, false, loginNow); err != nil {
			t.Fatal(err)
		}
		signedIn(t, db, n)
	}
	revoked, err := db.RecordChecks(p.ID, []CheckResult{{Subject: "U-root", Status: "guest"}, {Subject: "U-anna", Status: "guest"}},
		loginNow.Add(time.Hour))
	if err != nil || revoked != 1 {
		t.Fatalf("RecordChecks = %d, %v; want anna alone signed out", revoked, err)
	}
	u, err := db.User("root")
	if err != nil {
		t.Fatal(err)
	}
	if u.PasswordHash != admin.PasswordHash || !u.IsAdmin() || len(u.Tokens) != 2 {
		t.Fatalf("the administrator after the check: password kept %v, admin %v, %d tokens; want both sessions the login did not sign in kept",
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
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U1", Username: "anna"}, true, false, loginNow); err != nil {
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

func TestALeaverIsSignedOutOnce(t *testing.T) {
	db := teamsServer(t, true)
	p := newProvider(t, db)
	for _, n := range []string{"bob", "carol"} {
		if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U-" + n, Username: n}, true, false, loginNow); err != nil {
			t.Fatal(err)
		}
	}
	signedIn(t, db, "bob")
	s := mustShare(t, db, CreateOptions{Name: "plans", Owner: "root"})
	grantToGroup(t, db, s.ID, EveryoneID)
	gone := []CheckResult{{Subject: "U-bob", Status: "deactivated"}, {Subject: "U-carol", Status: "deactivated"}}

	first := loginNow.Add(time.Hour)
	revoked, err := db.RecordChecks(p.ID, gone, first)
	if err != nil {
		t.Fatal(err)
	}
	if revoked != 1 || grantGen(t, db, s.ID) != 1 || providerTokenCount(t, db, "bob") != 0 {
		t.Fatalf("first run: revoked %d, grant_gen %d, bob holds %d; want bob alone signed out, carol (signed in nowhere) not counted",
			revoked, grantGen(t, db, s.ID), providerTokenCount(t, db, "bob"))
	}
	if id, err := db.IdentityOf("carol"); err != nil || id.LastCheck != "deactivated" || id.LastCheckAt == nil || !id.LastCheckAt.Equal(first) {
		t.Fatalf("the leaver signed in nowhere is not recorded: %+v, %v", id, err)
	}

	second := loginNow.Add(25 * time.Hour)
	revoked, err = db.RecordChecks(p.ID, gone, second)
	if err != nil {
		t.Fatal(err)
	}
	if revoked != 0 || grantGen(t, db, s.ID) != 1 {
		t.Fatalf("second run: revoked %d, grant_gen %d; want nothing ended again", revoked, grantGen(t, db, s.ID))
	}
	for _, n := range []string{"bob", "carol"} {
		if id, err := db.IdentityOf(n); err != nil || id.LastCheckAt == nil || !id.LastCheckAt.Equal(second) {
			t.Fatalf("%s's check did not move on the second run: %+v, %v", n, id, err)
		}
	}
}

func TestAnUnfinishedRunCountsTowardTheSixty(t *testing.T) {
	db := openTest(t)
	p := newProvider(t, db)
	for i := range 70 {
		if _, err := db.StartSync(p.ID, loginNow.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if n := countRows(t, db, `SELECT count(*) FROM login_syncs`); n != 60 {
		t.Fatalf("%d runs kept after 70 that never finished, want 60", n)
	}
	runs, err := db.SyncRuns(p.ID, 0)
	if err != nil || len(runs) != 60 || !runs[59].StartedAt.Equal(loginNow.Add(10*time.Hour)) {
		t.Fatalf("SyncRuns = %d runs, %v", len(runs), err)
	}
}

// methods maps each of name's tokens to "<kind>/<sign_in_method>".
func methods(t *testing.T, db *DB, name string) []string {
	t.Helper()
	u, err := db.User(name)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, tok := range u.Tokens {
		out = append(out, tok.Kind+"/"+tok.SignInMethod)
	}
	slices.Sort(out)
	return out
}

func TestALeaverAdminLosesOnlyWhatTheLoginSignedIn(t *testing.T) {
	db := teamsServer(t, true)
	p := provisioned(t, db)
	if _, err := db.SetProviderEnabled(p.ID, true, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	root, err := db.User("root")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U-root", Username: "root"}, true, false, loginNow); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := db.MintWebSessionIfPasswordIs("root", "Safari", root.PasswordHash, "", false, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MintToken("root", "Mac"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.MintWebSessionForIdentity(IdentitySignIn{ProviderID: p.ID, Subject: "U-root", Username: "root", Label: "Firefox"}, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.MintProviderSignInAs(ProviderSignIn{Username: "root", ProviderID: p.ID, Subject: "U-root", Label: "Laptop", Platform: "macos"}, now); err != nil {
		t.Fatal(err)
	}
	if got, want := methods(t, db, "root"), []string{"/", "/provider", "web/password", "web/provider"}; !slices.Equal(got, want) {
		t.Fatalf("root's tokens = %q, want %q", got, want)
	}
	g := mustGroup(t, db, "Admins", "root")
	s := mustShare(t, db, CreateOptions{Name: "plans", Owner: "alice"})
	grantToGroup(t, db, s.ID, g.ID)

	revoked, err := db.RecordChecks(p.ID, []CheckResult{{Subject: "U-root", Status: "deactivated"}}, loginNow.Add(time.Hour))
	if err != nil || revoked != 1 {
		t.Fatalf("RecordChecks = %d, %v; want the administrator counted once", revoked, err)
	}
	if got, want := methods(t, db, "root"), []string{"/", "web/password"}; !slices.Equal(got, want) {
		t.Fatalf("root's tokens after the check = %q, want the password ones %q", got, want)
	}
	if n := grantGen(t, db, s.ID); n != 1 {
		t.Fatalf("grant_gen = %d, want 1", n)
	}
	if u, err := db.User("root"); err != nil || u.PasswordHash != root.PasswordHash || !u.IsAdmin() {
		t.Fatalf("the administrator's password or role changed: %v", err)
	}
}

func TestALeaverAdminWithOnlyPasswordSessionsKeepsThem(t *testing.T) {
	db := teamsServer(t, true)
	p := newProvider(t, db)
	root, err := db.User("root")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U-root", Username: "root"}, true, false, loginNow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MintWebSessionIfPasswordIs("root", "Safari", root.PasswordHash, "", false, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MintToken("root", "Mac"); err != nil {
		t.Fatal(err)
	}
	g := mustGroup(t, db, "Admins", "root")
	s := mustShare(t, db, CreateOptions{Name: "plans", Owner: "alice"})
	grantToGroup(t, db, s.ID, g.ID)
	when := loginNow.Add(time.Hour)
	revoked, err := db.RecordChecks(p.ID, []CheckResult{{Subject: "U-root", Status: "deactivated"}}, when)
	if err != nil || revoked != 0 {
		t.Fatalf("RecordChecks = %d, %v; want nothing ended", revoked, err)
	}
	if got := methods(t, db, "root"); len(got) != 2 || grantGen(t, db, s.ID) != 0 {
		t.Fatalf("root's tokens = %q, grant_gen %d; want both kept and no bump", got, grantGen(t, db, s.ID))
	}
	if id, err := db.IdentityOf("root"); err != nil || id.LastCheck != "deactivated" || id.LastCheckAt == nil || !id.LastCheckAt.Equal(when) {
		t.Fatalf("the administrator's check is not recorded: %+v, %v", id, err)
	}
}

func TestACompanyLoginWebSessionIsStampedAndEnds(t *testing.T) {
	db := teamsServer(t, true)
	p := newProvider(t, db)
	readyProvider(t, db, p.ID)
	u, raw, err := db.CreateBoundAccount(NewBoundAccount{ProviderID: p.ID,
		Identity: Identity{Subject: "U-new", DisplayName: "Nina New"}, Session: &NewWebSession{Label: "Safari"}}, time.Now())
	if err != nil || raw == "" {
		t.Fatalf("CreateBoundAccount = %v, session %q", err, raw)
	}
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U-bob", Username: "bob"}, true, false, loginNow); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.MintWebSessionForIdentity(IdentitySignIn{ProviderID: p.ID, Subject: "U-bob", Username: "bob", Label: "Firefox"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MintToken("bob", "Mac"); err != nil {
		t.Fatal(err)
	}
	if got := methods(t, db, u.Username); !slices.Equal(got, []string{"web/provider"}) {
		t.Fatalf("the new account's session = %q, want web/provider", got)
	}
	if got := methods(t, db, "bob"); !slices.Equal(got, []string{"/", "web/provider"}) {
		t.Fatalf("bob's tokens = %q", got)
	}
	revoked, err := db.RecordChecks(p.ID, []CheckResult{{Subject: "U-new", Status: "deactivated"}, {Subject: "U-bob", Status: "guest"}},
		loginNow.Add(time.Hour))
	if err != nil || revoked != 2 {
		t.Fatalf("RecordChecks = %d, %v", revoked, err)
	}
	if n := providerTokenCount(t, db, u.Username) + providerTokenCount(t, db, "bob"); n != 0 {
		t.Fatalf("%d tokens left; an ordinary account loses every one", n)
	}
}

// RecordCheckEnded says whether the answer ended anything: a leaver who
// holds a token is signed out and counted, and the same answer again finds
// nothing to end.
func TestRecordCheckEndedSaysWhatItEnded(t *testing.T) {
	db := teamsServer(t, true)
	p := newProvider(t, db)
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U-bob", Username: "bob"}, true, false, loginNow); err != nil {
		t.Fatal(err)
	}
	signedIn(t, db, "bob")
	for i, want := range []bool{true, false} {
		ended, err := db.RecordCheckEnded(p.ID, "U-bob", "deactivated", true, loginNow.Add(time.Duration(i+1)*time.Hour))
		if err != nil || ended != want {
			t.Fatalf("answer %d: ended = %v, %v; want %v", i+1, ended, err, want)
		}
	}
	if ended, err := db.RecordCheckEnded(p.ID, "U-nobody", "deactivated", true, loginNow); !errors.Is(err, ErrNoSuchIdentity) || ended {
		t.Fatalf("an unbound subject = %v, %v; want ErrNoSuchIdentity", ended, err)
	}
}

// An administrator is due a membership check only while the company login
// signed them in somewhere: a password session ends at no check, so asking
// about it would ask for ever. Anyone else is due with any sign-in.
func TestAnAdministratorIsDueOnlyWithACompanyLoginSession(t *testing.T) {
	db := teamsServer(t, true)
	p := newProvider(t, db)
	readyProvider(t, db, p.ID)
	root, err := db.User("root")
	if err != nil {
		t.Fatal(err)
	}
	for name, subject := range map[string]string{"root": "U-root", "bob": "U-bob"} {
		if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: subject, Username: name}, name != "root", false, loginNow); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	if _, err := db.MintWebSessionIfPasswordIs("root", "Safari", root.PasswordHash, "", false, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MintToken("root", "Mac"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MintToken("bob", "Mac"); err != nil {
		t.Fatal(err)
	}
	dueNames := func() []string {
		t.Helper()
		due, err := db.DueForCheck(p.ID, now, 10)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, id := range due {
			out = append(out, id.Username)
		}
		return out
	}
	if got := dueNames(); !slices.Equal(got, []string{"bob"}) {
		t.Fatalf("due with the administrator signed in by password = %q, want [bob]", got)
	}
	if _, _, err := db.MintWebSessionForIdentity(IdentitySignIn{ProviderID: p.ID, Subject: "U-root", Username: "root", Label: "Firefox"}, now); err != nil {
		t.Fatal(err)
	}
	if got := dueNames(); !slices.Equal(got, []string{"bob", "root"}) {
		t.Fatalf("due with the administrator signed in by the login = %q, want [bob root]", got)
	}
}

// SignedInSubjects names the bound people a non-member answer would end
// something for, by RecordCheck's own rule: any token of an ordinary
// account, and of an administrator only a company-login one.
func TestSignedInSubjectsFollowsTheRevocationRule(t *testing.T) {
	db := teamsServer(t, true)
	p := provisioned(t, db)
	if _, err := db.SetProviderEnabled(p.ID, true, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	root, err := db.User("root")
	if err != nil {
		t.Fatal(err)
	}
	for name, subject := range map[string]string{"root": "U-root", "bob": "U-bob", "carol": "U-carol"} {
		if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: subject, Username: name}, name != "root", false, loginNow); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	if _, err := db.MintWebSessionIfPasswordIs("root", "Safari", root.PasswordHash, "", false, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MintToken("bob", "Mac"); err != nil {
		t.Fatal(err)
	}
	held := func() []string {
		t.Helper()
		m, err := db.SignedInSubjects(p.ID)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for s, ok := range m {
			if ok {
				out = append(out, s)
			}
		}
		slices.Sort(out)
		return out
	}
	if got := held(); !slices.Equal(got, []string{"U-bob"}) {
		t.Fatalf("signed in = %q, want [U-bob] (the administrator holds a password session alone, carol nothing)", got)
	}
	if _, _, err := db.MintProviderSignInAs(ProviderSignIn{Username: "root", ProviderID: p.ID, Subject: "U-root",
		Label: "Laptop", Platform: "macos", FactorPassed: true}, now); err != nil {
		t.Fatal(err)
	}
	if got := held(); !slices.Equal(got, []string{"U-bob", "U-root"}) {
		t.Fatalf("signed in = %q, want [U-bob U-root]", got)
	}
	// What it names is exactly what a non-member answer ends.
	for _, s := range []string{"U-bob", "U-root", "U-carol"} {
		ended, err := db.RecordCheckEnded(p.ID, s, "deactivated", true, now)
		if err != nil || ended != (s != "U-carol") {
			t.Fatalf("%s: ended = %v, %v", s, ended, err)
		}
	}
	if got := held(); len(got) != 0 {
		t.Fatalf("signed in after the answers = %q, want none", got)
	}
}

// A batch read before a newer answer was recorded (a sign-in that asked the
// directory while a sync was reading it) leaves that answer and the
// sign-in it let in alone.
func TestRecordChecksSkipsAnAnswerOlderThanTheRecordedOne(t *testing.T) {
	db := teamsServer(t, true)
	p := newProvider(t, db)
	if err := db.BindIdentity(Identity{ProviderID: p.ID, Subject: "U-bob", Username: "bob"}, true, false, loginNow); err != nil {
		t.Fatal(err)
	}
	listed := loginNow.Add(time.Hour)
	signedInAt := listed.Add(time.Minute)
	if err := db.RecordCheck(p.ID, "U-bob", "member", false, signedInAt); err != nil {
		t.Fatal(err)
	}
	signedIn(t, db, "bob")
	revoked, err := db.RecordChecks(p.ID, []CheckResult{{Subject: "U-bob", Status: "deactivated"}}, listed)
	if err != nil || revoked != 0 {
		t.Fatalf("RecordChecks = %d, %v; want the newer answer kept", revoked, err)
	}
	if id, err := db.IdentityOf("bob"); err != nil || id.LastCheck != "member" || !id.LastCheckAt.Equal(signedInAt) {
		t.Fatalf("bob's check = %+v, %v; want the member answer at the sign-in", id, err)
	}
	if n := len(methods(t, db, "bob")); n != 2 {
		t.Fatalf("bob holds %d tokens, want both kept", n)
	}
	// An answer as new as the recorded one, or newer, is recorded.
	if revoked, err := db.RecordChecks(p.ID, []CheckResult{{Subject: "U-bob", Status: "deactivated"}}, signedInAt); err != nil || revoked != 1 {
		t.Fatalf("RecordChecks at the recorded moment = %d, %v; want bob signed out", revoked, err)
	}
}
