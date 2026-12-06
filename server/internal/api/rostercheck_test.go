package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/housekeep"
	"hyperdrop/server/internal/login/slacktest"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/pushrelay"
)

// The membership recheck, the notices a company login sends its admins, and
// what a change of the server's address does to a company login.

// bindTo binds the account name to subject at the login id, the way a
// sign-in binds a non-administrator: the password gives way to the marker.
func bindTo(t *testing.T, f webFixture, id, name, subject string) {
	t.Helper()
	if err := f.db.BindIdentity(metadb.Identity{ProviderID: id, Subject: subject, Username: name}, true, false, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// meCode is what GET /api/me answers the device token tok.
func meCode(t *testing.T, f webFixture, tok string) int {
	t.Helper()
	return doReq(t, f.h, "GET", "/api/me", tok, "").Code
}

// identityOf is the identity the person subject is bound as at the login id.
func identityOf(t *testing.T, f webFixture, id, subject string) metadb.Identity {
	t.Helper()
	idn, err := f.db.IdentityBySubject(id, subject)
	if err != nil {
		t.Fatal(err)
	}
	return idn
}

// unknownSince is when the login id's directory stopped answering, nil
// while it answers.
func unknownSince(t *testing.T, f webFixture, id string) *time.Time {
	t.Helper()
	p, err := f.db.LoginProvider(id)
	if err != nil {
		t.Fatal(err)
	}
	return p.UnknownSince
}

func TestRecheckSignsOutALeaver(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	bindTo(t, f, s.id, "alice", anna.ID)
	now := time.Now()
	_, session, err := f.db.MintWebSessionForIdentity(metadb.IdentitySignIn{ProviderID: s.id, Subject: anna.ID,
		Username: "alice", Label: webSignInLabelPrefix + "test"}, now)
	if err != nil {
		t.Fatal(err)
	}
	rec := doReq(t, f.h, "POST", "/api/shares", f.aliceDevice, `{"name":"report"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("alice's share = %d %s", rec.Code, rec.Body)
	}
	var share struct{ ID string }
	unmarshal(t, rec, &share)
	slug := uploadGetSlugAs(t, f.h, f.aliceDevice, share.ID, "a.txt", "hello")
	if rec := f.req(t, "GET", "/api/me", session, ""); rec.Code != http.StatusOK {
		t.Fatalf("alice's web session before the recheck = %d %s", rec.Code, rec.Body)
	}

	gone := anna
	gone.Deleted = true
	s.fake.AddUser(gone)
	if checked, revoked := f.hd.recheckDue(context.Background(), now); checked != 1 || revoked != 1 {
		t.Fatalf("recheck = %d checked, %d revoked; want 1 and 1", checked, revoked)
	}
	if code := meCode(t, f, f.aliceDevice); code != http.StatusUnauthorized {
		t.Fatalf("alice's device token after the recheck = %d, want 401", code)
	}
	if rec := f.req(t, "GET", "/api/me", session, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("alice's web session after the recheck = %d, want 401", rec.Code)
	}
	if idn := identityOf(t, f, s.id, anna.ID); idn.LastCheck != "deactivated" || idn.LastCheckAt == nil || !idn.LastCheckAt.Equal(now) {
		t.Fatalf("the recorded check = %q at %v, want deactivated at %v", idn.LastCheck, idn.LastCheckAt, now)
	}
	// The account and its links stay.
	if u, err := f.db.User("alice"); err != nil || !u.Active(time.Now()) {
		t.Fatalf("alice after the recheck: %+v, %v", u, err)
	}
	r := httptest.NewRequest("GET", "/download/"+share.ID+"/"+slug, nil)
	r.Host = ShareHost(webAppHost)
	pub := httptest.NewRecorder()
	f.h.ServeHTTP(pub, r)
	if pub.Code != http.StatusOK || pub.Body.String() != "hello" {
		t.Fatalf("alice's public link after the recheck = %d %q, want 200", pub.Code, pub.Body)
	}
}

// Slack down, too slow or answering junk is no answer about anyone: nobody
// is signed out and nothing is recorded as a check, the login records when
// its directory stopped answering, and the first answer clears that.
func TestRecheckKeepsPeopleWhenSlackIsDown(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	bindTo(t, f, s.id, "alice", anna.ID)
	// Even a person who left is kept while the directory says nothing.
	gone := anna
	gone.Deleted = true
	s.fake.AddUser(gone)
	junk := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true,"user":{"id":"` + anna.ID + `","deleted":"maybe"}}`))
	}))
	t.Cleanup(junk.Close)
	junkAt := s.fake.Endpoints()
	junkAt.APIBase = junk.URL + "/"
	start := time.Now()
	for i, c := range []struct {
		name        string
		break_, fix func()
	}{
		{"down", func() { s.fake.Down(true) }, func() { s.fake.Down(false) }},
		{"slow", func() { s.fake.Slow(time.Minute); f.hd.recheckBudget = 300 * time.Millisecond },
			func() { s.fake.Slow(0); f.hd.recheckBudget = 0 }},
		{"junk", func() { f.hd.logins = newLoginRegistry(f.db, junkAt) },
			func() { f.hd.logins = newLoginRegistry(f.db, s.fake.Endpoints()) }},
	} {
		c.break_()
		began := time.Now()
		checked, revoked := f.hd.recheckDue(context.Background(), start.Add(time.Duration(i)*time.Minute))
		c.fix()
		if checked != 0 || revoked != 0 {
			t.Fatalf("%s: recheck = %d checked, %d revoked; want none", c.name, checked, revoked)
		}
		if took := time.Since(began); took > 10*time.Second {
			t.Fatalf("%s: the recheck took %v", c.name, took)
		}
		if code := meCode(t, f, f.aliceDevice); code != http.StatusOK {
			t.Fatalf("%s: alice's device token = %d, want 200", c.name, code)
		}
		if idn := identityOf(t, f, s.id, anna.ID); idn.LastCheckAt != nil {
			t.Fatalf("%s: a check was recorded: %q at %v", c.name, idn.LastCheck, idn.LastCheckAt)
		}
		// The login keeps the moment its directory first stopped answering.
		if since := unknownSince(t, f, s.id); since == nil || !since.Equal(start) {
			t.Fatalf("%s: unknownSince = %v, want %v", c.name, since, start)
		}
	}

	s.fake.AddUser(anna)
	if checked, revoked := f.hd.recheckDue(context.Background(), start.Add(time.Hour)); checked != 1 || revoked != 0 {
		t.Fatalf("recheck once Slack answers = %d checked, %d revoked; want 1 and 0", checked, revoked)
	}
	if since := unknownSince(t, f, s.id); since != nil {
		t.Fatalf("unknownSince after an answer = %v, want cleared", since)
	}
}

// Slack answers user_not_found for a person a bot token of another
// workspace cannot see, so a pass in which every person checked comes back
// not found signs nobody out: the token reads as wrong, not the people as
// gone.
func TestRecheckWithAWrongTokenSignsNobodyOut(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	bindTo(t, f, s.id, "alice", anna.ID)
	bobTok, carolTok := seedUser(t, f.db, "bobby"), seedUser(t, f.db, "carol")
	bindTo(t, f, s.id, "bobby", bob.ID)
	bindTo(t, f, s.id, "carol", "U7")
	// Another workspace's directory: it finds nobody.
	other := slacktest.New(t)
	f.hd.logins = newLoginRegistry(f.db, other.Endpoints())
	now := time.Now()
	if checked, revoked := f.hd.recheckDue(context.Background(), now); checked != 0 || revoked != 0 {
		t.Fatalf("recheck with a token that sees nobody = %d checked, %d revoked; want none", checked, revoked)
	}
	for name, tok := range map[string]string{"alice": f.aliceDevice, "bobby": bobTok, "carol": carolTok} {
		if code := meCode(t, f, tok); code != http.StatusOK {
			t.Fatalf("%s's device token = %d, want 200", name, code)
		}
	}
	for _, subject := range []string{anna.ID, bob.ID, "U7"} {
		if idn := identityOf(t, f, s.id, subject); idn.LastCheckAt != nil {
			t.Fatalf("a check of %s was recorded: %q", subject, idn.LastCheck)
		}
	}
	if since := unknownSince(t, f, s.id); since == nil || !since.Equal(now) {
		t.Fatalf("unknownSince = %v, want %v", since, now)
	}

	// Once one person answers as a member, the token sees the workspace, and
	// the people it does not find are gone.
	other.AddUser(anna)
	if checked, revoked := f.hd.recheckDue(context.Background(), now.Add(time.Minute)); checked != 3 || revoked != 2 {
		t.Fatalf("recheck with one member answering = %d checked, %d revoked; want 3 and 2", checked, revoked)
	}
	if meCode(t, f, f.aliceDevice) != http.StatusOK || meCode(t, f, bobTok) != http.StatusUnauthorized ||
		meCode(t, f, carolTok) != http.StatusUnauthorized {
		t.Fatal("not only the people Slack does not find were signed out")
	}
	if since := unknownSince(t, f, s.id); since != nil {
		t.Fatalf("unknownSince after an answer = %v, want cleared", since)
	}
}

func TestRecheckSkipsFreshChecks(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	bindTo(t, f, s.id, "alice", anna.ID)
	now := time.Now()
	if err := f.db.RecordCheck(s.id, anna.ID, "member", false, now); err != nil {
		t.Fatal(err)
	}
	gone := anna
	gone.Deleted = true
	s.fake.AddUser(gone)
	if checked, revoked := f.hd.recheckDue(context.Background(), now.Add(4*time.Hour-time.Minute)); checked != 0 || revoked != 0 {
		t.Fatalf("recheck of a check younger than 4 hours = %d checked, %d revoked; want none", checked, revoked)
	}
	if code := meCode(t, f, f.aliceDevice); code != http.StatusOK {
		t.Fatalf("alice's device token = %d, want 200", code)
	}
	if checked, revoked := f.hd.recheckDue(context.Background(), now.Add(4*time.Hour+time.Minute)); checked != 1 || revoked != 1 {
		t.Fatalf("recheck of a check older than 4 hours = %d checked, %d revoked; want 1 and 1", checked, revoked)
	}
	if code := meCode(t, f, f.aliceDevice); code != http.StatusUnauthorized {
		t.Fatalf("alice's device token after the recheck = %d, want 401", code)
	}
}

// Deployment.RosterRecheckEvery stands for the 4 hours a person's last
// answer is kept: a check older than it is asked again.
func TestARecheckIntervalSetsTheStaleness(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	f.hd.dep.RosterRecheckEvery = 2 * time.Second
	bindTo(t, f, s.id, "alice", anna.ID)
	now := time.Now()
	if err := f.db.RecordCheck(s.id, anna.ID, "member", false, now); err != nil {
		t.Fatal(err)
	}
	gone := anna
	gone.Deleted = true
	s.fake.AddUser(gone)
	if checked, revoked := f.hd.recheckDue(context.Background(), now.Add(time.Second)); checked != 0 || revoked != 0 {
		t.Fatalf("recheck of a check younger than the interval = %d checked, %d revoked; want none", checked, revoked)
	}
	if checked, revoked := f.hd.recheckDue(context.Background(), now.Add(3*time.Second)); checked != 1 || revoked != 1 {
		t.Fatalf("recheck of a check older than the interval = %d checked, %d revoked; want 1 and 1", checked, revoked)
	}
}

// Deployment.RosterRecheckEvery is also how often the loop runs, its first
// pass included: a person who left is signed out within a few intervals of
// the start, not after the 30 seconds the first pass otherwise waits.
func TestARecheckIntervalRunsTheLoop(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	f.hd.dep.RosterRecheckEvery = 50 * time.Millisecond
	bindTo(t, f, s.id, "alice", anna.ID)
	if err := f.db.RecordCheck(s.id, anna.ID, "member", false, time.Now()); err != nil {
		t.Fatal(err)
	}
	gone := anna
	gone.Deleted = true
	s.fake.AddUser(gone)
	f.hd.startRechecks()
	t.Cleanup(f.hd.stopRechecks)
	deadline := time.Now().Add(5 * time.Second)
	for meCode(t, f, f.aliceDevice) != http.StatusUnauthorized {
		if time.Now().After(deadline) {
			t.Fatal("the loop did not sign out the person who left within 5 seconds")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// pushLogin is a server on webAppHost with push on and a company
// login reaching a fake Slack: the seeded admin's device registered as
// entry-a, alice's as entry-1.
func pushLogin(t *testing.T) (*pushRig, slackFlow) {
	t.Helper()
	f := newWebFixtureWith(t, webAppHost, nil, testRelay)
	fake, id := setUpSlack(t, f, false)
	r := &pushRig{t: t, hd: f.hd, relay: &fakeRelay{}, tok: f.aliceDevice}
	r.adopt(f.hd.push)
	r.phone, _ = phoneKey(t)
	r.register(f.aliceDevice, "entry-1")
	r.register(testToken, "entry-a")
	return r, slackFlow{f: f, fake: fake, id: id}
}

// ofKind is the messages of sent whose kind is kind.
func ofKind(r *pushRig, sent []pushrelay.Message, kind string) []pushrelay.Message {
	var out []pushrelay.Message
	for _, m := range sent {
		if r.open(m).Kind == kind {
			out = append(out, m)
		}
	}
	return out
}

func TestTwentyFourHoursOfUnknownPushesAdminsOnce(t *testing.T) {
	r, s := pushLogin(t)
	bindTo(t, s.f, s.id, "alice", anna.ID)
	r.pass()
	s.fake.Down(true)
	start := time.Now()
	s.f.hd.recheckDue(context.Background(), start)
	r.ahead.Store(int64(23 * time.Hour))
	if sent := ofKind(r, r.pass(), pushKindLoginFailing); len(sent) != 0 {
		t.Fatalf("pushed %d after 23 hours, want none before a day", len(sent))
	}
	r.ahead.Store(int64(24*time.Hour + time.Minute))
	sent := ofKind(r, r.pass(), pushKindLoginFailing)
	if len(sent) != 1 || r.open(sent[0]).Tag != "entry-a" {
		t.Fatalf("pushed %d, want one to the admin's device alone", len(sent))
	}
	m := r.open(sent[0])
	if !strings.Contains(m.Title, providerLabel) || !strings.Contains(m.Body, providerLabel) || strings.Contains(m.Title+m.Body, "Slack") ||
		m.Thread != "company-login" || !strings.HasPrefix(sent[0].CollapseID, "cl-") {
		t.Fatalf("message %+v collapse %q", m, sent[0].CollapseID)
	}
	if again := r.pass(); len(again) != 0 {
		t.Fatalf("the notice was pushed again: %d", len(again))
	}

	// An answer ends the outage; the next outage is told again a day after
	// it starts.
	s.fake.Down(false)
	s.f.hd.recheckDue(context.Background(), start.Add(25*time.Hour))
	if since := unknownSince(t, s.f, s.id); since != nil {
		t.Fatalf("unknownSince after an answer = %v", since)
	}
	s.fake.Down(true)
	s.f.hd.recheckDue(context.Background(), start.Add(30*time.Hour))
	r.ahead.Store(int64(54*time.Hour + time.Minute))
	if sent := ofKind(r, r.pass(), pushKindLoginFailing); len(sent) != 1 {
		t.Fatalf("a new outage pushed %d, want one", len(sent))
	}
	if again := r.pass(); len(again) != 0 {
		t.Fatalf("the new outage's notice was pushed again: %d", len(again))
	}
}

// verified records the server's current redirect address as the one the
// login id's credentials were verified with, as saving them over the API
// does, and answers it.
func verified(t *testing.T, s slackFlow) string {
	t.Helper()
	redirect, err := s.f.hd.redirectURL(s.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.f.db.SetProviderCredentials(s.id, slacktest.ClientID, providerLabel, "",
		[]metadb.LoginTenant{{ID: slacktest.Team, Label: slacktest.TeamName}},
		metadb.ProviderSecrets{ClientSecret: slacktest.ClientSecret, RosterToken: slacktest.BotToken}, redirect, time.Now()); err != nil {
		t.Fatal(err)
	}
	return redirect
}

// at is s with every request the web app makes sent to host instead.
func (s slackFlow) at(host string) slackFlow {
	s.f.appHost = host
	return s
}

// loginOptionIDs is the ids GET /api/web/login-options lists.
func (s slackFlow) loginOptionIDs(t *testing.T) []string {
	t.Helper()
	rec := s.f.req(t, "GET", "/api/web/login-options", "", "")
	var out struct {
		Providers []struct{ ID string } `json:"providers"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
		t.Fatalf("login options = %d %s", rec.Code, rec.Body)
	}
	ids := []string{}
	for _, p := range out.Providers {
		ids = append(ids, p.ID)
	}
	return ids
}

// adminView is the login as the admin screens read it.
func (s slackFlow) adminView(t *testing.T) providerOut {
	t.Helper()
	rec := doReq(t, s.f.h, "GET", providerPath(s.id, ""), testToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("the admin's view = %d %s", rec.Code, rec.Body)
	}
	var p providerOut
	unmarshal(t, rec, &p)
	return p
}

const movedHost = "moved.example.com"

func TestAnAddressChangeHidesTheButton(t *testing.T) {
	r, s := pushLogin(t)
	old := verified(t, s)
	r.pass()
	if ids := s.loginOptionIDs(t); len(ids) != 1 {
		t.Fatalf("login options before the move = %v", ids)
	}
	s.f.hd.dom.Lookup = func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("203.0.113.7")}, nil }
	if rec := doReq(t, s.f.h, "PUT", "/api/domain", testToken,
		`{"domain":"`+movedHost+`","currentPassword":"`+testAdminPassword+`"`+seededAdminTOTP(t)+`}`); rec.Code != http.StatusOK {
		t.Fatalf("moving the server = %d %s", rec.Code, rec.Body)
	}
	moved := s.at(movedHost)
	want := "https://" + movedHost + "/login/" + s.id + "/callback"
	if ids := moved.loginOptionIDs(t); len(ids) != 0 {
		t.Fatalf("login options after the move = %v, want none", ids)
	}
	rec, _ := moved.start(t, false)
	landsOn(t, rec, "/app/sign-in?login=provider-not-ready")
	if p := moved.adminView(t); p.NeedsRedirect != want || p.VerifiedRedirectURL != old || p.RedirectURL != want {
		t.Fatalf("the admin's view: needsRedirect %q, verified %q, redirect %q; want %q, %q, %q",
			p.NeedsRedirect, p.VerifiedRedirectURL, p.RedirectURL, want, old, want)
	}

	sent := ofKind(r, r.pass(), pushKindLoginAddress)
	if len(sent) != 1 || r.open(sent[0]).Tag != "entry-a" {
		t.Fatalf("pushed %d, want one to the admin's device alone", len(sent))
	}
	if m := r.open(sent[0]); !strings.Contains(m.Body, want) || !strings.Contains(m.Title, providerLabel) {
		t.Fatalf("message %+v", m)
	}
	// The mark: the address the admins were told.
	if p, err := s.f.db.LoginProvider(s.id); err != nil || p.NeedsRedirect != want {
		t.Fatalf("the mark = %q, %v; want %q", p.NeedsRedirect, err, want)
	}
	if again := r.pass(); len(again) != 0 {
		t.Fatalf("the notice was pushed again: %d", len(again))
	}
}

// An address that changed without the address routes (the server's boot,
// a change asked from DSM) needs the new redirect address all the same, and
// a sign-in already on its way at the provider is refused when it comes
// back. Moving back to the verified address takes the need away; moving off
// it again is a new notice.
func TestAnAddressChangedOutsideTheApiNeedsRedirect(t *testing.T) {
	r, s := pushLogin(t)
	verified(t, s)
	r.pass()
	startRec, cookie := s.start(t, false)
	back := s.atSlack(t, startRec, anna.ID)
	if err := s.f.hd.dom.Adopt(movedHost); err != nil {
		t.Fatal(err)
	}
	moved := s.at(movedHost)
	landsOn(t, moved.callback(t, back, cookie), "/app/sign-in?login=provider-not-ready")
	if ids := moved.loginOptionIDs(t); len(ids) != 0 {
		t.Fatalf("login options after the move = %v, want none", ids)
	}
	want := "https://" + movedHost + "/login/" + s.id + "/callback"
	if p := moved.adminView(t); p.NeedsRedirect != want {
		t.Fatalf("needsRedirect = %q, want %q", p.NeedsRedirect, want)
	}
	if sent := ofKind(r, r.pass(), pushKindLoginAddress); len(sent) != 1 {
		t.Fatalf("pushed %d, want one", len(sent))
	}

	if err := s.f.hd.dom.Adopt(webAppHost); err != nil {
		t.Fatal(err)
	}
	if ids := s.loginOptionIDs(t); len(ids) != 1 {
		t.Fatalf("login options back at the verified address = %v", ids)
	}
	if sent := r.pass(); len(sent) != 0 {
		t.Fatalf("pushed %d on the way back", len(sent))
	}
	if p, _ := s.f.db.LoginProvider(s.id); p.NeedsRedirect != "" {
		t.Fatalf("the mark back at the verified address = %q", p.NeedsRedirect)
	}
	if err := s.f.hd.dom.Adopt(movedHost); err != nil {
		t.Fatal(err)
	}
	if sent := ofKind(r, r.pass(), pushKindLoginAddress); len(sent) != 1 {
		t.Fatalf("moving off again pushed %d, want one", len(sent))
	}
}

// Done, test it: the admin's own connect still runs through the new
// address while the login is hidden, and only after it does the PATCH
// record the new address as the verified one.
func TestDoneClearsTheMark(t *testing.T) {
	r, s := pushLogin(t)
	verified(t, s)
	if err := s.f.hd.dom.Adopt(movedHost); err != nil {
		t.Fatal(err)
	}
	r.pass()
	moved := s.at(movedHost)
	want := "https://" + movedHost + "/login/" + s.id + "/callback"
	done := func() *httptest.ResponseRecorder {
		return doReq(t, s.f.h, "PATCH", providerPath(s.id, ""), testToken, `{"redirectDone":true,`+stepUpOnly(t)+`}`)
	}
	if rec := done(); rec.Code != http.StatusConflict || errCode(t, rec.Body.String()) != "provider-not-ready" ||
		!strings.Contains(rec.Body.String(), `"reason":"untested"`) {
		t.Fatalf("done before the test = %d %s, want 409 provider-not-ready, untested", rec.Code, rec.Body)
	}
	// Anyone else's connect is refused while the login is hidden.
	if rec := moved.f.req(t, "POST", connectPath(s.id), moved.f.signIn(t, false), aliceConnect); rec.Code != http.StatusConflict ||
		errCode(t, rec.Body.String()) != "provider-not-ready" {
		t.Fatalf("alice's connect while the login is hidden = %d %s, want 409 provider-not-ready", rec.Code, rec.Body)
	}
	// The move left the server locked, with a code for the address it
	// served. An administrator's own connect goes through that lock while
	// the login owes the new address, bound at the login or not; a parked
	// one does not.
	if !listedLocked(t, moved.f) {
		t.Fatal("the server is not locked after the move")
	}
	if _, err := s.f.db.IdentityOf(metadb.DefaultAdminName); err == nil {
		t.Fatal("the administrator is bound already; the case tests nothing")
	}
	session := moved.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	wantLocked(t, "an administrator's parked connect while the address is owed",
		moved.f.req(t, "POST", connectPath(s.id), session, `{"parked":true}`))
	landsOn(t, moved.connect(t, session, adminConnect(t, false), boss.ID), "/app/account?connected="+s.id)

	rec := done()
	if rec.Code != http.StatusOK {
		t.Fatalf("done = %d %s", rec.Code, rec.Body)
	}
	var p providerOut
	unmarshal(t, rec, &p)
	if p.NeedsRedirect != "" || p.VerifiedRedirectURL != want {
		t.Fatalf("after done: needsRedirect %q, verified %q; want none and %q", p.NeedsRedirect, p.VerifiedRedirectURL, want)
	}
	if stored, _ := s.f.db.LoginProvider(s.id); stored.NeedsRedirect != "" || stored.RedirectURL != want {
		t.Fatalf("stored after done: mark %q, verified %q", stored.NeedsRedirect, stored.RedirectURL)
	}
	if ids := moved.loginOptionIDs(t); len(ids) != 1 {
		t.Fatalf("login options after done = %v", ids)
	}
	if sent := r.pass(); len(sent) != 0 {
		t.Fatalf("pushed %d after done", len(sent))
	}
	// Done with nothing owed changes nothing.
	if rec := done(); rec.Code != http.StatusOK {
		t.Fatalf("done again = %d %s", rec.Code, rec.Body)
	}
}

// A login whose credentials were saved with no redirect address recorded
// has nothing to compare with, so it stays listed wherever the server moves.
func TestALoginWithoutARecordedRedirectStaysListed(t *testing.T) {
	s := newSlackFlow(t, false)
	if err := s.f.hd.dom.Adopt(movedHost); err != nil {
		t.Fatal(err)
	}
	moved := s.at(movedHost)
	if ids := moved.loginOptionIDs(t); len(ids) != 1 || ids[0] != s.id {
		t.Fatalf("login options = %v, want the login", ids)
	}
	if p := moved.adminView(t); p.NeedsRedirect != "" {
		t.Fatalf("needsRedirect = %q, want none", p.NeedsRedirect)
	}
}

func TestExpiredStartsAreSwept(t *testing.T) {
	s := newSlackFlow(t, false)
	s.start(t, false)
	if n := loginStartRows(t, s.f.dir); n != 1 {
		t.Fatalf("%d sign-ins in flight, want 1", n)
	}
	pass := housekeep.Pass{DB: s.f.db, FS: s.f.hd.fs, Now: func() time.Time { return time.Now().Add(time.Minute) }}
	if res := pass.Run(context.Background()); res.LoginStarts != 0 || res.LoginStartsErr != nil {
		t.Fatalf("a pass swept %d live sign-ins (%v)", res.LoginStarts, res.LoginStartsErr)
	}
	pass.Now = func() time.Time { return time.Now().Add(metadb.LoginStartTTL + time.Minute) }
	if res := pass.Run(context.Background()); res.LoginStarts != 1 || res.LoginStartsErr != nil {
		t.Fatalf("a pass past the expiry swept %d (%v), want 1", res.LoginStarts, res.LoginStartsErr)
	}
	if n := loginStartRows(t, s.f.dir); n != 0 {
		t.Fatalf("%d sign-ins in flight after the sweep, want none", n)
	}
}

// A computer a phone approves for an account bound to a company login gets
// its token only while the login's directory calls the person a member.
func TestAPhoneApprovedComputerChecksMembership(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	bindTo(t, f, s.id, "alice", anna.ID)

	gone := anna
	gone.Deleted = true
	s.fake.AddUser(gone)
	req := approvedDesktop(t, f)
	rec, out := pollDesktop(t, f, req)
	if rec.Code != http.StatusForbidden || errCode(t, rec.Body.String()) != "not-a-member" || out.Token != "" {
		t.Fatalf("the poll for a deactivated person = %d %s, want 403 not-a-member and no token", rec.Code, rec.Body)
	}
	rec, _ = pollDesktop(t, f, req)
	wantDesktopExpired(t, "the poll after the refusal", rec)

	s.fake.AddUser(anna)
	s.fake.Down(true)
	req = approvedDesktop(t, f)
	rec, _ = pollDesktop(t, f, req)
	if rec.Code != http.StatusServiceUnavailable || errCode(t, rec.Body.String()) != "provider-unavailable" {
		t.Fatalf("the poll while the directory is down = %d %s, want 503 provider-unavailable", rec.Code, rec.Body)
	}
	s.fake.Down(false)
	rec, _ = pollDesktop(t, f, req)
	wantDesktopExpired(t, "the poll after the directory did not answer", rec)

	if rec, out := pollDesktop(t, f, approvedDesktop(t, f)); rec.Code != http.StatusOK || out.Token == "" {
		t.Fatalf("the poll for a member = %d %s, want 200 with a token", rec.Code, rec.Body)
	}
}

// Stopping the loop returns without waiting for its first pass, and
// stopping it again does nothing.
func TestTheRecheckLoopStopsWithTheServer(t *testing.T) {
	s := newSlackFlow(t, false)
	s.f.hd.startRechecks()
	stopped := make(chan struct{})
	go func() {
		s.f.hd.stopRechecks()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the recheck loop did not stop")
	}
	s.f.hd.stopRechecks()
}

// checkedAt fails unless the person subject's last check at the login id
// is status at at, or, with status "", unless none was recorded.
func checkedAt(t *testing.T, f webFixture, id, subject, status string, at time.Time) {
	t.Helper()
	idn := identityOf(t, f, id, subject)
	if status == "" {
		if idn.LastCheckAt != nil {
			t.Fatalf("a check of %s was recorded: %q at %v", subject, idn.LastCheck, idn.LastCheckAt)
		}
		return
	}
	if idn.LastCheck != status || idn.LastCheckAt == nil || !idn.LastCheckAt.Equal(at) {
		t.Fatalf("the check of %s = %q at %v, want %q at %v", subject, idn.LastCheck, idn.LastCheckAt, status, at)
	}
}

// One person due, and a token Slack finds nobody with: the pass asks about
// up to three other bound people, none is found, and nobody is signed out.
func TestOnePersonNotFoundWithAProbeFindingNobodySignsNobodyOut(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	bindTo(t, f, s.id, "alice", anna.ID)
	now := time.Now()
	for i, name := range []string{"bobby", "carol", "dave", "erin"} {
		seedUser(t, f.db, name)
		subject := []string{bob.ID, boss.ID, "U7", "U8"}[i]
		bindTo(t, f, s.id, name, subject)
		if err := f.db.RecordCheck(s.id, subject, "member", false, now.Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	s.fake.Blind(true)
	if checked, revoked := f.hd.recheckDue(context.Background(), now); checked != 0 || revoked != 0 {
		t.Fatalf("recheck = %d checked, %d revoked; want none", checked, revoked)
	}
	if code := meCode(t, f, f.aliceDevice); code != http.StatusOK {
		t.Fatalf("alice's device token = %d, want 200", code)
	}
	checkedAt(t, f, s.id, anna.ID, "", now)
	if since := unknownSince(t, f, s.id); since == nil || !since.Equal(now) {
		t.Fatalf("unknownSince = %v, want %v", since, now)
	}
	if asked := s.fake.InfoAsked(); len(asked) != 4 || asked[0] != anna.ID {
		t.Fatalf("users.info was asked about %v, want alice's person and three probes", asked)
	}
}

// One person due and truly gone, another bound person a member: the probe
// finds the member, which proves the token, and the person gone is signed
// out.
// A token installed in another workspace can see some of the company's
// people through a shared channel: finding them proves nothing, and the
// people it does not find stay signed in.
func TestATokenOfAnotherWorkspaceThatSeesAMemberSignsNobodyOut(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	bindTo(t, f, s.id, "alice", anna.ID)
	bobTok := seedUser(t, f.db, "bobby")
	bindTo(t, f, s.id, "bobby", bob.ID)
	other := slacktest.New(t)
	other.SetTeam("T-OTHER", "Other")
	other.AddUser(anna)
	f.hd.logins = newLoginRegistry(f.db, other.Endpoints())
	now := time.Now()
	if checked, revoked := f.hd.recheckDue(context.Background(), now); checked != 0 || revoked != 0 {
		t.Fatalf("recheck with another workspace's token = %d checked, %d revoked; want none", checked, revoked)
	}
	if meCode(t, f, f.aliceDevice) != http.StatusOK || meCode(t, f, bobTok) != http.StatusOK {
		t.Fatal("another workspace's token signed someone out")
	}
	if idn := identityOf(t, f, s.id, bob.ID); idn.LastCheckAt != nil {
		t.Fatalf("a check of the person not found was recorded: %q", idn.LastCheck)
	}
	if since := unknownSince(t, f, s.id); since == nil || !since.Equal(now) {
		t.Fatalf("unknownSince = %v, want %v", since, now)
	}
}

func TestAProbeThatFindsAMemberProvesTheToken(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	bindTo(t, f, s.id, "alice", "UGONE")
	seedUser(t, f.db, "bobby")
	bindTo(t, f, s.id, "bobby", bob.ID)
	now := time.Now()
	if err := f.db.RecordCheck(s.id, bob.ID, "member", false, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if checked, revoked := f.hd.recheckDue(context.Background(), now); checked != 1 || revoked != 1 {
		t.Fatalf("recheck = %d checked, %d revoked; want 1 and 1", checked, revoked)
	}
	if code := meCode(t, f, f.aliceDevice); code != http.StatusUnauthorized {
		t.Fatalf("alice's device token = %d, want 401", code)
	}
	checkedAt(t, f, s.id, "UGONE", "deactivated", now)
	checkedAt(t, f, s.id, bob.ID, "member", now)
}

// Deleted people are people Slack found: three due and all deleted are all
// signed out with no probe.
func TestDeletedPeopleAreSignedOutWithoutAProbe(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	toks := map[string]string{"alice": f.aliceDevice}
	for i, name := range []string{"alice", "bobby", "carol"} {
		if name != "alice" {
			toks[name] = seedUser(t, f.db, name)
		}
		u := slacktest.User{ID: []string{"UD1", "UD2", "UD3"}[i], TeamID: slacktest.Team, Name: name, Deleted: true}
		s.fake.AddUser(u)
		bindTo(t, f, s.id, name, u.ID)
	}
	if checked, revoked := f.hd.recheckDue(context.Background(), time.Now()); checked != 3 || revoked != 3 {
		t.Fatalf("recheck = %d checked, %d revoked; want 3 and 3", checked, revoked)
	}
	for name, tok := range toks {
		if code := meCode(t, f, tok); code != http.StatusUnauthorized {
			t.Fatalf("%s's device token = %d, want 401", name, code)
		}
	}
	if asked := s.fake.InfoAsked(); len(asked) != 3 {
		t.Fatalf("users.info was asked about %v, want the three due alone", asked)
	}
}

// Two due, both not found, and nobody else bound to prove the token: nobody
// is signed out.
func TestTwoNotFoundWithNobodyToProbeSignNobodyOut(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	bobTok := seedUser(t, f.db, "bobby")
	bindTo(t, f, s.id, "alice", "UGONE1")
	bindTo(t, f, s.id, "bobby", "UGONE2")
	now := time.Now()
	if checked, revoked := f.hd.recheckDue(context.Background(), now); checked != 0 || revoked != 0 {
		t.Fatalf("recheck = %d checked, %d revoked; want none", checked, revoked)
	}
	if meCode(t, f, f.aliceDevice) != http.StatusOK || meCode(t, f, bobTok) != http.StatusOK {
		t.Fatal("someone was signed out with nothing proving the token")
	}
	checkedAt(t, f, s.id, "UGONE1", "", now)
	if since := unknownSince(t, f, s.id); since == nil || !since.Equal(now) {
		t.Fatalf("unknownSince = %v, want %v", since, now)
	}
}

// With nobody due, a login marked silent asks about a bound person, so the
// mark goes once the directory answers and never outlives the outage;
// a login with nobody bound drops the mark.
func TestAStaleUnknownMarkIsCheckedWhenNobodyIsDue(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	now := time.Now()
	earlier := now.Add(-time.Hour)
	if err := f.db.SetProviderUnknownSince(s.id, &earlier); err != nil {
		t.Fatal(err)
	}
	f.hd.recheckDue(context.Background(), now)
	if since := unknownSince(t, f, s.id); since != nil {
		t.Fatalf("unknownSince with nobody bound = %v, want cleared", since)
	}

	bindTo(t, f, s.id, "alice", anna.ID)
	if err := f.db.RecordCheck(s.id, anna.ID, "member", false, now); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetProviderUnknownSince(s.id, &earlier); err != nil {
		t.Fatal(err)
	}
	s.fake.Down(true)
	f.hd.recheckDue(context.Background(), now.Add(time.Minute))
	if since := unknownSince(t, f, s.id); since == nil || !since.Equal(earlier) {
		t.Fatalf("unknownSince while Slack is down = %v, want %v kept", since, earlier)
	}
	s.fake.Down(false)
	f.hd.recheckDue(context.Background(), now.Add(2*time.Minute))
	if since := unknownSince(t, f, s.id); since != nil {
		t.Fatalf("unknownSince once Slack answers = %v, want cleared", since)
	}
	checkedAt(t, f, s.id, anna.ID, "member", now.Add(2*time.Minute))
}

// With nobody due and the login marked silent, a first probe the directory
// does not find proves nothing, and the pass asks the next bound person: one
// found clears the mark.
func TestASilentMarkProbesPastAPersonNotFound(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	now := time.Now()
	bindTo(t, f, s.id, "alice", "UGONE")
	seedUser(t, f.db, "bobby")
	bindTo(t, f, s.id, "bobby", bob.ID)
	if err := f.db.RecordCheck(s.id, "UGONE", "member", false, now); err != nil {
		t.Fatal(err)
	}
	if err := f.db.RecordCheck(s.id, bob.ID, "member", false, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	earlier := now.Add(-time.Hour)
	if err := f.db.SetProviderUnknownSince(s.id, &earlier); err != nil {
		t.Fatal(err)
	}
	f.hd.recheckDue(context.Background(), now.Add(time.Minute))
	if since := unknownSince(t, f, s.id); since != nil {
		t.Fatalf("unknownSince after a probe found bob = %v, want cleared", since)
	}
	if asked := s.fake.InfoAsked(); len(asked) != 2 || asked[0] != "UGONE" || asked[1] != bob.ID {
		t.Fatalf("users.info was asked about %v, want the person not found, then bob", asked)
	}
	if code := meCode(t, f, f.aliceDevice); code != http.StatusOK {
		t.Fatalf("alice's device token = %d, want 200: a probe signs nobody out", code)
	}
}

// A pass waits its gap between two calls to the directory, and a context
// that ends cuts the wait short with no answer.
func TestTheRecheckWaitsBetweenCallsUntilItsContextEnds(t *testing.T) {
	s := newSlackFlow(t, false)
	_, roster, _, err := s.f.hd.logins.provider(context.Background(), s.id)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	asker := &rosterAsker{ctx: ctx, roster: roster, gap: time.Hour}
	if status, _, _ := asker.ask(anna.ID); status != "member" {
		t.Fatalf("the first call = %q, want member at once", status)
	}
	cancel()
	began := time.Now()
	if status, _, err := asker.ask(bob.ID); status != "unknown" || err == nil {
		t.Fatalf("a call while the gap runs out its ended context = %q, %v; want unknown with the context's error", status, err)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Fatalf("the wait took %v after its context ended", took)
	}
	if asked := s.fake.InfoAsked(); len(asked) != 1 {
		t.Fatalf("users.info was asked about %v, want the first person alone", asked)
	}
	if s.f.hd.recheckGap != 0 || newHandler(testBackend(t), "2.0.0", testDomain(t), nil, Deployment{}).recheckGap != recheckGap {
		t.Fatal("a serving handler does not wait recheckGap between calls")
	}
}

// When the directory finds one person gone and does not find another, and
// then does not say where its credentials are installed, the person it
// found gone is signed out and the one not found is asked about again.
func TestAHomeCheckThatDoesNotAnswerKeepsWhatTheDirectoryFound(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	bindTo(t, f, s.id, "alice", anna.ID)
	bobTok := seedUser(t, f.db, "bobby")
	bindTo(t, f, s.id, "bobby", "UNOWHERE")
	gone := anna
	gone.Deleted = true
	s.fake.AddUser(gone)
	s.fake.Refuse("auth.test", "internal_error")
	now := time.Now()
	if checked, revoked := f.hd.recheckDue(context.Background(), now); checked != 1 || revoked != 1 {
		t.Fatalf("recheck = %d checked, %d revoked; want the deactivated person alone", checked, revoked)
	}
	if meCode(t, f, f.aliceDevice) != http.StatusUnauthorized || meCode(t, f, bobTok) != http.StatusOK {
		t.Fatal("want the person found gone signed out and the person not found left signed in")
	}
	if idn := identityOf(t, f, s.id, "UNOWHERE"); idn.LastCheckAt != nil {
		t.Fatalf("a check of the person not found was recorded: %q", idn.LastCheck)
	}
}
