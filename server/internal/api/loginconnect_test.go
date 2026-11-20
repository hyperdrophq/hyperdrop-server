package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login/slacktest"
	"hyperdrop/server/internal/metadb"
)

// Connecting an existing account to a company login: from the account's
// own web session, after a password sign-in that parked an "I already have
// an account" answer, and an admin's link and unlink of another account.

// connectPath is the account's own connect route for the login id.
func connectPath(id string) string { return "/api/me/identities/" + id + "/connect" }

// connectStart asks for a connect from the web session and answers the
// provider's address and the sign-in cookie, failing unless the route
// answered both.
func (s slackFlow) connectStart(t *testing.T, session, body string) (string, string) {
	t.Helper()
	rec := s.f.req(t, "POST", connectPath(s.id), session, body)
	var out struct {
		URL string `json:"url"`
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("connect = %d %s, want 200 with the start's address", rec.Code, rec.Body)
	}
	unmarshal(t, rec, &out)
	cookie := loginCookieOf(rec)
	if out.URL == "" || cookie == "" {
		t.Fatalf("connect answered %s and set %v", rec.Body, rec.Header().Values("Set-Cookie"))
	}
	return out.URL, cookie
}

// connect runs a whole connect from the web session as subject and answers
// the callback's answer.
func (s slackFlow) connect(t *testing.T, session, body, subject string) *httptest.ResponseRecorder {
	t.Helper()
	authURL, cookie := s.connectStart(t, session, body)
	return s.callback(t, s.authorizeAt(t, authURL, subject), cookie)
}

// boundTo fails unless the account name is bound to subject at the login.
func (s slackFlow) boundTo(t *testing.T, name, subject string) {
	t.Helper()
	id, err := s.f.db.IdentityBySubject(s.id, subject)
	if err != nil || id.Username != name {
		t.Fatalf("%s's identity = %+v, %v; want bound to %s", subject, id, err, name)
	}
}

// unbound fails unless the account name has no identity.
func (s slackFlow) unbound(t *testing.T, name string) {
	t.Helper()
	if id, err := s.f.db.IdentityOf(name); err == nil {
		t.Fatalf("%s is bound to %+v", name, id)
	}
}

// passwordSignsIn reports whether alice's password still signs her in.
func (s slackFlow) passwordSignsIn(t *testing.T) bool {
	t.Helper()
	return s.f.req(t, "POST", "/api/web/session", "", `{"username":"alice","password":"alice-pw"}`).Code == http.StatusOK
}

// aliceConnect is alice's plain connect: the confirmation and her password.
const aliceConnect = `{"dropPassword":true,"currentPassword":"alice-pw"}`

// adminConnect is the seeded admin's plain connect, with drop as the
// confirmation, the password and a code.
func adminConnect(t *testing.T, drop bool) string {
	t.Helper()
	d := "false"
	if drop {
		d = "true"
	}
	return `{"dropPassword":` + d + adminStepUp(t) + `}`
}

// adminStepUp is the seeded admin's step-up as body fields to append after
// a JSON object's last member.
func adminStepUp(t *testing.T) string {
	t.Helper()
	return `,"currentPassword":"` + testAdminPassword + `"` + seededAdminTOTP(t)
}

func TestConnectBindsAndDropsTheNonAdminPassword(t *testing.T) {
	s := newSlackFlow(t, false)
	session := s.f.signIn(t, false)
	rec := s.connect(t, session, aliceConnect, anna.ID)
	landsOn(t, rec, "/app/account?connected="+s.id)
	if !clearsCookie(rec, loginCookie) || setsNamedCookie(rec, webCookie) {
		t.Fatalf("the connect's callback set %v", rec.Header().Values("Set-Cookie"))
	}
	s.boundTo(t, "alice", anna.ID)
	id, _ := s.f.db.IdentityOf("alice")
	if id.Email != anna.Email || id.DisplayName != anna.RealName {
		t.Fatalf("the identity = %+v, want the person's email and name", id)
	}
	if u, err := s.f.db.User("alice"); err != nil || !u.SlackOnly() {
		t.Fatalf("alice after the connect: slack-only %v, %v", u.SlackOnly(), err)
	}
	if s.passwordSignsIn(t) {
		t.Fatal("the old password still signs alice in")
	}
	if rec := doReq(t, s.f.h, "GET", "/api/me", s.f.aliceDevice, ""); rec.Code != http.StatusOK {
		t.Fatalf("alice's device token after the connect = %d %s, want 200", rec.Code, rec.Body)
	}
	if rec := s.f.req(t, "GET", "/api/me", session, ""); rec.Code != http.StatusOK {
		t.Fatalf("the connecting session after the connect = %d %s, want 200", rec.Code, rec.Body)
	}
	// Slack now signs alice in.
	rec, _ = s.signIn(t, anna.ID, false)
	landsOn(t, rec, "/app/")
}

func TestConnectKeepsTheAdminPassword(t *testing.T) {
	s := newSlackFlow(t, false)
	session := s.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	landsOn(t, s.connect(t, session, adminConnect(t, false), boss.ID), "/app/account?connected="+s.id)
	s.boundTo(t, metadb.DefaultAdminName, boss.ID)
	if u, err := s.f.db.User(metadb.DefaultAdminName); err != nil || u.SlackOnly() {
		t.Fatalf("the admin after the connect: slack-only %v, %v", u.SlackOnly(), err)
	}
	s.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	// A confirmation sent anyway leaves an admin's password too.
	s2 := newSlackFlow(t, false)
	session = s2.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	landsOn(t, s2.connect(t, session, adminConnect(t, true), boss.ID), "/app/account?connected="+s2.id)
	if u, err := s2.f.db.User(metadb.DefaultAdminName); err != nil || u.SlackOnly() {
		t.Fatalf("the admin after a connect confirming the drop: slack-only %v, %v", u.SlackOnly(), err)
	}
}

func TestConnectRefusesASlackAccountBoundElsewhere(t *testing.T) {
	s := newSlackFlow(t, false)
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: anna.ID, Username: metadb.DefaultAdminName},
		false, time.Now()); err != nil {
		t.Fatal(err)
	}
	session := s.f.signIn(t, false)
	rec := s.connect(t, session, aliceConnect, anna.ID)
	landsOn(t, rec, "/app/account?login=identity-taken")
	if !clearsCookie(rec, loginCookie) {
		t.Fatalf("the refusal set %v, want the sign-in cookie cleared", rec.Header().Values("Set-Cookie"))
	}
	s.boundTo(t, metadb.DefaultAdminName, anna.ID)
	s.unbound(t, "alice")
	if !s.passwordSignsIn(t) {
		t.Fatal("a refused connect took alice's password")
	}
}

// An account already bound to another person at the login is refused the
// same way, and connecting the person it is bound to again changes nothing.
// An administrator keeps the password a connect asks for, so it connects
// again.
func TestConnectOfABoundAccount(t *testing.T) {
	s := newSlackFlow(t, false)
	session := s.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	landsOn(t, s.connect(t, session, adminConnect(t, false), boss.ID), "/app/account?connected="+s.id)
	before, _ := s.f.db.IdentityOf(metadb.DefaultAdminName)
	landsOn(t, s.connect(t, session, adminConnect(t, false), boss.ID), "/app/account?connected="+s.id)
	if after, _ := s.f.db.IdentityOf(metadb.DefaultAdminName); !after.BoundAt.Equal(before.BoundAt) {
		t.Fatalf("connecting the same person again rebound the identity: %v then %v", before.BoundAt, after.BoundAt)
	}
	landsOn(t, s.connect(t, session, adminConnect(t, false), bob.ID), "/app/account?login=identity-taken")
	s.boundTo(t, metadb.DefaultAdminName, boss.ID)
	if _, err := s.f.db.IdentityBySubject(s.id, bob.ID); err == nil {
		t.Fatal("bob's Slack account was bound")
	}
}

func TestConnectWithoutConfirmationIsRefusedForANonAdmin(t *testing.T) {
	s := newSlackFlow(t, false)
	session := s.f.signIn(t, false)
	for _, body := range []string{`{"dropPassword":false}`, `{}`} {
		rec := s.f.req(t, "POST", connectPath(s.id), session, body)
		if rec.Code != http.StatusBadRequest || errCode(t, rec.Body.String()) != "invalid" || loginCookieOf(rec) != "" {
			t.Fatalf("connect %s = %d %s, want 400 invalid and no sign-in cookie", body, rec.Code, rec.Body)
		}
	}
	if n := loginStartRows(t, s.f.dir); n != 0 {
		t.Fatalf("stored starts = %d, want none", n)
	}
	s.unbound(t, "alice")
}

func TestConnectNeedsAWebSessionAndAReadyLogin(t *testing.T) {
	s := newSlackFlow(t, false)
	if rec := doReq(t, s.f.h, "POST", connectPath(s.id), s.f.aliceDevice, `{"dropPassword":true}`); rec.Code != http.StatusBadRequest ||
		errCode(t, rec.Body.String()) != "web-session-only" {
		t.Fatalf("connect from a device token = %d %s, want 400 web-session-only", rec.Code, rec.Body)
	}
	session := s.f.signIn(t, false)
	if rec := s.f.req(t, "POST", connectPath("nope"), session, aliceConnect); rec.Code != http.StatusNotFound {
		t.Fatalf("connect at no such login = %d %s, want 404", rec.Code, rec.Body)
	}
	if _, err := s.f.db.SetProviderEnabled(s.id, false); err != nil {
		t.Fatal(err)
	}
	rec := s.f.req(t, "POST", connectPath(s.id), session, aliceConnect)
	if rec.Code != http.StatusConflict || errCode(t, rec.Body.String()) != "provider-not-ready" ||
		!strings.Contains(rec.Body.String(), providerLabel) {
		t.Fatalf("connect at a login turned off = %d %s, want 409 provider-not-ready naming the label", rec.Code, rec.Body)
	}
}

// A connect start takes a place among the address's sign-ins in flight.
func TestConnectStartsShareTheAddressCap(t *testing.T) {
	s := newSlackFlow(t, false)
	session := s.f.signIn(t, false)
	addr := from("198.51.100.80:5000")
	for i := 0; i < loginStartsPerAddress; i++ {
		if rec, _ := s.start(t, false, addr); rec.Code != http.StatusFound {
			t.Fatalf("start %d = %d %s", i+1, rec.Code, rec.Body)
		}
	}
	rec := s.f.req(t, "POST", connectPath(s.id), session, aliceConnect, addr)
	if rec.Code != http.StatusTooManyRequests || errCode(t, rec.Body.String()) != "locked-out" || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("connect past the address's cap = %d %s, want 429 locked-out with Retry-After", rec.Code, rec.Body)
	}
}

// The start names the account that asked; the browser coming back is not
// signed in on that navigation, and the account must still be able to sign
// in when it does.
func TestAConnectFinishesOnlyForAnAccountThatCanSignIn(t *testing.T) {
	s := newSlackFlow(t, false)
	session := s.f.signIn(t, false)
	authURL, cookie := s.connectStart(t, session, aliceConnect)
	off, on := true, false
	if _, err := s.f.db.UpdateUser("alice", metadb.Settings{Disabled: &off}); err != nil {
		t.Fatal(err)
	}
	landsOn(t, s.callback(t, s.authorizeAt(t, authURL, anna.ID), cookie), "/app/account?login=no-access&reason=suspended")
	s.unbound(t, "alice")
	if _, err := s.f.db.UpdateUser("alice", metadb.Settings{Disabled: &on}); err != nil {
		t.Fatal(err)
	}
	if !s.passwordSignsIn(t) {
		t.Fatal("a refused connect took alice's password")
	}

	session = s.f.signIn(t, false)
	authURL, cookie = s.connectStart(t, session, aliceConnect)
	if err := s.f.db.SetSignInOff("alice", true, time.Now()); err != nil {
		t.Fatal(err)
	}
	landsOn(t, s.callback(t, s.authorizeAt(t, authURL, anna.ID), cookie), "/app/account?login=no-access&reason=signed-off")
	s.unbound(t, "alice")
}

// The login's directory must call the person a member when they connect.
func TestAConnectOfAGuestIsRefused(t *testing.T) {
	s := newSlackFlow(t, false)
	session := s.f.signIn(t, false)
	landsOn(t, s.connect(t, session, aliceConnect, guest.ID), "/app/account?login=not-a-member")
	s.unbound(t, "alice")
}

func TestIAlreadyHaveAnAccountBindsAfterThePassword(t *testing.T) {
	s := newSlackFlow(t, true)
	rec, cookie := s.signIn(t, anna.ID, false)
	landsOn(t, rec, "/app/sign-in?step=choose")
	if rec := s.post(t, "/api/web/login/choose", cookie, `{"create":false}`); rec.Code != http.StatusOK {
		t.Fatalf("choose not create = %d %s", rec.Code, rec.Body)
	}
	session := s.f.signIn(t, false)
	parked := `{"dropPassword":true,"parked":true}`
	rec = s.f.req(t, "POST", connectPath(s.id), session, parked, withCookie(loginCookie, cookie))
	if rec.Code != http.StatusNoContent || !clearsCookie(rec, loginCookie) {
		t.Fatalf("the parked connect = %d %s %v, want 204 clearing the sign-in cookie", rec.Code, rec.Body, rec.Header().Values("Set-Cookie"))
	}
	s.boundTo(t, "alice", anna.ID)
	if u, err := s.f.db.User("alice"); err != nil || !u.SlackOnly() {
		t.Fatalf("alice after the parked connect: slack-only %v, %v", u.SlackOnly(), err)
	}
	if _, err := s.f.db.User("anna-smith"); err == nil {
		t.Fatal("the parked connect created an account")
	}
	rec = s.f.req(t, "POST", connectPath(s.id), session, parked, withCookie(loginCookie, cookie))
	if rec.Code != http.StatusGone || errCode(t, rec.Body.String()) != "login-expired" {
		t.Fatalf("a second parked connect = %d %s, want 410 login-expired", rec.Code, rec.Body)
	}
	rec = s.f.req(t, "POST", connectPath(s.id), session, parked)
	if rec.Code != http.StatusGone || errCode(t, rec.Body.String()) != "login-expired" {
		t.Fatalf("a parked connect without the cookie = %d %s, want 410 login-expired", rec.Code, rec.Body)
	}
}

// A parked connect binds only at the login it was parked at, and asks the
// non-admin's confirmation like any connect.
func TestAParkedConnectIsTheLoginsOwn(t *testing.T) {
	s := newSlackFlow(t, true)
	park := func() string {
		t.Helper()
		rec, cookie := s.signIn(t, anna.ID, false)
		landsOn(t, rec, "/app/sign-in?step=choose")
		if rec := s.post(t, "/api/web/login/choose", cookie, `{"create":false}`); rec.Code != http.StatusOK {
			t.Fatalf("choose not create = %d %s", rec.Code, rec.Body)
		}
		return cookie
	}
	cookie := park()
	session := s.f.signIn(t, false)
	rec := s.f.req(t, "POST", connectPath("another"), session, `{"dropPassword":true,"parked":true}`, withCookie(loginCookie, cookie))
	if rec.Code != http.StatusBadRequest || errCode(t, rec.Body.String()) != "login-mismatch" {
		t.Fatalf("a parked connect at another login = %d %s, want 400 login-mismatch", rec.Code, rec.Body)
	}
	cookie = park()
	session = s.f.signIn(t, false)
	rec = s.f.req(t, "POST", connectPath(s.id), session, `{"parked":true}`, withCookie(loginCookie, cookie))
	if rec.Code != http.StatusBadRequest || errCode(t, rec.Body.String()) != "invalid" {
		t.Fatalf("a parked connect without the confirmation = %d %s, want 400 invalid", rec.Code, rec.Body)
	}
	s.unbound(t, "alice")
}

// A parked person already bound to another account is not bound again.
func TestAParkedConnectOfAPersonBoundElsewhereIsRefused(t *testing.T) {
	s := newSlackFlow(t, true)
	rec, cookie := s.signIn(t, anna.ID, false)
	landsOn(t, rec, "/app/sign-in?step=choose")
	s.post(t, "/api/web/login/choose", cookie, `{"create":false}`)
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: anna.ID, Username: metadb.DefaultAdminName},
		false, time.Now()); err != nil {
		t.Fatal(err)
	}
	session := s.f.signIn(t, false)
	rec = s.f.req(t, "POST", connectPath(s.id), session, `{"dropPassword":true,"parked":true}`, withCookie(loginCookie, cookie))
	if rec.Code != http.StatusConflict || errCode(t, rec.Body.String()) != "identity-taken" ||
		!strings.Contains(rec.Body.String(), "That "+providerLabel+" account is already connected to another HyperDrop account.") {
		t.Fatalf("a parked connect of a person bound elsewhere = %d %s, want 409 identity-taken", rec.Code, rec.Body)
	}
	s.unbound(t, "alice")
}

func TestAdminLinkNeedsStepUp(t *testing.T) {
	s := newSlackFlow(t, false)
	link := `{"provider":"` + s.id + `","subject":"` + anna.ID + `"`
	rec := doReq(t, s.f.h, "POST", "/api/users/alice/identities", testToken, link+`}`)
	if rec.Code != http.StatusForbidden || errCode(t, rec.Body.String()) != "step-up-required" {
		t.Fatalf("a link without the step-up = %d %s, want 403 step-up-required", rec.Code, rec.Body)
	}
	rec = doReq(t, s.f.h, "POST", "/api/users/alice/identities", testToken, link+`,"currentPassword":"wrong-pw"}`)
	if rec.Code != http.StatusUnauthorized || errCode(t, rec.Body.String()) != "wrong-password" {
		t.Fatalf("a link with a wrong password = %d %s, want 401 wrong-password", rec.Code, rec.Body)
	}
	s.unbound(t, "alice")
	if rec := doReq(t, s.f.h, "POST", "/api/users/alice/identities", testToken, link+adminStepUp(t)+`}`); rec.Code != http.StatusNoContent {
		t.Fatalf("a link with the step-up = %d %s, want 204", rec.Code, rec.Body)
	}
	s.boundTo(t, "alice", anna.ID)
	if u, err := s.f.db.User("alice"); err != nil || !u.SlackOnly() {
		t.Fatalf("alice after the link: slack-only %v, %v", u.SlackOnly(), err)
	}
	if rec := doReq(t, s.f.h, "GET", "/api/me", s.f.aliceDevice, ""); rec.Code != http.StatusOK {
		t.Fatalf("alice's device token after the link = %d %s, want 200", rec.Code, rec.Body)
	}
	// An admin linked keeps the password.
	rec = doReq(t, s.f.h, "POST", "/api/users/admin/identities", testToken, `{"provider":"`+s.id+`","subject":"`+boss.ID+`"`+adminStepUp(t)+`}`)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("linking the admin = %d %s, want 204", rec.Code, rec.Body)
	}
	if u, err := s.f.db.User(metadb.DefaultAdminName); err != nil || u.SlackOnly() {
		t.Fatalf("the admin after the link: slack-only %v, %v", u.SlackOnly(), err)
	}
	// The person bound to alice is not linked to another account.
	seedUser(t, s.f.db, "carol")
	rec = doReq(t, s.f.h, "POST", "/api/users/carol/identities", testToken, link+adminStepUp(t)+`}`)
	if rec.Code != http.StatusConflict || errCode(t, rec.Body.String()) != "identity-taken" {
		t.Fatalf("linking a person bound elsewhere = %d %s, want 409 identity-taken", rec.Code, rec.Body)
	}
	s.unbound(t, "carol")
	// A web session links only once elevated.
	session := s.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	rec = s.f.req(t, "POST", "/api/users/carol/identities", session, `{"provider":"`+s.id+`","subject":"`+bob.ID+`"`+adminStepUp(t)+`}`)
	if rec.Code != http.StatusForbidden || errCode(t, rec.Body.String()) != "web-elevation-required" {
		t.Fatalf("a link from an unelevated session = %d %s, want 403 web-elevation-required", rec.Code, rec.Body)
	}
}

// An admin's link stores who the directory says the person is, as a
// sign-in's binding does: their name and email.
func TestAdminLinkStoresTheNameAndEmail(t *testing.T) {
	s := newSlackFlow(t, false)
	link := `{"provider":"` + s.id + `","subject":"` + anna.ID + `"` + adminStepUp(t) + `}`
	if rec := doReq(t, s.f.h, "POST", "/api/users/alice/identities", testToken, link); rec.Code != http.StatusNoContent {
		t.Fatalf("the link = %d %s, want 204", rec.Code, rec.Body)
	}
	id := identityOf(t, s.f, s.id, anna.ID)
	if id.DisplayName != anna.RealName || id.Email != anna.Email {
		t.Fatalf("the linked identity = %+v, want %q <%s>", id, anna.RealName, anna.Email)
	}
}

// An admin links an account while the login is off, the setup's match step:
// verified credentials are what the link needs, and without them it is
// provider-not-ready. The account keeps its password until the login is
// turned on.
func TestAdminLinkWorksWhileTheLoginIsOff(t *testing.T) {
	s := newSlackFlow(t, false)
	if _, err := s.f.db.SetProviderEnabled(s.id, false); err != nil {
		t.Fatal(err)
	}
	link := `{"provider":"` + s.id + `","subject":"` + anna.ID + `"`
	if rec := doReq(t, s.f.h, "POST", "/api/users/alice/identities", testToken, link+adminStepUp(t)+`}`); rec.Code != http.StatusNoContent {
		t.Fatalf("a link while the login is off = %d %s, want 204", rec.Code, rec.Body)
	}
	s.boundTo(t, "alice", anna.ID)
	if u, err := s.f.db.User("alice"); err != nil || u.SlackOnly() {
		t.Fatalf("alice after a link while the login is off: slack-only %v, %v", u.SlackOnly(), err)
	}
	if !s.passwordSignsIn(t) {
		t.Fatal("alice's password stopped working at a link made while the login is off")
	}
	if rec := doReq(t, s.f.h, "GET", "/api/me", s.f.aliceDevice, ""); rec.Code != http.StatusOK {
		t.Fatalf("alice's device token after a link while the login is off = %d %s, want 200", rec.Code, rec.Body)
	}
	if _, err := s.f.db.SetProviderEnabled(s.id, true); err != nil {
		t.Fatal(err)
	}
	if u, err := s.f.db.User("alice"); err != nil || !u.SlackOnly() {
		t.Fatalf("alice once the login is on: slack-only %v, %v", u.SlackOnly(), err)
	}
	if s.passwordSignsIn(t) {
		t.Fatal("alice's password still signs in once the login is on")
	}
	if rec := doReq(t, s.f.h, "GET", "/api/me", s.f.aliceDevice, ""); rec.Code != http.StatusOK {
		t.Fatalf("alice's device token once the login is on = %d %s, want 200", rec.Code, rec.Body)
	}
	if _, err := s.f.db.SetProviderEnabled(s.id, false); err != nil {
		t.Fatal(err)
	}

	// A new address owed to the provider does not stop a link: no browser goes through it.
	if err := s.f.db.SetProviderRedirect(s.id, "https://old.example.com/login/"+s.id+"/callback"); err != nil {
		t.Fatal(err)
	}
	p, err := s.f.db.LoginProvider(s.id)
	if err != nil {
		t.Fatal(err)
	}
	if s.f.hd.newRedirect(p) == "" {
		t.Fatal("the login owes no new address; the case tests nothing")
	}
	seedUser(t, s.f.db, "bob")
	if rec := doReq(t, s.f.h, "POST", "/api/users/bob/identities", testToken,
		`{"provider":"`+s.id+`","subject":"`+bob.ID+`"`+adminStepUp(t)+`}`); rec.Code != http.StatusNoContent {
		t.Fatalf("a link while a new address is owed = %d %s, want 204", rec.Code, rec.Body)
	}
	s.boundTo(t, "bob", bob.ID)

	// Details stored but never verified are not enough.
	execRaw(t, s.f.dir, `UPDATE login_providers SET verified_at = NULL WHERE id = ?`, s.id)
	seedUser(t, s.f.db, "dave")
	rec := doReq(t, s.f.h, "POST", "/api/users/dave/identities", testToken,
		`{"provider":"`+s.id+`","subject":"`+boss.ID+`"`+adminStepUp(t)+`}`)
	if rec.Code != http.StatusConflict || errCode(t, rec.Body.String()) != "provider-not-ready" {
		t.Fatalf("a link to a login whose details were never verified = %d %s, want 409 provider-not-ready", rec.Code, rec.Body)
	}
	s.unbound(t, "dave")

	if _, err := s.f.db.ClearProviderCredentials(s.id); err != nil {
		t.Fatal(err)
	}
	seedUser(t, s.f.db, "carol")
	rec = doReq(t, s.f.h, "POST", "/api/users/carol/identities", testToken,
		`{"provider":"`+s.id+`","subject":"`+bob.ID+`"`+adminStepUp(t)+`}`)
	if rec.Code != http.StatusConflict || errCode(t, rec.Body.String()) != "provider-not-ready" {
		t.Fatalf("a link to a login without credentials = %d %s, want 409 provider-not-ready", rec.Code, rec.Body)
	}
	s.unbound(t, "carol")
	rec = doReq(t, s.f.h, "POST", "/api/users/carol/identities", testToken,
		`{"provider":"nosuch","subject":"`+bob.ID+`"`+adminStepUp(t)+`}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("a link to no such login = %d %s, want 404", rec.Code, rec.Body)
	}
}

// An account that cannot sign in is refused before the step-up, so the
// refusal spends no code.
func TestAdminLinkOfAnAccountThatCannotSignInSpendsNoCode(t *testing.T) {
	s := newSlackFlow(t, false)
	off := true
	if _, err := s.f.db.UpdateUser("alice", metadb.Settings{Disabled: &off}); err != nil {
		t.Fatal(err)
	}
	code := seededAdminCode(t)
	link := `{"provider":"` + s.id + `","subject":"` + anna.ID + `","currentPassword":"` + testAdminPassword + `","totp":"` + code + `"}`
	rec := doReq(t, s.f.h, "POST", "/api/users/alice/identities", testToken, link)
	if rec.Code != http.StatusForbidden || errCode(t, rec.Body.String()) != "no-access" || !strings.Contains(rec.Body.String(), `"reason":"suspended"`) {
		t.Fatalf("linking a suspended account = %d %s, want 403 no-access, reason suspended", rec.Code, rec.Body)
	}
	seedUser(t, s.f.db, "bob")
	if err := s.f.db.SetSignInOff("bob", true, time.Now()); err != nil {
		t.Fatal(err)
	}
	rec = doReq(t, s.f.h, "POST", "/api/users/bob/identities", testToken,
		`{"provider":"`+s.id+`","subject":"`+bob.ID+`","currentPassword":"`+testAdminPassword+`","totp":"`+code+`"}`)
	if rec.Code != http.StatusForbidden || errCode(t, rec.Body.String()) != "no-access" || !strings.Contains(rec.Body.String(), `"reason":"signed-off"`) {
		t.Fatalf("linking a signed-off account = %d %s, want 403 no-access, reason signed-off", rec.Code, rec.Body)
	}
	seedUser(t, s.f.db, "carol")
	rec = doReq(t, s.f.h, "POST", "/api/users/carol/identities", testToken,
		`{"provider":"`+s.id+`","subject":"`+bob.ID+`","currentPassword":"`+testAdminPassword+`","totp":"`+code+`"}`)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("a link with the code the refusals were sent = %d %s, want 204: the refusals spent it", rec.Code, rec.Body)
	}
	s.unbound(t, "alice")
	s.unbound(t, "bob")
}

func TestAdminLinkRefusesAGuest(t *testing.T) {
	s := newSlackFlow(t, false)
	for _, who := range []slacktest.User{guest, {ID: "U404"}} {
		rec := doReq(t, s.f.h, "POST", "/api/users/alice/identities", testToken,
			`{"provider":"`+s.id+`","subject":"`+who.ID+`"`+adminStepUp(t)+`}`)
		if rec.Code != http.StatusForbidden || errCode(t, rec.Body.String()) != "not-a-member" {
			t.Fatalf("linking %s = %d %s, want 403 not-a-member", who.ID, rec.Code, rec.Body)
		}
	}
	s.fake.Down(true)
	rec := doReq(t, s.f.h, "POST", "/api/users/alice/identities", testToken,
		`{"provider":"`+s.id+`","subject":"`+anna.ID+`"`+adminStepUp(t)+`}`)
	if rec.Code != http.StatusServiceUnavailable || errCode(t, rec.Body.String()) != "provider-unavailable" {
		t.Fatalf("linking while Slack is down = %d %s, want 503 provider-unavailable", rec.Code, rec.Body)
	}
	s.unbound(t, "alice")
	if !s.passwordSignsIn(t) {
		t.Fatal("a refused link took alice's password")
	}
}

func TestAdminLinkRefusesAMalformedRequest(t *testing.T) {
	s := newSlackFlow(t, false)
	for _, body := range []string{
		`{"subject":"` + anna.ID + `"`,
		`{"provider":"` + s.id + `"`,
		`{"provider":"` + s.id + `","subject":"` + strings.Repeat("U", 300) + `"`,
	} {
		rec := doReq(t, s.f.h, "POST", "/api/users/alice/identities", testToken, body+adminStepUp(t)+`}`)
		if rec.Code != http.StatusBadRequest || errCode(t, rec.Body.String()) != "invalid" {
			t.Fatalf("link %s = %d %s, want 400 invalid", body, rec.Code, rec.Body)
		}
	}
	rec := doReq(t, s.f.h, "POST", "/api/users/nobody/identities", testToken,
		`{"provider":"`+s.id+`","subject":"`+anna.ID+`"`+adminStepUp(t)+`}`)
	if rec.Code != http.StatusNotFound || errCode(t, rec.Body.String()) != "user-not-found" {
		t.Fatalf("linking no such account = %d %s, want 404 user-not-found", rec.Code, rec.Body)
	}
}

func TestUnlinkLeavesANonAdminWithoutAWayIn(t *testing.T) {
	s := newSlackFlow(t, false)
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: anna.ID, Username: "alice"}, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if rec := doReq(t, s.f.h, "DELETE", "/api/users/alice/identities/another", testToken, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unlinking another login = %d %s, want 404", rec.Code, rec.Body)
	}
	s.boundTo(t, "alice", anna.ID)
	if rec := doReq(t, s.f.h, "DELETE", "/api/users/alice/identities/"+s.id, testToken, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("unlink = %d %s, want 204", rec.Code, rec.Body)
	}
	s.unbound(t, "alice")
	if rec := doReq(t, s.f.h, "GET", "/api/me", s.f.aliceDevice, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("alice's device token after the unlink = %d %s, want 401", rec.Code, rec.Body)
	}
	if rec := doReq(t, s.f.h, "DELETE", "/api/users/alice/identities/"+s.id, testToken, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("a second unlink = %d %s, want 404", rec.Code, rec.Body)
	}
	if s.passwordSignsIn(t) {
		t.Fatal("the unlinked account signs in with its old password")
	}
	rec, _ := s.signIn(t, anna.ID, false)
	landsOn(t, rec, "/app/sign-in?login=no-access&reason=not-picked")

	rec = doReq(t, s.f.h, "PATCH", "/api/users/alice", testToken, `{"resetPassword":true`+adminStepUp(t)+`}`)
	var out struct {
		Password    string `json:"password"`
		InviteToken string `json:"inviteToken"`
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("an admin's reset of the unlinked account = %d %s, want 200", rec.Code, rec.Body)
	}
	unmarshal(t, rec, &out)
	if out.InviteToken == "" {
		t.Fatalf("the reset answered %s, want an invite", rec.Body)
	}
	if rec := doReq(t, s.f.h, "POST", "/api/auth/invite", "", `{"token":"`+out.InviteToken+`"}`); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"token"`) {
		t.Fatalf("spending the invite = %d %s, want 200 with a token", rec.Code, rec.Body)
	}
}

func TestUnlinkFromTheWebNeedsElevation(t *testing.T) {
	s := newSlackFlow(t, false)
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: anna.ID, Username: "alice"}, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	session := s.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	rec := s.f.req(t, "DELETE", "/api/users/alice/identities/"+s.id, session, "")
	if rec.Code != http.StatusForbidden || errCode(t, rec.Body.String()) != "web-elevation-required" {
		t.Fatalf("an unlink from an unelevated session = %d %s, want 403 web-elevation-required", rec.Code, rec.Body)
	}
	if rec := s.f.req(t, "POST", "/api/web/session/elevate", session, `{"currentPassword":"`+testAdminPassword+`"`+seededAdminTOTP(t)+`}`); rec.Code != http.StatusOK {
		t.Fatalf("elevate = %d %s", rec.Code, rec.Body)
	}
	if rec := s.f.req(t, "DELETE", "/api/users/alice/identities/"+s.id, session, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("an unlink from an elevated session = %d %s, want 204", rec.Code, rec.Body)
	}
	s.unbound(t, "alice")
}

// An admin disconnects their own account and keeps the password; a
// non-admin cannot disconnect, since it would leave them no way in.
func TestUnlinkMeIsForAdmins(t *testing.T) {
	s := newSlackFlow(t, false)
	session := s.f.signIn(t, false)
	landsOn(t, s.connect(t, session, aliceConnect, anna.ID), "/app/account?connected="+s.id)
	if rec := s.f.req(t, "DELETE", "/api/me/identities/"+s.id, session, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("a non-admin's own unlink = %d %s, want 403", rec.Code, rec.Body)
	}
	s.boundTo(t, "alice", anna.ID)

	admin := s.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	landsOn(t, s.connect(t, admin, adminConnect(t, false), boss.ID), "/app/account?connected="+s.id)
	rec := s.f.req(t, "DELETE", "/api/me/identities/"+s.id, admin, "")
	if rec.Code != http.StatusForbidden || errCode(t, rec.Body.String()) != "web-elevation-required" {
		t.Fatalf("the admin's own unlink unelevated = %d %s, want 403 web-elevation-required", rec.Code, rec.Body)
	}
	if rec := s.f.req(t, "POST", "/api/web/session/elevate", admin, `{"currentPassword":"`+testAdminPassword+`"`+seededAdminTOTP(t)+`}`); rec.Code != http.StatusOK {
		t.Fatalf("elevate = %d %s", rec.Code, rec.Body)
	}
	if rec := s.f.req(t, "DELETE", "/api/me/identities/another", admin, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("the admin's own unlink at another login = %d %s, want 404", rec.Code, rec.Body)
	}
	if rec := s.f.req(t, "DELETE", "/api/me/identities/"+s.id, admin, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("the admin's own unlink = %d %s, want 204", rec.Code, rec.Body)
	}
	s.unbound(t, metadb.DefaultAdminName)
	s.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
}

func TestTheConnectRoutesAnswerTeamsOffOnASimpleServer(t *testing.T) {
	f := newWebFixture(t, true)
	session := f.signIn(t, false)
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/api/me/identities/p1/connect", `{"dropPassword":true}`},
		{"DELETE", "/api/me/identities/p1", ""},
		{"POST", "/api/users/alice/identities", `{"provider":"p1","subject":"U1"}`},
		{"DELETE", "/api/users/alice/identities/p1", ""},
	} {
		for _, rec := range []*httptest.ResponseRecorder{
			f.req(t, c.method, c.path, session, c.body),
			doReq(t, f.h, c.method, c.path, testToken, c.body),
		} {
			if rec.Code != http.StatusNotFound || errCode(t, rec.Body.String()) != "teams-off" {
				t.Errorf("%s %s on a simple server = %d %s, want 404 teams-off", c.method, c.path, rec.Code, rec.Body)
			}
		}
	}
}

// Under "require two-factor for every account", a non-admin who owes a
// second factor may still connect, since the login then vouches for them;
// an admin who owes one enrols first.
func TestARestrictedNonAdminConnects(t *testing.T) {
	s := newSlackFlow(t, true)
	patchRequireTwoFactor(t, s.f.h, true)
	session := s.f.signIn(t, false)
	if rec := s.f.req(t, "POST", "/api/shares", session, `{"name":"x"}`); !setupRequired(rec) {
		t.Fatalf("alice's new session is not restricted: %d %s", rec.Code, rec.Body)
	}
	s.connectStart(t, session, aliceConnect)

	rec, cookie := s.signIn(t, anna.ID, false)
	landsOn(t, rec, "/app/sign-in?step=choose")
	s.post(t, "/api/web/login/choose", cookie, `{"create":false}`)
	session = s.f.signIn(t, false)
	rec = s.f.req(t, "POST", connectPath(s.id), session, `{"dropPassword":true,"parked":true}`, withCookie(loginCookie, cookie))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("a restricted non-admin's parked connect = %d %s, want 204", rec.Code, rec.Body)
	}
	// Bound now, with no password of her own, alice is vouched for by the
	// login: the switch no longer holds her session.
	if meRequiresTwoFactor(t, s.f, session) {
		t.Fatal("the connected account still reads as owing a second factor")
	}
	if rec := s.f.req(t, "POST", "/api/shares", session, `{"name":"x"}`); rec.Code != http.StatusCreated {
		t.Fatalf("the connected account's share = %d %s, want 201", rec.Code, rec.Body)
	}

	clearSeededAdminTOTP(t, s.f.db)
	admin := s.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	wantSetupRequired(t, "a restricted admin's connect", s.f.req(t, "POST", connectPath(s.id), admin,
		`{"dropPassword":false,"currentPassword":"`+testAdminPassword+`"}`))
}

// A plain connect replaces the password, so it asks for it as the
// password change does: none is step-up-required and stores no start, a
// wrong one counts as a wrong password does, and an administrator gives its
// code too.
func TestAPlainConnectAsksForThePassword(t *testing.T) {
	s := newSlackFlow(t, false)
	session := s.f.signIn(t, false)
	rec := s.f.req(t, "POST", connectPath(s.id), session, `{"dropPassword":true}`)
	if rec.Code != http.StatusForbidden || errCode(t, rec.Body.String()) != "step-up-required" || loginCookieOf(rec) != "" {
		t.Fatalf("a connect without the password = %d %s, want 403 step-up-required and no sign-in cookie", rec.Code, rec.Body)
	}
	if n := loginStartRows(t, s.f.dir); n != 0 {
		t.Fatalf("stored starts = %d, want none", n)
	}
	s.connectStart(t, session, aliceConnect)

	addr := from("198.51.100.90:5000")
	wrong := `{"dropPassword":true,"currentPassword":"wrong-pw"}`
	for i := 1; i < pwFailLimit; i++ {
		if rec := s.f.req(t, "POST", connectPath(s.id), session, wrong, addr); rec.Code != http.StatusUnauthorized ||
			errCode(t, rec.Body.String()) != "wrong-password" {
			t.Fatalf("wrong password %d = %d %s, want 401 wrong-password", i, rec.Code, rec.Body)
		}
	}
	if rec := s.f.req(t, "POST", connectPath(s.id), session, wrong, addr); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("wrong password %d = %d %s, want 429", pwFailLimit, rec.Code, rec.Body)
	}
	if rec := s.f.req(t, "POST", connectPath(s.id), session, aliceConnect, addr); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("the right password while locked out = %d %s, want 429", rec.Code, rec.Body)
	}
	if n := loginStartRows(t, s.f.dir); n != 1 {
		t.Fatalf("stored starts = %d, want the one the right password made", n)
	}

	admin := s.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	rec = s.f.req(t, "POST", connectPath(s.id), admin, `{"dropPassword":false,"currentPassword":"`+testAdminPassword+`"}`)
	if rec.Code != http.StatusUnauthorized || errCode(t, rec.Body.String()) != "totp-required" {
		t.Fatalf("an admin's connect without the code = %d %s, want 401 totp-required", rec.Code, rec.Body)
	}
	s.connectStart(t, admin, adminConnect(t, false))
}

// An account with no password to give cannot start a plain connect.
func TestAPlainConnectOfAnAccountWithoutAPasswordIsRefused(t *testing.T) {
	s := newSlackFlow(t, false)
	session := s.f.signIn(t, false)
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: anna.ID, Username: "alice"}, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	rec := s.f.req(t, "POST", connectPath(s.id), session, aliceConnect)
	if rec.Code != http.StatusConflict || errCode(t, rec.Body.String()) != "provider-bound" ||
		!strings.Contains(rec.Body.String(), "This account signs in with "+providerLabel+".") {
		t.Fatalf("a connect of a bound account without a password = %d %s, want 409 provider-bound naming the label", rec.Code, rec.Body)
	}
	// The account bound to nothing while it still holds the marker and a
	// session, which an unlink itself never leaves behind.
	execRaw(t, s.f.dir, `DELETE FROM user_identities WHERE username = ?`, "alice")
	rec = s.f.req(t, "POST", connectPath(s.id), session, aliceConnect)
	if rec.Code != http.StatusConflict || errCode(t, rec.Body.String()) != "provider-bound" {
		t.Fatalf("a connect of an unbound account without a password = %d %s, want 409 provider-bound", rec.Code, rec.Body)
	}
	if n := loginStartRows(t, s.f.dir); n != 0 {
		t.Fatalf("stored starts = %d, want none", n)
	}
}

// A parked connect asks no password because the session that calls it was
// just signed in with one: a browser a phone approved after the park, with
// no password typed, spends the parked sign-in and binds nothing.
func TestAParkedConnectFromAPhoneApprovedSessionIsExpired(t *testing.T) {
	s := newSlackFlow(t, true)
	f := s.f
	rec, cookie := s.signIn(t, anna.ID, false)
	landsOn(t, rec, "/app/sign-in?step=choose")
	s.post(t, "/api/web/login/choose", cookie, `{"create":false}`)
	req := newWebSignIn(t, f, browserAddr)
	claim := claimWebSignIn(t, f, f.aliceDevice, req.Code)
	_, out, _ := pollWebSignIn(t, f, req)
	if rec := approveWebSignIn(t, f, f.aliceDevice, claim.ID, out.Number, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	code, _, approved := pollWebSignIn(t, f, req)
	if code != http.StatusOK || approved == "" {
		t.Fatalf("the phone-approved sign-in = %d", code)
	}
	parked := `{"dropPassword":true,"parked":true}`
	rec = f.req(t, "POST", connectPath(s.id), approved, parked, withCookie(loginCookie, cookie))
	if rec.Code != http.StatusGone || errCode(t, rec.Body.String()) != "login-expired" || !clearsCookie(rec, loginCookie) {
		t.Fatalf("a parked connect from a phone-approved session = %d %s, want 410 login-expired clearing the cookie", rec.Code, rec.Body)
	}
	rec = f.req(t, "POST", connectPath(s.id), f.signIn(t, false), parked, withCookie(loginCookie, cookie))
	if rec.Code != http.StatusGone || errCode(t, rec.Body.String()) != "login-expired" {
		t.Fatalf("the parked connect after the refusal = %d %s, want 410 login-expired", rec.Code, rec.Body)
	}
	s.unbound(t, "alice")
	if !s.passwordSignsIn(t) {
		t.Fatal("a refused parked connect took alice's password")
	}
}

// The token list names how a device was approved; a password sign-in is no
// approval and lists no method.
func TestAPasswordSessionListsNoMethod(t *testing.T) {
	f := newWebFixture(t, true)
	session := f.signIn(t, false)
	rec := f.req(t, "GET", "/api/me/tokens", session, "")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"method"`) {
		t.Fatalf("the token list = %d %s, want no method", rec.Code, rec.Body)
	}
}

// A parked connect asks no password again, so it binds only for a session
// signed in after the sign-in was parked: an older session spends the
// parked sign-in and binds nothing.
func TestAParkedConnectFromAnOlderSessionIsExpired(t *testing.T) {
	s := newSlackFlow(t, true)
	older := s.f.signIn(t, false)
	// Sign-in times are kept to the second; the park comes a second later.
	execRaw(t, s.f.dir, `UPDATE tokens SET created_at = created_at - ? WHERE kind = 'web'`, (2 * time.Second).Nanoseconds())
	rec, cookie := s.signIn(t, anna.ID, false)
	landsOn(t, rec, "/app/sign-in?step=choose")
	s.post(t, "/api/web/login/choose", cookie, `{"create":false}`)
	parked := `{"dropPassword":true,"parked":true}`
	rec = s.f.req(t, "POST", connectPath(s.id), older, parked, withCookie(loginCookie, cookie))
	if rec.Code != http.StatusGone || errCode(t, rec.Body.String()) != "login-expired" || !clearsCookie(rec, loginCookie) {
		t.Fatalf("a parked connect from an older session = %d %s, want 410 login-expired clearing the cookie", rec.Code, rec.Body)
	}
	fresh := s.f.signIn(t, false)
	rec = s.f.req(t, "POST", connectPath(s.id), fresh, parked, withCookie(loginCookie, cookie))
	if rec.Code != http.StatusGone || errCode(t, rec.Body.String()) != "login-expired" {
		t.Fatalf("the parked connect after the refusal = %d %s, want 410 login-expired", rec.Code, rec.Body)
	}
	s.unbound(t, "alice")
	if !s.passwordSignsIn(t) {
		t.Fatal("a refused parked connect took alice's password")
	}
}

// A browser a phone approves for an account bound to a company login gets
// its session only while the login's directory calls the person a member.
func TestAPhoneApprovedSignInChecksMembership(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	if err := f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: anna.ID, Username: "alice"}, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	approved := func() webSignInOut {
		t.Helper()
		req := newWebSignIn(t, f, browserAddr)
		claim := claimWebSignIn(t, f, f.aliceDevice, req.Code)
		_, out, _ := pollWebSignIn(t, f, req)
		if rec := approveWebSignIn(t, f, f.aliceDevice, claim.ID, out.Number, ""); rec.Code != http.StatusNoContent {
			t.Fatalf("approve = %d %s", rec.Code, rec.Body)
		}
		return req
	}
	poll := func(req webSignInOut) *httptest.ResponseRecorder {
		return f.req(t, "POST", "/api/web/phone-sign-in/poll", "", `{"id":"`+req.ID+`","pollSecret":"`+req.PollSecret+`"}`, from(browserAddr))
	}

	deactivated := anna
	deactivated.Deleted = true
	s.fake.AddUser(deactivated)
	req := approved()
	rec := poll(req)
	if rec.Code != http.StatusForbidden || errCode(t, rec.Body.String()) != "not-a-member" || setsNamedCookie(rec, webCookie) {
		t.Fatalf("the poll for a deactivated person = %d %s, want 403 not-a-member and no session", rec.Code, rec.Body)
	}
	if code, _, cookie := pollWebSignIn(t, f, req); code != http.StatusGone || cookie != "" {
		t.Fatalf("the poll after the refusal = %d, want 410", code)
	}

	s.fake.AddUser(anna)
	s.fake.Down(true)
	req = approved()
	rec = poll(req)
	if rec.Code != http.StatusServiceUnavailable || errCode(t, rec.Body.String()) != "provider-unavailable" || setsNamedCookie(rec, webCookie) {
		t.Fatalf("the poll while the directory is down = %d %s, want 503 provider-unavailable", rec.Code, rec.Body)
	}
	s.fake.Down(false)
	if code, _, cookie := pollWebSignIn(t, f, req); code != http.StatusGone || cookie != "" {
		t.Fatalf("the poll after the directory did not answer = %d, want 410", code)
	}

	if rec := poll(approved()); rec.Code != http.StatusOK || !setsNamedCookie(rec, webCookie) {
		t.Fatalf("the poll for a member = %d %s, want 200 with a session", rec.Code, rec.Body)
	}
}

// An administrator keeps a password, so a browser its phone approves is
// signed in whatever the login's directory says, or while it says nothing.
func TestAPhoneApprovedSignInAsksNoDirectoryAboutAnAdministrator(t *testing.T) {
	s := newSlackFlow(t, false)
	f := s.f
	if err := f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: boss.ID, Username: metadb.DefaultAdminName}, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	poll := func() *httptest.ResponseRecorder {
		t.Helper()
		req := newWebSignIn(t, f, browserAddr)
		claim := claimWebSignIn(t, f, testToken, req.Code)
		_, out, _ := pollWebSignIn(t, f, req)
		if rec := approveWebSignIn(t, f, testToken, claim.ID, out.Number, seededAdminCode(t)); rec.Code != http.StatusNoContent {
			t.Fatalf("approve = %d %s", rec.Code, rec.Body)
		}
		return f.req(t, "POST", "/api/web/phone-sign-in/poll", "", `{"id":"`+req.ID+`","pollSecret":"`+req.PollSecret+`"}`, from(browserAddr))
	}
	gone := boss
	gone.Deleted = true
	s.fake.AddUser(gone)
	if rec := poll(); rec.Code != http.StatusOK || !setsNamedCookie(rec, webCookie) {
		t.Fatalf("the poll for an administrator who left = %d %s, want 200 with a session", rec.Code, rec.Body)
	}
	s.fake.Down(true)
	if rec := poll(); rec.Code != http.StatusOK || !setsNamedCookie(rec, webCookie) {
		t.Fatalf("the poll for an administrator while the directory is down = %d %s, want 200 with a session", rec.Code, rec.Body)
	}
}
