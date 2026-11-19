package api

import (
	"net/http"
	"strings"
	"testing"
	"time"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// The admin users list shows each account's company identity and whether
// its sign-in is off; an administrator turns an account's sign-in off over
// PATCH /api/users/{name}; "require two-factor for every account" does not
// hold an account the company login vouches for.

// listedUser is one account of GET /api/users as these tests read it.
type listedUser struct {
	Username   string `json:"username"`
	SignInOff  bool   `json:"signInOff"`
	Identities []struct {
		Provider    string     `json:"provider"`
		Kind        string     `json:"kind"`
		Name        string     `json:"name"`
		Label       string     `json:"label"`
		DisplayName string     `json:"displayName"`
		LastCheck   string     `json:"lastCheck"`
		LastCheckAt *time.Time `json:"lastCheckAt"`
	} `json:"identities"`
}

// listUsersAs answers GET /api/users as the bearer, keyed by username.
func listUsersAs(t *testing.T, h http.Handler, bearer string) map[string]listedUser {
	t.Helper()
	rec := doReq(t, h, "GET", "/api/users", bearer, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/users = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Users []listedUser `json:"users"`
	}
	unmarshal(t, rec, &out)
	byName := map[string]listedUser{}
	for _, u := range out.Users {
		byName[u.Username] = u
	}
	return byName
}

func TestUsersListShowsTheIdentity(t *testing.T) {
	s := newSlackFlow(t, false)
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: anna.ID, Username: "alice",
		DisplayName: anna.RealName, Email: anna.Email}, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	checked := time.Now().Truncate(time.Second)
	if err := s.f.db.RecordCheck(s.id, anna.ID, string(companylogin.StatusDeactivated), false, checked); err != nil {
		t.Fatal(err)
	}
	seedUser(t, s.f.db, "carol")

	users := listUsersAs(t, s.f.h, testToken)
	alice := users["alice"]
	if len(alice.Identities) != 1 {
		t.Fatalf("alice's identities = %+v, want one", alice.Identities)
	}
	id := alice.Identities[0]
	if id.Provider != s.id || id.Kind != "slack" || id.Name != "Slack" || id.Label != providerLabel ||
		id.DisplayName != anna.RealName || id.LastCheck != string(companylogin.StatusDeactivated) ||
		id.LastCheckAt == nil || !id.LastCheckAt.Equal(checked) {
		t.Fatalf("alice's identity = %+v", id)
	}
	if alice.SignInOff {
		t.Fatal("alice reads as signed off")
	}

	rec := doReq(t, s.f.h, "GET", "/api/users", testToken, "")
	body := rec.Body.String()
	if strings.Count(body, `"identities"`) != 1 || strings.Contains(body, `"signInOff"`) {
		t.Fatalf("GET /api/users = %s, want identities on alice alone and no signInOff while every sign-in is on", body)
	}
	if rec := doReq(t, s.f.h, "GET", "/api/users/alice", testToken, ""); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"label":"`+providerLabel+`"`) {
		t.Fatalf("GET /api/users/alice = %d %s, want the identity", rec.Code, rec.Body)
	}

	if err := s.f.db.SetSignInOff("carol", true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if users := listUsersAs(t, s.f.h, testToken); !users["carol"].SignInOff || users["alice"].SignInOff {
		t.Fatalf("after carol's sign-in is turned off: %+v", users)
	}
}

// signInOffBody is a PATCH turning sign-in off (or on), with the seeded
// admin's step-up.
func signInOffBody(t *testing.T, off bool) string {
	t.Helper()
	v := "false"
	if off {
		v = "true"
	}
	return `{"signInOff":` + v + adminStepUp(t) + `}`
}

func TestSignInOffKeepsLinksUp(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	alice := seedUser(t, db, "alice")
	rec := doReq(t, h, "POST", "/api/shares", alice, `{"name":"report"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("alice's share = %d %s", rec.Code, rec.Body)
	}
	var share struct{ ID string }
	unmarshal(t, rec, &share)
	slug := uploadGetSlugAs(t, h, alice, share.ID, "a.txt", "hello")

	if rec := doReq(t, h, "PATCH", "/api/users/alice", testToken, `{"signInOff":true}`); rec.Code != http.StatusForbidden ||
		errCode(t, rec.Body.String()) != "step-up-required" {
		t.Fatalf("sign-in off without the step-up = %d %s, want 403 step-up-required", rec.Code, rec.Body)
	}
	rec = doReq(t, h, "PATCH", "/api/users/alice", testToken, signInOffBody(t, true))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"signInOff":true`) {
		t.Fatalf("sign-in off = %d %s, want 200 with signInOff", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "GET", "/api/me", alice, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("alice's device token after sign-in off = %d %s, want 401", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "GET", "/download/"+share.ID+"/"+slug, "", ""); rec.Code != http.StatusOK || rec.Body.String() != "hello" {
		t.Fatalf("the public link after sign-in off = %d %q, want 200", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "GET", "/share/"+share.ID, "", ""); rec.Code >= 400 {
		t.Fatalf("the share page after sign-in off = %d", rec.Code)
	}
	if _, code := login(t, h, "alice", "alice-pw"); code == http.StatusOK {
		t.Fatal("the old password signs alice in")
	}

	// A password for an account whose sign-in is off is refused before the
	// step-up, and with it.
	for _, body := range []string{`{"resetPassword":true}`, `{"resetPassword":true` + adminStepUp(t) + `}`} {
		if rec := doReq(t, h, "PATCH", "/api/users/alice", testToken, body); rec.Code != http.StatusConflict ||
			errCode(t, rec.Body.String()) != "sign-in-off" {
			t.Fatalf("a reset while sign-in is off (%s) = %d %s, want 409 sign-in-off", body, rec.Code, rec.Body)
		}
	}
	if rec := doReq(t, h, "PATCH", "/api/users/alice", testToken, `{"signInOff":true,"resetPassword":true}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("sign-in off with a password = %d %s, want 400", rec.Code, rec.Body)
	}

	// On, with a password in the same edit, gives alice a way in again.
	rec = doReq(t, h, "PATCH", "/api/users/alice", testToken, `{"signInOff":false,"password":"alice-new-pw"`+adminStepUp(t)+`}`)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"signInOff"`) {
		t.Fatalf("sign-in on with a password = %d %s", rec.Code, rec.Body)
	}
	if _, code := login(t, h, "alice", "alice-new-pw"); code != http.StatusOK {
		t.Fatalf("the new password after sign-in on = %d, want 200", code)
	}
}

// An administrator's sign-in that would leave no administrator able to sign
// in is refused last-admin, before the step-up and with it, and stays on.
func TestSignInOffOfTheLastAdminIsRefused(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	if _, err := db.CreateUser("boss", "boss-long-pw", metadb.RoleAdmin, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	// The caller's access ends, so boss is the last admin whose access never
	// expires.
	if _, err := db.UpdateUser(metadb.DefaultAdminName, metadb.Settings{AccountExpiresAt: ptrTo(time.Now().Add(24 * time.Hour))}); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{"signInOff":true}`, signInOffBody(t, true)} {
		if rec := doReq(t, h, "PATCH", "/api/users/boss", testToken, body); rec.Code != http.StatusConflict ||
			errCode(t, rec.Body.String()) != "last-admin" {
			t.Fatalf("turning off the last lasting admin's sign-in (%s) = %d %s, want 409 last-admin", body, rec.Code, rec.Body)
		}
	}
	u, err := db.User("boss")
	if err != nil || u.SignInOffAt != nil || u.SlackOnly() {
		t.Fatalf("boss = off %v marker %v, %v; want unchanged", u.SignInOffAt, u.SlackOnly(), err)
	}

	// With another admin standing, it goes through.
	if _, err := db.UpdateUser(metadb.DefaultAdminName, metadb.Settings{ClearAccountExpiry: true}); err != nil {
		t.Fatal(err)
	}
	if rec := doReq(t, h, "PATCH", "/api/users/boss", testToken, signInOffBody(t, true)); rec.Code != http.StatusOK {
		t.Fatalf("turning off another admin's sign-in = %d %s, want 200", rec.Code, rec.Body)
	}
}

func ptrTo[T any](v T) *T { return &v }

func TestSignInOffOfSelfIsRefused(t *testing.T) {
	h, db, _ := newMultiUserAPI(t)
	if _, err := db.CreateUser("boss", "boss-long-pw", metadb.RoleAdmin, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{"signInOff":true}`, signInOffBody(t, true)} {
		if rec := doReq(t, h, "PATCH", "/api/users/"+metadb.DefaultAdminName, testToken, body); rec.Code != http.StatusForbidden ||
			errCode(t, rec.Body.String()) != "self-target" {
			t.Fatalf("turning off one's own sign-in (%s) = %d %s, want 403 self-target", body, rec.Code, rec.Body)
		}
	}
	if rec := doReq(t, h, "GET", "/api/me", testToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("the caller after the refusal = %d %s", rec.Code, rec.Body)
	}
	// Sign-in already on stays on and asks nothing.
	if rec := doReq(t, h, "PATCH", "/api/users/"+metadb.DefaultAdminName, testToken, `{"signInOff":false}`); rec.Code != http.StatusOK {
		t.Fatalf("one's own sign-in on = %d %s, want 200", rec.Code, rec.Body)
	}
}

// meRequiresTwoFactor reports whether GET /api/me for the web session says
// the account owes a second factor.
func meRequiresTwoFactor(t *testing.T, f webFixture, session string) bool {
	t.Helper()
	rec := f.req(t, "GET", "/api/me", session, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/me = %d %s", rec.Code, rec.Body)
	}
	return strings.Contains(rec.Body.String(), `"twoFactorRequired":true`)
}

// With the switch on, an account the company login vouches for (bound, no
// password of its own, not an administrator) is not held to the setup
// routes. Unlinked, it is held at once; a bound account holding a password
// and an administrator are held as before.
func TestRequireTwoFactorSkipsABoundUser(t *testing.T) {
	s := newSlackFlow(t, false)
	patchRequireTwoFactor(t, s.f.h, true)
	if _, err := s.f.db.PutPick(metadb.Pick{ProviderID: s.id, Subject: bob.ID, DisplayName: bob.RealName,
		PickedBy: metadb.DefaultAdminName, PickedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	rec, _ := s.signIn(t, bob.ID, false)
	landsOn(t, rec, "/app/")
	session := webCookieOf(t, rec)
	if meRequiresTwoFactor(t, s.f, session) {
		t.Fatal("a Slack-only session reads as owing a second factor")
	}
	if rec := s.f.req(t, "POST", "/api/shares", session, `{"name":"x"}`); rec.Code != http.StatusCreated {
		t.Fatalf("a Slack-only session's share = %d %s, want 201", rec.Code, rec.Body)
	}

	if err := s.f.db.UnbindIdentity("bob-jones"); err != nil {
		t.Fatal(err)
	}
	if !meRequiresTwoFactor(t, s.f, session) {
		t.Fatal("the unlinked account's session does not owe a second factor")
	}
	wantSetupRequired(t, "the unlinked account's share", s.f.req(t, "POST", "/api/shares", session, `{"name":"y"}`))

	// Bound, keeping its password: held.
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: anna.ID, Username: "alice"}, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	alice := s.f.signIn(t, false)
	if !meRequiresTwoFactor(t, s.f, alice) {
		t.Fatal("a bound account holding a password does not owe a second factor")
	}

	// A bound administrator without a second factor: held.
	clearSeededAdminTOTP(t, s.f.db)
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: boss.ID, Username: metadb.DefaultAdminName},
		false, time.Now()); err != nil {
		t.Fatal(err)
	}
	wantSetupRequired(t, "a bound admin's share", doReq(t, s.f.h, "POST", "/api/shares", testToken, `{"name":"z"}`))
}

// An administrator always has a password of its own: promoting an account
// that signs in with the company login alone is refused, before the step-up
// and with it, unless the same edit gives it a password.
func TestPromotingASlackOnlyAccountIsRefused(t *testing.T) {
	s := newSlackFlow(t, false)
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: anna.ID, Username: "alice"}, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{"role":"admin"}`, `{"role":"admin"` + adminStepUp(t) + `}`} {
		rec := doReq(t, s.f.h, "PATCH", "/api/users/alice", testToken, body)
		if rec.Code != http.StatusConflict || errCode(t, rec.Body.String()) != "provider-bound" ||
			!strings.Contains(rec.Body.String(), providerLabel) {
			t.Fatalf("promoting a Slack-only account (%s) = %d %s, want 409 provider-bound naming the login", body, rec.Code, rec.Body)
		}
	}
	if u, err := s.f.db.User("alice"); err != nil || u.IsAdmin() {
		t.Fatalf("alice = role %q, %v; want still a user", u.Role, err)
	}
}

// A bound non-administrator signs in with the company login alone, so
// demoting a bound administrator drops its password in the same write,
// unless the edit sets one.
func TestDemotingABoundAdminDropsThePassword(t *testing.T) {
	s := newSlackFlow(t, false)
	for _, name := range []string{"boss", "chief"} {
		if _, err := s.f.db.CreateUser(name, name+"-long-pw", metadb.RoleAdmin, metadb.Settings{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: boss.ID, Username: "boss"}, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: anna.ID, Username: "chief"}, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	if rec := doReq(t, s.f.h, "PATCH", "/api/users/boss", testToken, `{"role":"user"`+adminStepUp(t)+`}`); rec.Code != http.StatusOK {
		t.Fatalf("demoting boss = %d %s", rec.Code, rec.Body)
	}
	u, err := s.f.db.User("boss")
	if err != nil || u.IsAdmin() || !u.SlackOnly() {
		t.Fatalf("boss = role %q marker %v, %v; want a user without a password", u.Role, u.SlackOnly(), err)
	}
	if _, code := login(t, s.f.h, "boss", "boss-long-pw"); code == http.StatusOK {
		t.Fatal("the demoted bound account still signs in with its password")
	}

	body := `{"role":"user","password":"chief-new-pw"` + adminStepUp(t) + `}`
	if rec := doReq(t, s.f.h, "PATCH", "/api/users/chief", testToken, body); rec.Code != http.StatusOK {
		t.Fatalf("demoting chief with a password = %d %s", rec.Code, rec.Body)
	}
	if u, err := s.f.db.User("chief"); err != nil || u.IsAdmin() || u.SlackOnly() {
		t.Fatalf("chief = role %q marker %v, %v; want a user keeping the password sent", u.Role, u.SlackOnly(), err)
	}
	if _, code := login(t, s.f.h, "chief", "chief-new-pw"); code != http.StatusOK {
		t.Fatalf("chief's new password = %d, want 200", code)
	}

	// An unbound administrator keeps its password through a demotion.
	if _, err := s.f.db.CreateUser("plain", "plain-long-pw", metadb.RoleAdmin, metadb.Settings{}); err != nil {
		t.Fatal(err)
	}
	if rec := doReq(t, s.f.h, "PATCH", "/api/users/plain", testToken, `{"role":"user"`+adminStepUp(t)+`}`); rec.Code != http.StatusOK {
		t.Fatalf("demoting plain = %d %s", rec.Code, rec.Body)
	}
	if u, err := s.f.db.User("plain"); err != nil || u.SlackOnly() {
		t.Fatalf("plain = marker %v, %v; want the password kept", u.SlackOnly(), err)
	}
}
