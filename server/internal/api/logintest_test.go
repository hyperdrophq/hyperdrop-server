package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login/oidctest"
	"hyperdrop/server/internal/metadb"
)

// The test sign-in: an administrator proves the credentials waiting in a
// company login's pending slot by signing in through the provider with
// them, and only then do they become the login's own.

// loginTestFixture is an oidcFixture with the seeded admin signed in on the
// web, the session elevated.
type loginTestFixture struct {
	oidcFixture
	session string
}

func newLoginTestFixture(t *testing.T) loginTestFixture {
	t.Helper()
	s := newOIDCFixture(t, true)
	session := s.f.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	if rec := s.f.req(t, "POST", "/api/web/session/elevate", session, `{"currentPassword":"`+testAdminPassword+`"`+seededAdminTOTP(t)+`}`); rec.Code != http.StatusOK {
		t.Fatalf("elevate = %d %s", rec.Code, rec.Body)
	}
	return loginTestFixture{oidcFixture: s, session: session}
}

// testPassword is the elevated admin's step-up on an admin route: the
// password alone.
const testPassword = `{"currentPassword":"` + testAdminPassword + `"}`

// pendingCreds are the fake issuer's credentials for a login of kind,
// admitting tenants (the issuer itself when none).
func (s loginTestFixture) pendingCreds(clientID string, tenants ...string) metadb.PendingCredentials {
	pc := metadb.PendingCredentials{ClientID: clientID, ClientSecret: oidctest.ClientSecret, Issuer: s.op.Issuer(),
		Label: "Acme SSO"}
	if len(tenants) == 0 {
		tenants = []string{s.op.Issuer()}
	}
	for _, t := range tenants {
		pc.Tenants = append(pc.Tenants, metadb.LoginTenant{ID: t, Label: t})
	}
	return pc
}

// fresh is a new login of kind whose only credentials wait in its pending
// slot: the fake issuer's, admitting tenants.
func (s loginTestFixture) fresh(t *testing.T, kind string, tenants ...string) string {
	t.Helper()
	id := s.createKind(t, kind)
	if err := s.f.db.SavePendingCredentials(id, s.pendingCreds(oidctest.ClientID, tenants...)); err != nil {
		t.Fatal(err)
	}
	return id
}

// live is a login of kind that is on with the client id "old-client",
// adopted straight in the store, and the fake issuer's credentials waiting
// in its pending slot.
func (s loginTestFixture) live(t *testing.T, kind string) string {
	t.Helper()
	id := s.createKind(t, kind)
	redirect, err := s.f.hd.redirectURL(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.f.db.SavePendingCredentials(id, s.pendingCreds("old-client")); err != nil {
		t.Fatal(err)
	}
	pc, err := s.f.db.PendingCredentials(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.f.db.AdoptPendingCredentials(id, metadb.Adoption{Proven: pc, RedirectURL: redirect}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.f.db.SetProviderEnabled(id, true, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := s.f.db.SavePendingCredentials(id, s.pendingCreds(oidctest.ClientID)); err != nil {
		t.Fatal(err)
	}
	return id
}

// postTest is POST /api/login-providers/{id}/test from session with body.
func (s loginTestFixture) postTest(t *testing.T, session, id, body string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	return s.f.req(t, "POST", providerPath(id, "/test"), session, body, edit...)
}

// naming is body, a JSON object, with "pending" set to the digest of the
// save waiting in the login id's pending slot: the save the test names.
func naming(t *testing.T, f webFixture, id, body string) string {
	t.Helper()
	return namingSave(t, body, slotDigest(t, f, id))
}

// namingSave is body, a JSON object, with "pending" set to digest.
func namingSave(t *testing.T, body, digest string) string {
	t.Helper()
	m := map[string]any{}
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatal(err)
	}
	m["pending"] = digest
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// beginTest starts the admin's test of the login id and answers the
// provider's address and the sign-in cookie, failing unless the route
// answered both.
func (s loginTestFixture) beginTest(t *testing.T, id string) (string, string) {
	t.Helper()
	rec := s.postTest(t, s.session, id, naming(t, s.f, id, testPassword))
	if rec.Code != http.StatusOK {
		t.Fatalf("test = %d %s, want 200 with the provider's address", rec.Code, rec.Body)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("test answered Cache-Control %q, want no-store", cc)
	}
	var out struct {
		URL string `json:"url"`
	}
	unmarshal(t, rec, &out)
	cookie := loginCookieOf(rec)
	if out.URL == "" || cookie == "" {
		t.Fatalf("test answered %s and set %v", rec.Body, rec.Header().Values("Set-Cookie"))
	}
	return out.URL, cookie
}

// callbackAt is the browser's return from the provider to the callback of
// the login id with the query back, carrying the sign-in cookie.
func (s loginTestFixture) callbackAt(t *testing.T, id string, back url.Values, cookie string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	edit = append([]func(*http.Request){navigation("cross-site"), withCookie(loginCookie, cookie)}, edit...)
	return s.f.req(t, "GET", "/login/"+id+"/callback?"+back.Encode(), "", "", edit...)
}

// testSignIn runs the admin's whole test of the login id: the route, the
// person at the fake issuer, and the callback, whose answer it returns.
func (s loginTestFixture) testSignIn(t *testing.T, id string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	authURL, cookie := s.beginTest(t, id)
	return s.callbackAt(t, id, s.op.Authorize(t, authURL), cookie, edit...)
}

// tokenCount is how many tokens and sessions the account name holds.
func (s loginTestFixture) tokenCount(t *testing.T, name string) int {
	t.Helper()
	u, err := s.f.db.User(name)
	if err != nil {
		t.Fatal(err)
	}
	return len(u.Tokens)
}

// mintsNothing fails when the callback's answer sets a session cookie.
func mintsNothing(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if setsNamedCookie(rec, webCookie) {
		t.Fatalf("%s set a web session: %v", what, rec.Header().Values("Set-Cookie"))
	}
}

// stillPending fails unless the login id is as before and the fake's
// credentials still wait in its pending slot.
func (s loginTestFixture) stillPending(t *testing.T, what, id string, before metadb.LoginProvider) {
	t.Helper()
	p := s.stored(t, id)
	if !p.HasPending || p.ClientID != before.ClientID || p.HasCredentials != before.HasCredentials ||
		(p.VerifiedAt == nil) != (before.VerifiedAt == nil) || (p.VerifiedAt != nil && !p.VerifiedAt.Equal(*before.VerifiedAt)) {
		t.Fatalf("%s: the login changed: %+v, was %+v", what, p, before)
	}
	if pc, err := s.f.db.PendingCredentials(id); err != nil || pc.ClientID != oidctest.ClientID {
		t.Fatalf("%s: pending = %+v, %v", what, pc, err)
	}
}

// landsRefused fails unless rec lands on the admin's logins page with code.
func landsRefused(t *testing.T, rec *httptest.ResponseRecorder, code string) {
	t.Helper()
	want := "/app/admin/teams/logins?login=" + code
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || loc != want && !strings.HasPrefix(loc, want+"&") {
		t.Fatalf("callback = %d to %q, want 303 to %q (%s)", rec.Code, loc, want, rec.Body)
	}
}

func TestATestProvesAndAdopts(t *testing.T) {
	s := newLoginTestFixture(t)
	id := s.fresh(t, "oidc")
	tokens := s.tokenCount(t, metadb.DefaultAdminName)
	rec := s.testSignIn(t, id)
	landsOn(t, rec, "/app/admin/teams/logins?tested="+id)
	mintsNothing(t, "the test", rec)
	if !clearsCookie(rec, loginCookie) {
		t.Fatalf("the test's callback left the sign-in cookie: %v", rec.Header().Values("Set-Cookie"))
	}
	redirect, err := s.f.hd.redirectURL(id)
	if err != nil {
		t.Fatal(err)
	}
	p := s.stored(t, id)
	if p.VerifiedAt == nil || !p.HasCredentials || p.HasPending || p.RedirectURL != redirect ||
		p.ClientID != oidctest.ClientID || p.Enabled {
		t.Fatalf("the login after its test = %+v", p)
	}
	if id, err := s.f.db.IdentityBySubject(id, "u-1"); err != nil || id.Username != metadb.DefaultAdminName {
		t.Fatalf("the proven person = %+v, %v; want bound to the admin", id, err)
	}
	if n := s.tokenCount(t, metadb.DefaultAdminName); n != tokens {
		t.Fatalf("the admin holds %d tokens after the test, %d before", n, tokens)
	}
	reqs := s.op.AuthRequests()
	if len(reqs) != 1 || reqs[0].Get("code_challenge") == "" || reqs[0].Get("redirect_uri") != redirect {
		t.Fatalf("the test's authorize requests = %v", reqs)
	}
}

func TestATestIsAdmitted(t *testing.T) {
	s := newLoginTestFixture(t)
	id := s.createKind(t, "oidc")
	wantRefusal(t, "a login with nothing pending", s.postTest(t, s.session, id, testPassword),
		http.StatusConflict, "provider-not-ready")
	wantRefusal(t, "an unknown login", s.postTest(t, s.session, "nope", testPassword), http.StatusNotFound, "not-found")
	if err := s.f.db.SavePendingCredentials(id, s.pendingCreds(oidctest.ClientID)); err != nil {
		t.Fatal(err)
	}
	alice := s.f.signIn(t, false)
	if rec := s.postTest(t, alice, id, `{"currentPassword":"alice-pw"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("a non-admin's test = %d %s, want 403", rec.Code, rec.Body)
	}
	wantRefusal(t, "a test from a device token", s.admin(t, "POST", providerPath(id, "/test"), `{"currentPassword":"`+testAdminPassword+`"}`),
		http.StatusBadRequest, "web-session-only")
	wantRefusal(t, "a test without the step-up", s.postTest(t, s.session, id, `{}`), http.StatusForbidden, "step-up-required")
	wantRefusal(t, "a test with a wrong password", s.postTest(t, s.session, id, naming(t, s.f, id, `{"currentPassword":"wrong"}`)),
		http.StatusUnauthorized, "wrong-password")
	if rec := s.postTest(t, s.session, id, `{"currentPassword":"x","clientId":"y"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("a test with an unknown field = %d %s, want 400", rec.Code, rec.Body)
	}
	s.f.lockLogins(t)
	wantLocked(t, "a test on a locked server", s.postTest(t, s.session, id, naming(t, s.f, id, testPassword)))
	s.f.unlockLogins(t, webAppHost)
	s.op.Down(true)
	wantRefusal(t, "a test while the issuer is down", s.postTest(t, s.session, id, naming(t, s.f, id, testPassword)),
		http.StatusServiceUnavailable, "provider-unavailable")
	s.op.Down(false)
	if p := s.stored(t, id); p.HasCredentials || !p.HasPending {
		t.Fatalf("a refused test changed the login: %+v", p)
	}
	if n := len(s.op.AuthRequests()); n != 0 {
		t.Fatalf("%d sign-ins reached the issuer", n)
	}
	s.beginTest(t, id)

	// A login whose kind proves its credentials otherwise takes no test,
	// whatever waits in its pending slot.
	s.drop(t, id)
	slack := s.create(t).ID
	if err := s.f.db.SavePendingCredentials(slack, s.pendingCreds(oidctest.ClientID)); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, "a Slack login's test", s.postTest(t, s.session, slack, testPassword), http.StatusConflict, "provider-not-ready")
}

func TestATestRefusals(t *testing.T) {
	t.Run("cancelled", func(t *testing.T) {
		s := newLoginTestFixture(t)
		id := s.fresh(t, "oidc")
		before := s.stored(t, id)
		authURL, cookie := s.beginTest(t, id)
		s.op.Deny()
		rec := s.callbackAt(t, id, s.op.Authorize(t, authURL), cookie)
		landsRefused(t, rec, "cancelled")
		mintsNothing(t, "a cancelled test", rec)
		s.stillPending(t, "a cancelled test", id, before)
	})
	t.Run("a bad proof", func(t *testing.T) {
		s := newLoginTestFixture(t)
		id := s.fresh(t, "oidc")
		before := s.stored(t, id)
		addr := from("198.51.100.91:4000")
		key := loginGuessPrefix + addrKey("198.51.100.91")
		guesses := len(failures(s.f.hd.limits.login, key))
		s.op.Tamper("signature")
		rec := s.testSignIn(t, id, addr)
		landsRefused(t, rec, "login-mismatch")
		mintsNothing(t, "a test with a forged token", rec)
		s.stillPending(t, "a test with a forged token", id, before)
		if n := len(failures(s.f.hd.limits.login, key)); n != guesses+1 {
			t.Fatalf("a forged token counted %d guesses on the callback lockout, want 1", n-guesses)
		}
	})
	t.Run("not a member", func(t *testing.T) {
		s := newLoginTestFixture(t)
		id := s.fresh(t, "google", "acme.com")
		before := s.stored(t, id)
		s.op.NextSignIn(map[string]any{"hd": "other.com"})
		rec := s.testSignIn(t, id)
		landsRefused(t, rec, "no-access")
		if !strings.Contains(rec.Header().Get("Location"), "reason=not-a-member") {
			t.Fatalf("a person from another domain lands on %q, want reason not-a-member", rec.Header().Get("Location"))
		}
		if q := s.op.AuthRequests(); len(q) != 1 || q[0].Get("hd") != "acme.com" {
			t.Fatalf("the test asked Google for the domain %v, want the pending one", q)
		}
		s.stillPending(t, "a person from another domain", id, before)
	})
	t.Run("identity taken", func(t *testing.T) {
		s := newLoginTestFixture(t)
		id := s.live(t, "oidc")
		if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: id, Subject: "u-1", Username: "alice"}, false, false, time.Now()); err != nil {
			t.Fatal(err)
		}
		before := s.stored(t, id)
		rec := s.testSignIn(t, id)
		landsRefused(t, rec, "identity-taken")
		mintsNothing(t, "a test as another account's person", rec)
		s.stillPending(t, "a test as another account's person", id, before)
		if _, err := s.f.db.IdentityOf(metadb.DefaultAdminName); err == nil {
			t.Fatal("the admin was bound by a refused test")
		}
	})
	t.Run("another person", func(t *testing.T) {
		s := newLoginTestFixture(t)
		id := s.live(t, "oidc")
		if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: id, Subject: "u-9", Username: metadb.DefaultAdminName}, false, false, time.Now()); err != nil {
			t.Fatal(err)
		}
		before := s.stored(t, id)
		rec := s.testSignIn(t, id)
		landsRefused(t, rec, "other-person")
		mintsNothing(t, "a test as another person", rec)
		s.stillPending(t, "a test as another person", id, before)
		if _, err := s.f.db.IdentityBySubject(id, "u-1"); err == nil {
			t.Fatal("the other person was bound by a refused test")
		}
	})
}

// A test adopts only the save it started from: any save to the pending slot
// between the test's start and its callback, even of the same values, ends
// the test as expired before the provider is asked, with nothing adopted,
// the newer save still pending and no guess counted.
func TestATestAdoptsOnlyTheCredentialsItProved(t *testing.T) {
	type resave struct {
		name    string
		kind    string
		first   func(s loginTestFixture) metadb.PendingCredentials
		claims  map[string]any
		resaved func(t *testing.T, s loginTestFixture, id string) metadb.PendingCredentials
	}
	store := func(edit func(*metadb.PendingCredentials)) func(*testing.T, loginTestFixture, string) metadb.PendingCredentials {
		return func(t *testing.T, s loginTestFixture, id string) metadb.PendingCredentials {
			t.Helper()
			pc, err := s.f.db.PendingCredentials(id)
			if err != nil {
				t.Fatal(err)
			}
			edit(&pc)
			if err := s.f.db.SavePendingCredentials(id, pc); err != nil {
				t.Fatal(err)
			}
			return pc
		}
	}
	withClaim := func(s loginTestFixture) metadb.PendingCredentials {
		pc := s.pendingCreds(oidctest.ClientID)
		pc.Settings = metadb.ProviderSettings{RequiredClaim: "groups", RequiredValue: "staff"}
		return pc
	}
	for _, c := range []resave{
		{name: "another client id", kind: "oidc",
			first: func(s loginTestFixture) metadb.PendingCredentials { return s.pendingCreds(oidctest.ClientID) },
			resaved: func(t *testing.T, s loginTestFixture, id string) metadb.PendingCredentials {
				t.Helper()
				rec := s.credentials(t, id, jsonBody(t, map[string]any{"issuer": s.op.Issuer(), "clientId": "other-client",
					"clientSecret": "other-secret", "label": "Acme SSO"}, true))
				if rec.Code != http.StatusOK {
					t.Fatalf("saving other credentials = %d %s", rec.Code, rec.Body)
				}
				pc, err := s.f.db.PendingCredentials(id)
				if err != nil {
					t.Fatal(err)
				}
				return pc
			}},
		{name: "one more domain", kind: "google",
			first: func(s loginTestFixture) metadb.PendingCredentials {
				return s.pendingCreds(oidctest.ClientID, "acme.com")
			},
			claims: map[string]any{"hd": "acme.com"},
			resaved: store(func(pc *metadb.PendingCredentials) {
				pc.Tenants = append(pc.Tenants, metadb.LoginTenant{ID: "acme.org", Label: "acme.org"})
			})},
		{name: "the required claim dropped", kind: "oidc", first: withClaim,
			claims:  map[string]any{"groups": []string{"staff"}},
			resaved: store(func(pc *metadb.PendingCredentials) { pc.Settings = metadb.ProviderSettings{} })},
		{name: "the same values again", kind: "oidc",
			first:   func(s loginTestFixture) metadb.PendingCredentials { return s.pendingCreds(oidctest.ClientID) },
			resaved: store(func(*metadb.PendingCredentials) {})},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newLoginTestFixture(t)
			id := s.createKind(t, c.kind)
			if err := s.f.db.SavePendingCredentials(id, c.first(s)); err != nil {
				t.Fatal(err)
			}
			s.op.NextSignIn(c.claims)
			authURL, cookie := s.beginTest(t, id)
			second := c.resaved(t, s, id)
			back := s.op.Authorize(t, authURL)
			addr := from("198.51.100.92:4000")
			key := loginGuessPrefix + addrKey("198.51.100.92")
			guesses := len(failures(s.f.hd.limits.login, key))
			rec := s.callbackAt(t, id, back, cookie, addr)
			landsOn(t, rec, "/app/admin/teams/logins?login=login-expired")
			mintsNothing(t, "a test of an older save", rec)
			if n := len(failures(s.f.hd.limits.login, key)); n != guesses {
				t.Fatalf("a test of an older save counted %d guesses on the callback lockout", n-guesses)
			}
			if p := s.stored(t, id); p.HasCredentials || p.VerifiedAt != nil || !p.HasPending {
				t.Fatalf("the login after the test = %+v, want nothing adopted", p)
			}
			pc, err := s.f.db.PendingCredentials(id)
			second.At, pc.At = time.Time{}, time.Time{}
			if err != nil || !reflect.DeepEqual(pc, second) {
				t.Fatalf("pending = %+v, %v; want the newer save %+v", pc, err, second)
			}
			if _, err := s.f.db.IdentityOf(metadb.DefaultAdminName); err == nil {
				t.Fatal("the admin was bound by a test of an older save")
			}
		})
	}

	// A test start naming no save is refused the same way.
	s := newLoginTestFixture(t)
	id := s.fresh(t, "oidc")
	const raw = "a-test-start-with-no-digest"
	if _, err := s.f.db.CreateLoginStart(metadb.LoginStart{ProviderID: id, Nonce: "n-1", Purpose: purposeTest,
		Username: metadb.DefaultAdminName, PKCEVerifier: "v"}, raw, time.Now()); err != nil {
		t.Fatal(err)
	}
	rec := s.callbackAt(t, id, url.Values{"code": {"c"}, "state": {raw}}, raw)
	landsOn(t, rec, "/app/admin/teams/logins?login=login-expired")
	if p := s.stored(t, id); p.HasCredentials || !p.HasPending {
		t.Fatalf("the login after a test with no digest = %+v", p)
	}
}

func TestATestOnALiveLoginRotates(t *testing.T) {
	s := newLoginTestFixture(t)
	id := s.live(t, "oidc")
	clientOf := func(what string) string {
		t.Helper()
		rec, _ := s.start(t, id)
		loc, err := url.Parse(rec.Header().Get("Location"))
		if rec.Code != http.StatusFound || err != nil {
			t.Fatalf("%s: start = %d %s", what, rec.Code, rec.Header().Get("Location"))
		}
		return loc.Query().Get("client_id")
	}
	if got := clientOf("before the test"); got != "old-client" {
		t.Fatalf("a sign-in before the test uses %q, want old-client", got)
	}
	people := map[string]string{"bob": "u-2", "carol": "u-3"}
	for name, subject := range people {
		seedUser(t, s.f.db, name)
		if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: id, Subject: subject, Username: name}, false, false, time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.f.db.MintWebSessionForIdentity(metadb.IdentitySignIn{ProviderID: id, Subject: subject, Username: name,
			Label: "signed in"}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	tokens := map[string]int{}
	for _, name := range []string{"bob", "carol", metadb.DefaultAdminName} {
		tokens[name] = s.tokenCount(t, name)
	}
	landsOn(t, s.testSignIn(t, id), "/app/admin/teams/logins?tested="+id)
	p := s.stored(t, id)
	if !p.Enabled || p.ClientID != oidctest.ClientID || p.HasPending {
		t.Fatalf("the login after its test = %+v, want on with the new client id", p)
	}
	for name, n := range tokens {
		if got := s.tokenCount(t, name); got != n {
			t.Fatalf("%s holds %d tokens after the rotation, %d before", name, got, n)
		}
	}
	for name, subject := range people {
		if bound, err := s.f.db.IdentityBySubject(id, subject); err != nil || bound.Username != name {
			t.Fatalf("%s after the rotation = %+v, %v", subject, bound, err)
		}
	}
	if got := clientOf("after the test"); got != oidctest.ClientID {
		t.Fatalf("a sign-in after the test uses %q, want %q", got, oidctest.ClientID)
	}
}

func TestATestStartIsNoSignIn(t *testing.T) {
	s := newLoginTestFixture(t)
	id := s.live(t, "oidc")
	before := s.stored(t, id)

	// The test's start, brought back to another login's callback.
	authURL, cookie := s.beginTest(t, id)
	rec := s.callbackAt(t, "another-login", s.op.Authorize(t, authURL), cookie)
	landsRefused(t, rec, "login-mismatch")
	mintsNothing(t, "a test brought to another login", rec)
	s.stillPending(t, "a test brought to another login", id, before)

	// A sign-in's cookie on the test's callback, and the test's cookie on
	// the sign-in's.
	_, signIn := s.start(t, id)
	authURL, cookie = s.beginTest(t, id)
	rec = s.callbackAt(t, id, s.op.Authorize(t, authURL), signIn)
	landsOn(t, rec, "/app/sign-in?login=login-mismatch")
	mintsNothing(t, "a sign-in's cookie on a test's callback", rec)
	rec = s.callbackAt(t, id, url.Values{"code": {"c"}, "state": {signIn}}, cookie)
	landsRefused(t, rec, "login-mismatch")
	mintsNothing(t, "a test's cookie on a sign-in's callback", rec)
	s.stillPending(t, "crossed starts", id, before)
	if _, err := s.f.db.IdentityOf(metadb.DefaultAdminName); err == nil {
		t.Fatal("the admin was bound by a crossed start")
	}
}

// A test names the save it tests: the login's record answers the digest of
// the save waiting (pending.id), and the test route starts only the test of
// that save. A request naming none is 400; one naming a save another save
// or a paste has replaced is 409 pending-changed, decided before the
// step-up counts, before a place on the caps is taken and before a start
// is stored.
func TestATestNamesTheWaitingSave(t *testing.T) {
	s := newLoginTestFixture(t)
	id := s.fresh(t, "oidc")
	shown := slotDigest(t, s.f, id)
	rec := s.admin(t, "GET", providerPath(id, ""), "")
	var out providerOut
	unmarshal(t, rec, &out)
	if out.Pending == nil || out.Pending.ID == "" || out.Pending.ID != shown {
		t.Fatalf("the login's record names the waiting save %+v, want %q", out.Pending, shown)
	}

	for _, body := range []string{testPassword, namingSave(t, testPassword, "")} {
		wantRefusal(t, "a test naming no save", s.postTest(t, s.session, id, body), http.StatusBadRequest, "invalid")
	}
	noStart(t, "a test naming no save", s.f)

	replaced := []struct {
		name string
		save func()
	}{
		{"a typed save", func() {
			if rec := s.credentials(t, id, jsonBody(t, pasteFields("oidc", s.op), true)); rec.Code != http.StatusOK {
				t.Fatalf("the typed save = %d %s", rec.Code, rec.Body)
			}
		}},
		{"a paste", func() {
			raw := s.mintSetupLink(t, id)
			if rec := pasteBody(t, s.f, raw, jsonBody(t, pasteFields("oidc", s.op), false)); rec.Code != http.StatusOK {
				t.Fatalf("the paste = %d %s", rec.Code, rec.Body)
			}
		}},
	}
	const addr = "198.51.100.74:5000"
	for _, c := range replaced {
		c.save()
		if slotDigest(t, s.f, id) == shown {
			t.Fatalf("%s left the shown save waiting", c.name)
		}
		guesses := stepUpGuesses(s.f, metadb.DefaultAdminName)
		served := s.op.Served()
		for _, body := range []string{testPassword, `{"currentPassword":"wrong"}`} {
			rec := s.postTest(t, s.session, id, namingSave(t, body, shown), from(addr))
			wantRefusal(t, "a test of a replaced save after "+c.name, rec, http.StatusConflict, "pending-changed")
			var refused struct {
				Error string `json:"error"`
			}
			unmarshal(t, rec, &refused)
			if refused.Error != "Other details wait now. Check them before you test." {
				t.Fatalf("the refusal says %q", refused.Error)
			}
			if loginCookieOf(rec) != "" {
				t.Fatalf("a refused test set %v", rec.Header().Values("Set-Cookie"))
			}
		}
		noStart(t, "a test of a replaced save after "+c.name, s.f)
		if n := stepUpGuesses(s.f, metadb.DefaultAdminName) - guesses; n != 0 {
			t.Fatalf("a test of a replaced save counted %d step-up guesses", n)
		}
		if n := s.op.Served() - served; n != 0 {
			t.Fatalf("a test of a replaced save sent the issuer %d requests", n)
		}
		shown = slotDigest(t, s.f, id)
	}

	// The cap's places all held: a stale name is still the 409, never the
	// cap's refusal, so it is decided before a place is taken.
	heldPast(t, s.f, addr)
	held := startsHeld(s.f)
	wantRefusal(t, "a test of a replaced save past the cap", s.postTest(t, s.session, id, namingSave(t, testPassword, "0123"), from(addr)),
		http.StatusConflict, "pending-changed")
	if n := startsHeld(s.f); n != held {
		t.Fatalf("a refused test holds %d places, %d before", n, held)
	}
	s.f.hd.loginStarts.mu.Lock()
	clear(s.f.hd.loginStarts.m)
	s.f.hd.loginStarts.mu.Unlock()

	// The test of the save shown starts, for exactly that save.
	s.beginTest(t, id)
	if purpose, _, digest := testStartRow(t, s.f); purpose != purposeTest || digest != shown {
		t.Fatalf("the start = %q of %q, want a test of %q", purpose, digest, shown)
	}
}
