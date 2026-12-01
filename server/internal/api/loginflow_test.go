package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/login/slacktest"
	"hyperdrop/server/internal/metadb"
)

// providerLabel is the label every test provider carries, so a server
// string that names the provider by anything but its label shows.
const providerLabel = "Example ID"

// The fake's people: a member, a second member, a guest and the admin's
// own Slack account.
var (
	anna  = slacktest.User{ID: "U1", TeamID: slacktest.Team, Name: "anna", RealName: "Anna Smith", Email: "anna@example.test"}
	bob   = slacktest.User{ID: "U2", TeamID: slacktest.Team, Name: "bob", RealName: "Bob Jones", Email: "bob@example.test"}
	guest = slacktest.User{ID: "U3", TeamID: slacktest.Team, Name: "gus", RealName: "Gus Guest", IsRestricted: true}
	boss  = slacktest.User{ID: "U9", TeamID: slacktest.Team, Name: "boss", RealName: "The Admin"}
)

// setUpSlack has people in one group see each other on f's server and sets
// up a company login against a new fake Slack: labelled providerLabel,
// verified, enabled, admitting the fake's workspace, auto-creating accounts
// when autoCreate, with a default quota of 1 GiB. The fake knows anna, bob, the guest and
// boss. It answers the fake and the provider's id.
func setUpSlack(t *testing.T, f webFixture, autoCreate bool) (*slacktest.Fake, string) {
	t.Helper()
	fake := slacktest.New(t)
	for _, u := range []slacktest.User{anna, bob, guest, boss} {
		fake.AddUser(u)
	}
	f.hd.logins = newLoginRegistry(f.db, fake.Endpoints())
	f.hd.recheckGap = 0
	now := time.Now()
	if err := f.db.SetWhoSeesWhom(metadb.WhoGroup, now); err != nil {
		t.Fatal(err)
	}
	p, err := f.db.CreateLoginProvider("slack", 1<<30, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetProviderCredentials(p.ID, slacktest.ClientID, providerLabel, "",
		[]metadb.LoginTenant{{ID: slacktest.Team, Label: slacktest.TeamName}},
		metadb.ProviderSecrets{ClientSecret: slacktest.ClientSecret, RosterToken: slacktest.BotToken}, "", now); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetProviderAdmission(p.ID, autoCreate, 1<<30); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.SetProviderEnabled(p.ID, true); err != nil {
		t.Fatal(err)
	}
	return fake, p.ID
}

// slackFlow drives a browser through a sign-in with the fake Slack on f.
type slackFlow struct {
	f    webFixture
	fake *slacktest.Fake
	id   string
}

func newSlackFlow(t *testing.T, autoCreate bool) slackFlow {
	t.Helper()
	f := newWebFixture(t, true)
	fake, id := setUpSlack(t, f, autoCreate)
	return slackFlow{f: f, fake: fake, id: id}
}

// withCookie adds a cookie to a request.
func withCookie(name, value string) func(*http.Request) {
	return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: name, Value: value}) }
}

// navigation makes a request a top-level navigation arriving from site.
func navigation(site string) func(*http.Request) {
	return func(r *http.Request) {
		r.Header.Del("Origin")
		r.Header.Del("X-HyperDrop-Client")
		r.Header.Set("Sec-Fetch-Site", site)
	}
}

// loginCookieOf is the value of the sign-in cookie rec sets, "" when it
// sets none or clears it.
func loginCookieOf(rec *httptest.ResponseRecorder) string {
	for _, c := range rec.Result().Cookies() {
		if c.Name == loginCookie && c.MaxAge >= 0 {
			return c.Value
		}
	}
	return ""
}

// setsNamedCookie reports whether rec sets the named cookie to a value.
func setsNamedCookie(rec *httptest.ResponseRecorder, name string) bool {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name && c.Value != "" && c.MaxAge >= 0 {
			return true
		}
	}
	return false
}

// clearsCookie reports whether rec clears the named cookie.
func clearsCookie(rec *httptest.ResponseRecorder, name string) bool {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name && c.MaxAge < 0 {
			return true
		}
	}
	return false
}

// start asks the server to begin a sign-in and answers its answer and the
// sign-in cookie.
func (s slackFlow) start(t *testing.T, keep bool, edit ...func(*http.Request)) (*httptest.ResponseRecorder, string) {
	t.Helper()
	k := "0"
	if keep {
		k = "1"
	}
	edit = append([]func(*http.Request){navigation("same-origin")}, edit...)
	rec := s.f.req(t, "GET", "/login/"+s.id+"/start?keep="+k+"&purpose=sign-in", "", "", edit...)
	return rec, loginCookieOf(rec)
}

// atSlack takes the browser from the start's redirect through the fake's
// authorize page as subject, and answers where the fake sends it back to.
func (s slackFlow) atSlack(t *testing.T, startRec *httptest.ResponseRecorder, subject string) *url.URL {
	t.Helper()
	if startRec.Code != http.StatusFound {
		t.Fatalf("start = %d %s, want 302 to Slack", startRec.Code, startRec.Body)
	}
	return s.authorizeAt(t, startRec.Header().Get("Location"), subject)
}

// authorizeAt takes the browser to the fake's authorize address authURL as
// subject, and answers where the fake sends it back to.
func (s slackFlow) authorizeAt(t *testing.T, authURL, subject string) *url.URL {
	t.Helper()
	s.fake.NextSignIn(subject)
	client := *s.fake.Endpoints().HTTPClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	back, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || err != nil {
		t.Fatalf("the fake's authorize = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	return back
}

// callback is the browser's return from Slack to back, carrying the
// sign-in cookie when cookie is set.
func (s slackFlow) callback(t *testing.T, back *url.URL, cookie string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	edit = append([]func(*http.Request){navigation("cross-site")}, edit...)
	if cookie != "" {
		edit = append(edit, withCookie(loginCookie, cookie))
	}
	return s.f.req(t, "GET", back.RequestURI(), "", "", edit...)
}

// signIn runs a whole sign-in as subject and answers the callback's answer
// and the sign-in cookie.
func (s slackFlow) signIn(t *testing.T, subject string, keep bool, edit ...func(*http.Request)) (*httptest.ResponseRecorder, string) {
	t.Helper()
	rec, cookie := s.start(t, keep, edit...)
	return s.callback(t, s.atSlack(t, rec, subject), cookie, edit...), cookie
}

// post is a POST from the web app carrying the sign-in cookie.
func (s slackFlow) post(t *testing.T, path, cookie, body string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	if cookie != "" {
		edit = append([]func(*http.Request){withCookie(loginCookie, cookie)}, edit...)
	}
	return s.f.req(t, "POST", path, "", body, edit...)
}

// landsOn fails unless rec is the callback's 303 to want, a path and query
// under the web client.
func landsOn(t *testing.T, rec *httptest.ResponseRecorder, want string) {
	t.Helper()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
		t.Fatalf("callback = %d to %q, want 303 to %q (%s)", rec.Code, rec.Header().Get("Location"), want, rec.Body)
	}
}

func TestLoginOptionsListsOnlyAReadyProvider(t *testing.T) {
	s := newSlackFlow(t, true)
	options := func() []map[string]string {
		t.Helper()
		rec := s.f.req(t, "GET", "/api/web/login-options", "", "")
		var out struct {
			Providers []map[string]string `json:"providers"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.Providers == nil {
			t.Fatalf("login options = %d %s, want 200 with a list", rec.Code, rec.Body)
		}
		return out.Providers
	}
	got := options()
	if len(got) != 1 || got[0]["id"] != s.id || got[0]["kind"] != "slack" || got[0]["name"] != "Slack" || got[0]["label"] != providerLabel {
		t.Fatalf("a ready provider = %v", got)
	}

	if _, err := s.f.db.SetProviderEnabled(s.id, false); err != nil {
		t.Fatal(err)
	}
	if got := options(); len(got) != 0 {
		t.Fatalf("a disabled provider is listed: %v", got)
	}
	if _, err := s.f.db.SetProviderEnabled(s.id, true); err != nil {
		t.Fatal(err)
	}

	// Credentials verified with another redirect address than the server's
	// owe the provider the new one.
	if err := s.f.db.SetProviderCredentials(s.id, slacktest.ClientID, providerLabel, "",
		[]metadb.LoginTenant{{ID: slacktest.Team, Label: slacktest.TeamName}},
		metadb.ProviderSecrets{ClientSecret: slacktest.ClientSecret, RosterToken: slacktest.BotToken},
		"https://old.example/login/"+s.id+"/callback", time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := options(); len(got) != 0 {
		t.Fatalf("a provider that needs its redirect address is listed: %v", got)
	}
	verified(t, s)
	if got := options(); len(got) != 1 {
		t.Fatalf("a provider verified with the server's redirect address is not listed: %v", got)
	}

	if _, err := s.f.db.ClearProviderCredentials(s.id); err != nil {
		t.Fatal(err)
	}
	if got := options(); len(got) != 0 {
		t.Fatalf("an unverified provider is listed: %v", got)
	}

	// A server without a domain has no address Slack can send the browser
	// back to.
	bare := newWebFixture(t, false)
	setUpSlack(t, bare, true)
	rec := bare.req(t, "GET", "/api/web/login-options", "", "")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"providers":[]}` {
		t.Fatalf("login options without a domain = %d %s, want an empty list", rec.Code, rec.Body)
	}
}

func TestTheSignInCookieIsHostOnlyAndLax(t *testing.T) {
	s := newSlackFlow(t, true)
	rec, cookie := s.start(t, false)
	if cookie == "" {
		t.Fatalf("start set no sign-in cookie: %v", rec.Header().Values("Set-Cookie"))
	}
	nameValue, attrs := cookieAttributes(t, rec)
	if nameValue != loginCookie+"="+cookie || strings.Join(attrs, "; ") != "HttpOnly; Max-Age=600; Path=/; SameSite=Lax; Secure" {
		t.Fatalf("Set-Cookie = %q %q", nameValue, attrs)
	}
}

func TestSlackSendsNoPKCE(t *testing.T) {
	s := newSlackFlow(t, true)
	rec, cookie := s.start(t, false)
	authorize, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := authorize.Query()
	if q.Has("code_challenge") || q.Has("code_challenge_method") {
		t.Fatalf("the authorize address carries a PKCE challenge: %s", authorize)
	}
	if q.Get("state") != cookie || q.Get("nonce") == "" || q.Get("redirect_uri") != "https://"+webAppHost+"/login/"+s.id+"/callback" {
		t.Fatalf("the authorize address = %s, want the cookie's state, a nonce and the callback", authorize)
	}
	st, err := s.f.db.ConsumeLoginStart(cookie, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if st.PKCEVerifier != "" {
		t.Fatalf("the stored start carries a verifier")
	}
}

func TestAutoCreateAsksFirst(t *testing.T) {
	s := newSlackFlow(t, true)
	rec, cookie := s.signIn(t, anna.ID, true)
	landsOn(t, rec, "/app/sign-in?step=choose")
	if setsNamedCookie(rec, webCookie) || clearsCookie(rec, loginCookie) {
		t.Fatalf("the choice set %v", rec.Header().Values("Set-Cookie"))
	}
	if _, err := s.f.db.User("anna-smith"); err == nil {
		t.Fatal("an account exists before the person chose to create it")
	}

	rec = s.post(t, "/api/web/login/choose", cookie, `{"create":true}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"username":"anna-smith"`) {
		t.Fatalf("choose create = %d %s", rec.Code, rec.Body)
	}
	session := webCookieOf(t, rec)
	if !clearsCookie(rec, loginCookie) || !setsNamedCookie(rec, knownCookie) {
		t.Fatalf("choose create set %v, want the sign-in cookie cleared and a known-browser cookie", rec.Header().Values("Set-Cookie"))
	}
	u, err := s.f.db.User("anna-smith")
	if err != nil {
		t.Fatal(err)
	}
	if u.Role != metadb.RoleUser || u.QuotaBytes != 1<<30 || !u.SlackOnly() {
		t.Fatalf("the created account = role %q quota %d slack-only %v", u.Role, u.QuotaBytes, u.SlackOnly())
	}
	if rec := s.f.req(t, "GET", "/api/web/session", session, ""); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"username":"anna-smith"`) || !strings.Contains(rec.Body.String(), `"keep":true`) {
		t.Fatalf("the new session = %d %s", rec.Code, rec.Body)
	}
	if rec := s.post(t, "/api/web/login/choose", cookie, `{"create":true}`); rec.Code != http.StatusGone ||
		errCode(t, rec.Body.String()) != "login-expired" {
		t.Fatalf("a second choice = %d %s, want 410 login-expired", rec.Code, rec.Body)
	}
}

func TestIAlreadyHaveAnAccountParksTheSignInForTheConnect(t *testing.T) {
	s := newSlackFlow(t, true)
	rec, cookie := s.signIn(t, anna.ID, false)
	landsOn(t, rec, "/app/sign-in?step=choose")
	rec = s.post(t, "/api/web/login/choose", cookie, `{"create":false}`)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"continue":"password"}` || setsNamedCookie(rec, webCookie) {
		t.Fatalf("choose not create = %d %s", rec.Code, rec.Body)
	}
	parked, err := s.f.db.TakeParkedStart(cookie, "connect", time.Now())
	if err != nil {
		t.Fatalf("the start parked for the connect: %v", err)
	}
	if parked.ProviderID != s.id || parked.VerifiedSubject != anna.ID || parked.VerifiedName != anna.RealName {
		t.Fatalf("the parked start = %+v", parked)
	}
	if _, err := s.f.db.User("anna-smith"); err == nil {
		t.Fatal("choosing an existing account created one")
	}
}

func TestAPickSignsStraightIn(t *testing.T) {
	s := newSlackFlow(t, false)
	if _, err := s.f.db.PutPick(metadb.Pick{ProviderID: s.id, Subject: bob.ID, DisplayName: bob.RealName,
		QuotaBytes: 5 << 20, PickedBy: metadb.DefaultAdminName, PickedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	rec, _ := s.signIn(t, bob.ID, true)
	landsOn(t, rec, "/app/")
	session := webCookieOf(t, rec)
	if !clearsCookie(rec, loginCookie) || !setsNamedCookie(rec, knownCookie) {
		t.Fatalf("the sign-in set %v", rec.Header().Values("Set-Cookie"))
	}
	u, err := s.f.db.User("bob-jones")
	if err != nil {
		t.Fatal(err)
	}
	if u.Role != metadb.RoleUser || u.QuotaBytes != 5<<20 {
		t.Fatalf("the picked account = role %q quota %d", u.Role, u.QuotaBytes)
	}
	if picks, err := s.f.db.Picks(s.id); err != nil || len(picks) != 0 {
		t.Fatalf("picks after the first sign-in = %v, %v", picks, err)
	}
	if rec := s.f.req(t, "GET", "/api/web/session", session, ""); rec.Code != http.StatusOK {
		t.Fatalf("the session = %d %s", rec.Code, rec.Body)
	}

	// Bound now, the next sign-in goes straight to the account.
	rec, _ = s.signIn(t, bob.ID, false)
	landsOn(t, rec, "/app/")
	if raw := webCookieOf(t, rec); raw == session || setsNamedCookie(rec, knownCookie) {
		t.Fatalf("the second sign-in set %v", rec.Header().Values("Set-Cookie"))
	}
	if users, err := s.f.db.Users(); err != nil || len(users) != 3 {
		t.Fatalf("accounts = %d, %v; want admin, alice and bob-jones", len(users), err)
	}
}

func TestNoPickNoAutoCreateIsNoAccess(t *testing.T) {
	s := newSlackFlow(t, false)
	rec, _ := s.signIn(t, anna.ID, false)
	landsOn(t, rec, "/app/sign-in?login=no-access&reason=not-picked")
	if setsNamedCookie(rec, webCookie) || !clearsCookie(rec, loginCookie) {
		t.Fatalf("the refusal set %v", rec.Header().Values("Set-Cookie"))
	}
	if _, err := s.f.db.User("anna-smith"); err == nil {
		t.Fatal("a refused sign-in created an account")
	}
}

// A pick taken back before the person's first sign-in admits nobody.
func TestAPickRemovedBeforeTheFirstSignInIsNoAccess(t *testing.T) {
	s := newSlackFlow(t, false)
	if _, err := s.f.db.PutPick(metadb.Pick{ProviderID: s.id, Subject: bob.ID, PickedBy: metadb.DefaultAdminName, PickedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	rec, cookie := s.start(t, false)
	back := s.atSlack(t, rec, bob.ID)
	if err := s.f.db.DeletePick(s.id, bob.ID); err != nil {
		t.Fatal(err)
	}
	landsOn(t, s.callback(t, back, cookie), "/app/sign-in?login=no-access&reason=not-picked")
}

func TestAGuestIsNotAMember(t *testing.T) {
	s := newSlackFlow(t, true)
	rec, _ := s.signIn(t, guest.ID, false)
	landsOn(t, rec, "/app/sign-in?login=not-a-member")
	if setsNamedCookie(rec, webCookie) {
		t.Fatal("a guest got a session")
	}
}

func TestSlackDownRefusesTheSignIn(t *testing.T) {
	s := newSlackFlow(t, true)
	rec, cookie := s.start(t, false)
	back := s.atSlack(t, rec, anna.ID)
	s.fake.Down(true)
	landsOn(t, s.callback(t, back, cookie), "/app/sign-in?login=provider-unavailable")
}

func TestACancelAtSlackSaysCancelled(t *testing.T) {
	s := newSlackFlow(t, true)
	_, cookie := s.start(t, false)
	back := &url.URL{Path: "/login/" + s.id + "/callback", RawQuery: url.Values{"error": {"access_denied"}, "state": {cookie}}.Encode()}
	landsOn(t, s.callback(t, back, cookie), "/app/sign-in?login=cancelled")
}

func TestAReplayedCallbackIsExpired(t *testing.T) {
	s := newSlackFlow(t, false)
	if _, err := s.f.db.PutPick(metadb.Pick{ProviderID: s.id, Subject: bob.ID, PickedBy: metadb.DefaultAdminName, PickedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	rec, cookie := s.start(t, false)
	back := s.atSlack(t, rec, bob.ID)
	landsOn(t, s.callback(t, back, cookie), "/app/")
	rec = s.callback(t, back, cookie)
	landsOn(t, rec, "/app/sign-in?login=login-expired")
	if setsNamedCookie(rec, webCookie) {
		t.Fatal("a replayed callback got a session")
	}
}

func TestAMissingCookieIsExpired(t *testing.T) {
	s := newSlackFlow(t, true)
	rec, _ := s.start(t, false)
	landsOn(t, s.callback(t, s.atSlack(t, rec, anna.ID), ""), "/app/sign-in?login=login-expired")
}

// A callback carrying another sign-in's state, here one started in the same
// browser, finishes neither: the cookie's own start is spent and refused.
func TestAForeignStateIsMismatch(t *testing.T) {
	s := newSlackFlow(t, true)
	first, _ := s.start(t, false)
	_, second := s.start(t, false)
	rec := s.callback(t, s.atSlack(t, first, anna.ID), second)
	landsOn(t, rec, "/app/sign-in?login=login-mismatch")
	if _, err := s.f.db.TakeParkedStart(second, "choose", time.Now()); err == nil {
		t.Fatal("the mismatched sign-in parked")
	}
}

// A start made for one provider never finishes at another's callback.
func TestAStartFinishesOnlyAtItsOwnProvider(t *testing.T) {
	s := newSlackFlow(t, true)
	rec, cookie := s.start(t, false)
	back := s.atSlack(t, rec, anna.ID)
	back.Path = "/login/another-provider/callback"
	landsOn(t, s.callback(t, back, cookie), "/app/sign-in?login=login-mismatch")
}

// The callback takes the provider's navigation back whatever began it: a
// page's button (cross-site, or same-site from a sibling host), a start the
// browser itself opened (none: a bookmark, a typed address, a URL an app
// handed it) or a client that sends no header. A request this server's own
// pages make (same-origin) is no return from the provider.
func TestTheCallbackIsANavigationFromTheProvider(t *testing.T) {
	s := newSlackFlow(t, true)
	rec, cookie := s.start(t, false)
	back := s.atSlack(t, rec, anna.ID)
	landsOn(t, s.callback(t, back, cookie, navigation("same-origin")), "/app/sign-in?login=login-mismatch")
	for _, site := range []string{"cross-site", "same-site", "none", ""} {
		rec, cookie := s.start(t, false)
		back := s.atSlack(t, rec, anna.ID)
		landsOn(t, s.callback(t, back, cookie, navigation(site)), "/app/sign-in?step=choose")
	}
}

// A callback the browser itself opened is held to the sign-in cookie's
// start like any other: under another start's cookie its state is refused,
// and it finishes only under the cookie of the start it carries.
func TestABrowserOpenedCallbackStillNeedsTheCookiesState(t *testing.T) {
	s := newSlackFlow(t, true)
	rec, cookie := s.start(t, false)
	back := s.atSlack(t, rec, anna.ID)
	_, other := s.start(t, false)
	landsOn(t, s.callback(t, back, other, navigation("none")), "/app/sign-in?login=login-mismatch")
	landsOn(t, s.callback(t, back, cookie, navigation("none")), "/app/sign-in?step=choose")
}

// guessCallbacks makes the callbacks from addr that lock its company
// sign-in: each under the cookie of a start of its own and carrying another
// state, which is what a guess at a sign-in is.
func guessCallbacks(t *testing.T, s slackFlow, addr func(*http.Request)) {
	t.Helper()
	for i := 0; i < pwFailLimit; i++ {
		_, cookie := s.start(t, false, addr)
		back := &url.URL{Path: "/login/" + s.id + "/callback", RawQuery: "code=c&state=not-this-start"}
		landsOn(t, s.callback(t, back, cookie, addr), "/app/sign-in?login=login-mismatch")
	}
}

// Guesses count on the caller's address, and an address the lockout holds
// back is answered as expired without Slack being asked.
func TestABlockedAddressIsExpiredWithoutAskingSlack(t *testing.T) {
	s := newSlackFlow(t, true)
	addr := from("198.51.100.20:5000")
	guessCallbacks(t, s, addr)
	rec, cookie := s.start(t, false, addr)
	back := s.atSlack(t, rec, anna.ID)
	s.fake.Down(true)
	landsOn(t, s.callback(t, back, cookie, addr), "/app/sign-in?login=login-expired")
	s.fake.Down(false)
	rec, cookie = s.start(t, false)
	landsOn(t, s.callback(t, s.atSlack(t, rec, anna.ID), cookie), "/app/sign-in?step=choose")
}

// adminBound binds the seeded admin to boss's Slack account and answers
// its second factor's secret and recovery codes.
func adminBound(t *testing.T, s slackFlow) (string, []string) {
	t.Helper()
	secret, recovery := enableTOTP(t, s.f.h, testToken, testAdminPassword)
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: boss.ID, Username: metadb.DefaultAdminName},
		false, time.Now()); err != nil {
		t.Fatal(err)
	}
	return secret, recovery
}

// aliceBound binds alice to anna's Slack account, keeping her password, with
// a second factor, and answers its secret.
func aliceBound(t *testing.T, s slackFlow) string {
	t.Helper()
	secret, _ := enableTOTP(t, s.f.h, s.f.aliceDevice, "alice-pw")
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: anna.ID, Username: "alice"},
		false, time.Now()); err != nil {
		t.Fatal(err)
	}
	return secret
}

func TestBoundAdminGetsNoSessionFromSlackAlone(t *testing.T) {
	s := newSlackFlow(t, true)
	adminBound(t, s)
	rec, _ := s.signIn(t, boss.ID, false)
	landsOn(t, rec, "/app/sign-in?step=code")
	if setsNamedCookie(rec, webCookie) || clearsCookie(rec, loginCookie) {
		t.Fatalf("Slack alone set %v", rec.Header().Values("Set-Cookie"))
	}
}

func TestTheCodeStepSignsTheAdminIn(t *testing.T) {
	s := newSlackFlow(t, true)
	secret, recovery := adminBound(t, s)

	rec, cookie := s.signIn(t, boss.ID, true)
	landsOn(t, rec, "/app/sign-in?step=code")
	if rec := s.post(t, "/api/web/login/code", cookie, `{"totp":""}`); rec.Code != http.StatusUnauthorized ||
		errCode(t, rec.Body.String()) != "totp-required" {
		t.Fatalf("no code = %d %s, want 401 totp-required", rec.Code, rec.Body)
	}
	rec = s.post(t, "/api/web/login/code", cookie, `{"totp":"`+nextCode(t, secret)+`"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"username":"admin"`) {
		t.Fatalf("the right code = %d %s", rec.Code, rec.Body)
	}
	session := webCookieOf(t, rec)
	if !clearsCookie(rec, loginCookie) || !setsNamedCookie(rec, knownCookie) {
		t.Fatalf("the code step set %v", rec.Header().Values("Set-Cookie"))
	}
	if rec := s.f.req(t, "GET", "/api/web/session", session, ""); rec.Code != http.StatusOK {
		t.Fatalf("the session = %d %s", rec.Code, rec.Body)
	}
	if rec := s.post(t, "/api/web/login/code", cookie, `{"totp":"`+recovery[0]+`"}`); rec.Code != http.StatusGone ||
		errCode(t, rec.Body.String()) != "login-expired" {
		t.Fatalf("a code after the sign-in = %d %s, want 410 login-expired", rec.Code, rec.Body)
	}

	rec, cookie = s.signIn(t, boss.ID, false)
	landsOn(t, rec, "/app/sign-in?step=code")
	rec = s.post(t, "/api/web/login/code", cookie, `{"totp":"`+recovery[0]+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("a recovery code = %d %s", rec.Code, rec.Body)
	}
	webCookieOf(t, rec)
}

// Two right codes sent at once for one parked sign-in mint one session.
func TestTwoRightCodesMintOneSession(t *testing.T) {
	s := newSlackFlow(t, true)
	secret, recovery := adminBound(t, s)
	_, cookie := s.signIn(t, boss.ID, false)
	before, err := s.f.db.User(metadb.DefaultAdminName)
	if err != nil {
		t.Fatal(err)
	}
	// The requests are built here and only served in the goroutines, which
	// touch no t.
	var requests []*http.Request
	for _, c := range []string{nextCode(t, secret), recovery[0]} {
		r := httptest.NewRequest("POST", "/api/web/login/code", strings.NewReader(`{"totp":"`+c+`"}`))
		r.Host = s.f.host()
		r.Header.Set("X-HyperDrop-Client", "2.0.0 web")
		r.Header.Set("Origin", s.f.origin())
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: loginCookie, Value: cookie})
		requests = append(requests, r)
	}
	answers := make(chan *httptest.ResponseRecorder, len(requests))
	for _, r := range requests {
		go func() {
			rec := httptest.NewRecorder()
			s.f.h.ServeHTTP(rec, r)
			answers <- rec
		}()
	}
	var won, lost []*httptest.ResponseRecorder
	for range requests {
		if rec := <-answers; rec.Code == http.StatusOK {
			won = append(won, rec)
		} else {
			lost = append(lost, rec)
		}
	}
	after, err := s.f.db.User(metadb.DefaultAdminName)
	if err != nil {
		t.Fatal(err)
	}
	if len(won) != 1 || len(after.Tokens) != len(before.Tokens)+1 {
		t.Fatalf("%d sign-ins succeeded and %d sessions were minted, want one of each", len(won), len(after.Tokens)-len(before.Tokens))
	}
	if rec := lost[0]; rec.Code != http.StatusGone || errCode(t, rec.Body.String()) != "login-expired" {
		t.Fatalf("the other code = %d %s, want 410 login-expired", rec.Code, rec.Body)
	}
}

func TestAWrongCodeCountsOnTheAccountLane(t *testing.T) {
	s := newSlackFlow(t, true)
	secret, _ := adminBound(t, s)
	_, cookie := s.signIn(t, boss.ID, false)
	addr := func(i int) func(*http.Request) { return from("203.0.113." + strconv.Itoa(i) + ":4000") }
	for i := 1; i < pwFailLimit; i++ {
		if rec := s.post(t, "/api/web/login/code", cookie, `{"totp":"000000"}`, addr(i)); rec.Code != http.StatusUnauthorized ||
			errCode(t, rec.Body.String()) != "totp-invalid" {
			t.Fatalf("wrong code %d = %d %s, want 401 totp-invalid", i, rec.Code, rec.Body)
		}
	}
	rec := s.post(t, "/api/web/login/code", cookie, `{"totp":"000000"}`, addr(pwFailLimit))
	if rec.Code != http.StatusTooManyRequests || errCode(t, rec.Body.String()) != "locked-out" || !strings.Contains(rec.Body.String(), accountWait) {
		t.Fatalf("the code that locks = %d %s, want 429 with the account's wait", rec.Code, rec.Body)
	}
	rec = s.post(t, "/api/web/login/code", cookie, `{"totp":"`+nextCode(t, secret)+`"}`, addr(pwFailLimit+1))
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), accountWait) {
		t.Fatalf("the right code while the codes wait = %d %s, want 429 with the account's wait", rec.Code, rec.Body)
	}
	// The password sign-in reads the same lane.
	rec = s.f.req(t, "POST", "/api/web/session", "", `{"username":"admin","password":"`+testAdminPassword+`","totp":"`+nextCode(t, secret)+`"}`, addr(pwFailLimit+2))
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), accountWait) {
		t.Fatalf("the password sign-in while the codes wait = %d %s, want 429 with the account's wait", rec.Code, rec.Body)
	}
}

// wantNoAccess fails unless rec is the code step's 403 no-access naming
// reason ("" for none).
func wantNoAccess(t *testing.T, rec *httptest.ResponseRecorder, reason string) {
	t.Helper()
	var out map[string]any
	if rec.Code != http.StatusForbidden || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out["code"] != "no-access" {
		t.Fatalf("code step = %d %s, want 403 no-access", rec.Code, rec.Body)
	}
	if got, _ := out["reason"].(string); got != reason {
		t.Fatalf("code step reason = %q, want %q (%s)", got, reason, rec.Body)
	}
	if setsNamedCookie(rec, webCookie) || !clearsCookie(rec, loginCookie) {
		t.Fatalf("the refusal set %v", rec.Header().Values("Set-Cookie"))
	}
}

func TestTheCodeStepRefusesAnAccountSuspendedMeanwhile(t *testing.T) {
	s := newSlackFlow(t, true)
	secret := aliceBound(t, s)
	rec, cookie := s.signIn(t, anna.ID, false)
	landsOn(t, rec, "/app/sign-in?step=code")
	off := true
	if _, err := s.f.db.UpdateUser("alice", metadb.Settings{Disabled: &off}); err != nil {
		t.Fatal(err)
	}
	wantNoAccess(t, s.post(t, "/api/web/login/code", cookie, `{"totp":"`+nextCode(t, secret)+`"}`), "suspended")
	on := false
	if _, err := s.f.db.UpdateUser("alice", metadb.Settings{Disabled: &on}); err != nil {
		t.Fatal(err)
	}
	if rec := s.post(t, "/api/web/login/code", cookie, `{"totp":"`+codeAt(t, secret, 2)+`"}`); rec.Code != http.StatusGone {
		t.Fatalf("the refused sign-in once the account is back = %d %s, want 410", rec.Code, rec.Body)
	}
}

func TestTheCodeStepRefusesAnAccountSignedOffMeanwhile(t *testing.T) {
	s := newSlackFlow(t, true)
	secret := aliceBound(t, s)
	rec, cookie := s.signIn(t, anna.ID, false)
	landsOn(t, rec, "/app/sign-in?step=code")
	if err := s.f.db.SetSignInOff("alice", true, time.Now()); err != nil {
		t.Fatal(err)
	}
	wantNoAccess(t, s.post(t, "/api/web/login/code", cookie, `{"totp":"`+nextCode(t, secret)+`"}`), "signed-off")
}

func TestTheCodeStepRefusesAnAccountUnboundMeanwhile(t *testing.T) {
	s := newSlackFlow(t, true)
	secret := aliceBound(t, s)
	rec, cookie := s.signIn(t, anna.ID, false)
	landsOn(t, rec, "/app/sign-in?step=code")
	if err := s.f.db.UnbindIdentity("alice"); err != nil {
		t.Fatal(err)
	}
	wantNoAccess(t, s.post(t, "/api/web/login/code", cookie, `{"totp":"`+nextCode(t, secret)+`"}`), "")
}

func TestAnExpiredParkedStartIsRefused(t *testing.T) {
	s := newSlackFlow(t, true)
	secret, _ := adminBound(t, s)
	rec, codeCookie := s.signIn(t, boss.ID, false)
	landsOn(t, rec, "/app/sign-in?step=code")
	rec, chooseCookie := s.signIn(t, anna.ID, false)
	landsOn(t, rec, "/app/sign-in?step=choose")
	execRaw(t, s.f.dir, `UPDATE login_starts SET expires_at = ?`, time.Now().Add(-time.Second).UnixNano())
	for _, c := range []struct{ path, cookie, body string }{
		{"/api/web/login/code", codeCookie, `{"totp":"` + nextCode(t, secret) + `"}`},
		{"/api/web/login/choose", chooseCookie, `{"create":true}`},
		{"/api/web/login/choose", "", `{"create":true}`},
	} {
		rec := s.post(t, c.path, c.cookie, c.body)
		if rec.Code != http.StatusGone || errCode(t, rec.Body.String()) != "login-expired" || setsNamedCookie(rec, webCookie) {
			t.Errorf("%s = %d %s, want 410 login-expired", c.path, rec.Code, rec.Body)
		}
	}
	if _, err := s.f.db.User("anna-smith"); err == nil {
		t.Fatal("an expired choice created an account")
	}
}

func TestNoAccessSaysWhichReason(t *testing.T) {
	s := newSlackFlow(t, false)
	rec, _ := s.signIn(t, bob.ID, false)
	landsOn(t, rec, "/app/sign-in?login=no-access&reason=not-picked")

	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: s.id, Subject: anna.ID, Username: "alice"}, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	off := true
	if _, err := s.f.db.UpdateUser("alice", metadb.Settings{Disabled: &off}); err != nil {
		t.Fatal(err)
	}
	rec, _ = s.signIn(t, anna.ID, false)
	landsOn(t, rec, "/app/sign-in?login=no-access&reason=suspended")

	on := false
	if _, err := s.f.db.UpdateUser("alice", metadb.Settings{Disabled: &on}); err != nil {
		t.Fatal(err)
	}
	if err := s.f.db.SetSignInOff("alice", true, time.Now()); err != nil {
		t.Fatal(err)
	}
	rec, _ = s.signIn(t, anna.ID, false)
	landsOn(t, rec, "/app/sign-in?login=no-access&reason=signed-off")

	// Before Slack has confirmed who the person is, a refusal says nothing
	// more than its code.
	first, _ := s.start(t, false)
	_, second := s.start(t, false)
	landsOn(t, s.callback(t, s.atSlack(t, first, anna.ID), second), "/app/sign-in?login=login-mismatch")
}

// Every redirect the sign-in sends into the web client stays under its base,
// /app, whatever the outcome.
func TestLoginRedirectsStayUnderApp(t *testing.T) {
	s := newSlackFlow(t, false)
	adminBound(t, s)
	if _, err := s.f.db.PutPick(metadb.Pick{ProviderID: s.id, Subject: bob.ID, PickedBy: metadb.DefaultAdminName, PickedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	var answers []*httptest.ResponseRecorder
	add := func(rec *httptest.ResponseRecorder, _ string) { answers = append(answers, rec) }
	add(s.signIn(t, bob.ID, false))   // signed in
	add(s.signIn(t, boss.ID, false))  // the code step
	add(s.signIn(t, anna.ID, false))  // no access
	add(s.signIn(t, guest.ID, false)) // not a member
	if err := s.f.db.SetProviderAdmission(s.id, true, 0); err != nil {
		t.Fatal(err)
	}
	add(s.signIn(t, anna.ID, false)) // the choice
	_, cookie := s.start(t, false)
	answers = append(answers, s.callback(t, &url.URL{Path: "/login/" + s.id + "/callback",
		RawQuery: url.Values{"error": {"access_denied"}, "state": {cookie}}.Encode()}, cookie)) // cancelled
	answers = append(answers, s.callback(t, &url.URL{Path: "/login/" + s.id + "/callback", RawQuery: "code=c&state=s"}, "")) // expired
	if _, err := s.f.db.SetProviderEnabled(s.id, false); err != nil {
		t.Fatal(err)
	}
	add(s.start(t, false)) // a start the provider cannot take
	for i, rec := range answers {
		loc, err := url.Parse(rec.Header().Get("Location"))
		if rec.Code != http.StatusSeeOther || err != nil || loc.IsAbs() || loc.Host != "" ||
			(loc.Path != "/app/" && loc.Path != "/app/sign-in") {
			t.Errorf("outcome %d = %d to %q, want 303 under /app", i, rec.Code, rec.Header().Get("Location"))
		}
	}
	if got := answers[len(answers)-1].Header().Get("Location"); got != "/app/sign-in?login=provider-not-ready" {
		t.Errorf("a start the provider cannot take lands on %q", got)
	}
}

// The steps after the callback are the web app's own requests, as the
// password sign-in is.
func TestTheStepsWantTheWebAppsOwnRequests(t *testing.T) {
	s := newSlackFlow(t, true)
	_, cookie := s.signIn(t, anna.ID, false)
	for _, edit := range []func(*http.Request){
		header("Sec-Fetch-Site", "cross-site"),
		header("X-HyperDrop-Client", ""),
		header("Origin", "https://evil.example"),
	} {
		rec := s.post(t, "/api/web/login/choose", cookie, `{"create":true}`, edit)
		if rec.Code != http.StatusForbidden || errCode(t, rec.Body.String()) != "web-session-refused" {
			t.Errorf("a foreign choose = %d %s, want 403 web-session-refused", rec.Code, rec.Body)
		}
	}
	if rec := s.post(t, "/api/web/login/choose", cookie, `{"create":true}`); rec.Code != http.StatusOK {
		t.Fatalf("the web app's own choose = %d %s", rec.Code, rec.Body)
	}
}

// Messages name the provider by its label, never by the kind's name.
func TestLoginAnswersNameTheProviderByItsLabel(t *testing.T) {
	s := newSlackFlow(t, true)
	secret, _ := adminBound(t, s)
	_, cookie := s.signIn(t, boss.ID, false)
	if _, err := s.f.db.SetProviderEnabled(s.id, false); err != nil {
		t.Fatal(err)
	}
	rec := s.post(t, "/api/web/login/code", cookie, `{"totp":"`+nextCode(t, secret)+`"}`)
	if rec.Code != http.StatusConflict || errCode(t, rec.Body.String()) != "provider-not-ready" ||
		!strings.Contains(rec.Body.String(), providerLabel) || strings.Contains(rec.Body.String(), "Slack") {
		t.Fatalf("the code step with the login off = %d %s, want 409 provider-not-ready naming %q", rec.Code, rec.Body, providerLabel)
	}
}

// loginStartRows counts the stored sign-ins in flight.
func loginStartRows(t *testing.T, dir string) int {
	t.Helper()
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(dir, metadb.FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var n int
	if err := raw.QueryRow(`SELECT count(*) FROM login_starts`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// One address holds a bounded number of sign-ins in flight, and the stored
// starts do not grow past it; the browser past the cap lands on the sign-in
// page with locked-out, and another address still starts.
func TestAStartFloodFromOneAddressIsCapped(t *testing.T) {
	s := newSlackFlow(t, true)
	addr := from("198.51.100.30:5000")
	for i := 0; i < loginStartsPerAddress; i++ {
		if rec, _ := s.start(t, false, addr); rec.Code != http.StatusFound {
			t.Fatalf("start %d = %d %s", i+1, rec.Code, rec.Body)
		}
	}
	for i := 0; i < 5; i++ {
		rec, cookie := s.start(t, false, addr)
		landsOn(t, rec, "/app/sign-in?login=locked-out")
		if cookie != "" {
			t.Fatalf("a start past the address's cap set %v", rec.Header().Values("Set-Cookie"))
		}
	}
	if n := loginStartRows(t, s.f.dir); n != loginStartsPerAddress {
		t.Fatalf("stored starts = %d, want %d", n, loginStartsPerAddress)
	}
	if rec, _ := s.start(t, false, from("198.51.100.31:5000")); rec.Code != http.StatusFound {
		t.Fatalf("another address = %d %s, want 302", rec.Code, rec.Body)
	}
	// A finished sign-in frees its place.
	rec, cookie := s.start(t, false, from("198.51.100.32:5000"))
	for i := 1; i < loginStartsPerAddress; i++ {
		s.start(t, false, from("198.51.100.32:5000"))
	}
	landsOn(t, s.callback(t, s.atSlack(t, rec, anna.ID), cookie, from("198.51.100.32:5000")), "/app/sign-in?step=choose")
	if rec, _ := s.start(t, false, from("198.51.100.32:5000")); rec.Code != http.StatusFound {
		t.Fatalf("a start after a finished one = %d %s, want 302", rec.Code, rec.Body)
	}
}

// Past the server's own cap a start is 503 and nothing is stored.
func TestTheServerCapsItsStartsInFlight(t *testing.T) {
	s := newSlackFlow(t, true)
	defer func(n int) { metadb.LoginStartsMax = n }(metadb.LoginStartsMax)
	metadb.LoginStartsMax = 4
	for i := 0; i < 4; i++ {
		if rec, _ := s.start(t, false, from("198.51.100."+strconv.Itoa(40+i)+":5000")); rec.Code != http.StatusFound {
			t.Fatalf("start %d = %d %s", i+1, rec.Code, rec.Body)
		}
	}
	rec, cookie := s.start(t, false, from("198.51.100.50:5000"))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" || cookie != "" {
		t.Fatalf("a start past the server's cap = %d %s, want 503 with Retry-After", rec.Code, rec.Body)
	}
	if n := loginStartRows(t, s.f.dir); n != 4 {
		t.Fatalf("stored starts = %d, want 4", n)
	}
}

// signsInWithAPassword fails unless alice's password sign-in from addr
// works.
func signsInWithAPassword(t *testing.T, s slackFlow, addr func(*http.Request), what string) {
	t.Helper()
	rec := s.f.req(t, "POST", "/api/web/session", "", `{"username":"alice","password":"alice-pw"}`, addr)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: alice's password sign-in from the address = %d %s, want 200", what, rec.Code, rec.Body)
	}
}

// Refusals about the person or the provider are no guesses: a whole office
// refused for who they are, or a provider outage, locks the office's
// address out of nothing.
func TestRefusalsThatAreNoGuessesLockNothing(t *testing.T) {
	s := newSlackFlow(t, true)
	addr := from("198.51.100.60:5000")
	for i := 0; i < pwFailLimit; i++ {
		rec, _ := s.signIn(t, guest.ID, false, addr)
		landsOn(t, rec, "/app/sign-in?login=not-a-member")
	}
	for i := 0; i < pwFailLimit; i++ {
		rec, cookie := s.start(t, false, addr)
		back := s.atSlack(t, rec, anna.ID)
		s.fake.Down(true)
		landsOn(t, s.callback(t, back, cookie, addr), "/app/sign-in?login=provider-unavailable")
		s.fake.Down(false)
	}
	signsInWithAPassword(t, s, addr, "after twenty refusals that are no guesses")
	rec, _ := s.signIn(t, anna.ID, false, addr)
	landsOn(t, rec, "/app/sign-in?step=choose")
}

// Guessed callbacks block the address's company sign-in, without the
// provider being asked, and leave its password sign-in alone.
func TestGuessedCallbacksBlockOnlyTheCallbackLockout(t *testing.T) {
	s := newSlackFlow(t, true)
	addr := from("198.51.100.70:5000")
	// A callback under no cookie, or under one that names no start, is no
	// guess, however many arrive.
	nothing := &url.URL{Path: "/login/" + s.id + "/callback", RawQuery: "code=c&state=s"}
	for i := 0; i < 2*pwFailLimit; i++ {
		landsOn(t, s.callback(t, nothing, "", addr), "/app/sign-in?login=login-expired")
		landsOn(t, s.callback(t, nothing, "forged-state", addr), "/app/sign-in?login=login-expired")
	}
	rec, cookie := s.start(t, false, addr)
	landsOn(t, s.callback(t, s.atSlack(t, rec, anna.ID), cookie, addr), "/app/sign-in?step=choose")
	guessCallbacks(t, s, addr)
	rec, cookie = s.start(t, false, addr)
	back := s.atSlack(t, rec, anna.ID)
	s.fake.Down(true)
	landsOn(t, s.callback(t, back, cookie, addr), "/app/sign-in?login=login-expired")
	s.fake.Down(false)
	signsInWithAPassword(t, s, addr, "with the callback lockout blocking the address")
}
