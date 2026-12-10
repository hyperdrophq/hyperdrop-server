package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

// grantFix is a split server where the admin owns one share holding
// a.txt and b.txt, shared with alice (View), and alice is signed in to the
// web client (session).
type grantFix struct {
	webFixture
	id, slug string
	session  string
}

// newGrantFix makes the fixture's share with password ("" for none) and its
// links off when linksOff.
func newGrantFix(t *testing.T, password string, linksOff bool) grantFix {
	t.Helper()
	f := newWebFixture(t, true)
	if err := f.db.SetWhoSeesWhom(metadb.WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
	g := grantFix{webFixture: f}
	g.id, g.slug = g.makeShare(t, password, linksOff)
	g.grant(t, g.id, metadb.GrantInput{Kind: metadb.GrantUser, Name: "alice"})
	g.session = f.signIn(t, false)
	return g
}

// makeShare makes one of the admin's two-file shares and answers its id and
// a.txt's slug.
func (g grantFix) makeShare(t *testing.T, password string, linksOff bool) (string, string) {
	t.Helper()
	body := `{"name":"Plans"}`
	if password != "" {
		body = `{"name":"Plans","password":"` + password + `"}`
	}
	rec := doReq(t, g.h, "POST", "/api/shares", testToken, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var made struct{ ID string }
	unmarshal(t, rec, &made)
	slug := uploadGetSlug(t, g.h, made.ID, "a.txt", "alpha bytes")
	uploadGetSlug(t, g.h, made.ID, "b.txt", "bravo bytes")
	if linksOff {
		setLinksOff(t, g.h, made.ID, true)
	}
	return made.ID, slug
}

func (g grantFix) grant(t *testing.T, id string, in metadb.GrantInput) {
	t.Helper()
	if _, _, _, err := g.db.PutGrants(id, []metadb.GrantInput{in}, metadb.GrantOpts{By: metadb.DefaultAdminName}); err != nil {
		t.Fatal(err)
	}
}

func (g grantFix) removeGrant(t *testing.T) {
	t.Helper()
	if err := g.db.RemoveGrant(g.id, metadb.GrantUser, "alice", metadb.DefaultAdminName, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// sessionID is the id of alice's web session row.
func (g grantFix) sessionID(t *testing.T) string {
	t.Helper()
	u, err := g.db.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range u.Tokens {
		if tok.SHA256 == metadb.WebSessionHash(g.session) {
			return tok.ID
		}
	}
	t.Fatal("alice has no web session")
	return ""
}

// open is POST /api/shares/{id}/open as the web client sends it for the
// session raw, carrying cookies; it answers the url and the app origin's
// grant cookie (nil when none is set).
func (g grantFix) open(t *testing.T, id, raw string, cookies ...*http.Cookie) (string, *http.Cookie) {
	t.Helper()
	rec := g.req(t, "POST", "/api/shares/"+id+"/open", raw, "", func(r *http.Request) {
		for _, c := range cookies {
			r.AddCookie(c)
		}
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("open = %d %s", rec.Code, rec.Body)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("open Cache-Control = %q, want no-store", cc)
	}
	wantNoAccessDomain(t, rec, "open")
	var out struct{ URL string }
	unmarshal(t, rec, &out)
	return out.URL, accessCookieOf(rec, id)
}

// hop follows an access hop address on the file origin and answers the
// cookie it sets there (nil when none).
func (g grantFix) hop(t *testing.T, id, addr string) (*http.Cookie, *httptest.ResponseRecorder) {
	t.Helper()
	u, err := url.Parse(addr)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "https" || u.Host != hopFile || u.Path != "/access/"+id {
		t.Fatalf("hop address %q, want https://%s/access/%s", addr, hopFile, id)
	}
	rec := browse(t, g.h, "GET", u.Host, u.RequestURI(), "")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("hop = %d %s", rec.Code, rec.Body)
	}
	wantNoAccessDomain(t, rec, "hop")
	return accessCookieOf(rec, id), rec
}

// opened opens the fixture's share as alice and follows the hop, answering
// both origins' grant cookies.
func (g grantFix) opened(t *testing.T) (app, file *http.Cookie) {
	t.Helper()
	addr, app := g.open(t, g.id, g.session)
	if app == nil {
		t.Fatal("open set no grant cookie on the app origin")
	}
	file, _ = g.hop(t, g.id, addr)
	if file == nil {
		t.Fatal("the hop set no grant cookie on the file origin")
	}
	return app, file
}

// sharePage is a navigation to the share's page on the app origin.
func (g grantFix) sharePage(t *testing.T, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	return browse(t, g.h, "GET", hopApp, "/share/"+g.id, "", cookies...)
}

// download is a plain request (no Fetch Metadata) for a.txt on the file
// origin.
func (g grantFix) download(t *testing.T, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	return onHost(t, g.h, "GET", hopFile, "/download/"+g.id+"/"+g.slug, "", cookies...)
}

// onHost sends one request to host carrying the bearer token (when set) and
// cookies, with no Fetch Metadata.
func onHost(t *testing.T, h http.Handler, method, host, target, token string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, target, nil)
	r.Host = host
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// signedNav is a document navigation to target on host carrying the web
// session raw (when set), with Sec-Fetch-Site site ("" for none sent).
func signedNav(t *testing.T, h http.Handler, host, target, raw, site string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	if raw != "" {
		cookies = append(cookies, &http.Cookie{Name: webCookie, Value: raw})
	}
	r := httptest.NewRequest("GET", target, nil)
	r.Host = host
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	if site != "" {
		r.Header.Set("Sec-Fetch-Site", site)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func wantOK(t *testing.T, what string, rec *httptest.ResponseRecorder, body string) {
	t.Helper()
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), body) {
		t.Fatalf("%s = %d %.300s, want 200 holding %q", what, rec.Code, rec.Body, body)
	}
}

func wantPasswordForm(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if !strings.Contains(rec.Body.String(), `type="password"`) {
		t.Fatalf("%s = %d %.300s, want the password form", what, rec.Code, rec.Body)
	}
}

// setsNoAccessCookie fails when rec sets hd_<id>.
func setsNoAccessCookie(t *testing.T, what string, rec *httptest.ResponseRecorder, id string) {
	t.Helper()
	if setsCookie(rec, "hd_"+id) {
		t.Errorf("%s set %q", what, rec.Header().Values("Set-Cookie"))
	}
}

// The web client's open: a share whose links are off and that has a password
// is answered with the file origin's access hop and the app origin's grant
// cookie; the hop sets the file origin's, and with them the share page and
// a file are served on their origins, no password asked and the links off.
func TestOpenSetsTheGrantCookieAndHops(t *testing.T) {
	g := newGrantFix(t, "s3cret-share", true)
	addr, app := g.open(t, g.id, g.session)
	if app == nil {
		t.Fatal("open set no grant cookie on the app origin")
	}
	if !app.HttpOnly || !app.Secure || app.SameSite != http.SameSiteLaxMode || app.Path != "/" || app.Domain != "" {
		t.Errorf("app grant cookie = %+v, want host-only, Path=/, HttpOnly, Secure, SameSite=Lax", app)
	}
	file, landed := g.hop(t, g.id, addr)
	if file == nil {
		t.Fatalf("the hop set no grant cookie: %q", landed.Header().Values("Set-Cookie"))
	}
	if got := landed.Header().Get("Location"); got != "https://"+hopApp+"/share/"+g.id {
		t.Errorf("hop Location = %q, want the share page on the app origin", got)
	}

	page := g.sharePage(t, app)
	wantOK(t, "the share page with the app cookie", page, "a.txt")
	if cc := page.Header().Get("Cache-Control"); !strings.Contains(cc, "private") && !strings.Contains(cc, "no-store") {
		t.Errorf("the share page Cache-Control = %q, want private", cc)
	}
	dl := g.download(t, file)
	wantOK(t, "the download with the file cookie", dl, "alpha bytes")
	if cc := dl.Header().Get("Cache-Control"); !strings.Contains(cc, "private") {
		t.Errorf("the download Cache-Control = %q, want private", cc)
	}
	wantOK(t, "a navigation to the download", browse(t, g.h, "GET", hopFile, "/download/"+g.id+"/"+g.slug, "", file), "alpha bytes")

	// Without the cookies the same addresses are exactly what they were.
	wantLinksOffPage(t, "the share page without a cookie", g.sharePage(t))
	wantLinksOffPage(t, "the download without a cookie", g.download(t))
}

// A share that needs no grant cookie is answered with its page and no
// cookie; a share whose links are on and that has a password is answered
// like one whose links are off.
func TestOpenAnswersThePageWhenNothingIsNeeded(t *testing.T) {
	g := newGrantFix(t, "", false)
	addr, app := g.open(t, g.id, g.session)
	if addr != "/share/"+g.id || app != nil {
		t.Fatalf("open of an open share = %q, cookie %v; want /share/%s and none", addr, app, g.id)
	}
	protected, _ := g.makeShare(t, "s3cret-share", false)
	g.grant(t, protected, metadb.GrantInput{Kind: metadb.GrantUser, Name: "alice"})
	addr, app = g.open(t, protected, g.session)
	if app == nil || !strings.HasPrefix(addr, "https://"+hopFile+"/access/"+protected+"?") {
		t.Fatalf("open of a protected share = %q, cookie %v; want the hop and a cookie", addr, app)
	}
	wantOK(t, "the protected share's page", browse(t, g.h, "GET", hopApp, "/share/"+protected, "", app), "a.txt")
}

// The open route is the web client's: a share the session does not view is
// 404, a bearer caller is refused, and an inbox has no page to open.
func TestOpenRefusesWhatItCannotOpen(t *testing.T) {
	g := newGrantFix(t, "s3cret-share", true)
	bob := seedUser(t, g.db, "bob")
	if err := g.db.SetWhoSeesWhom(metadb.WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
	bobSession := g.signInAs(t, "bob", "bob-pw")
	rec := g.req(t, "POST", "/api/shares/"+g.id+"/open", bobSession, "")
	wantRefusal(t, "bob's open", rec, http.StatusNotFound, "not-found")
	setsNoAccessCookie(t, "bob's open", rec, g.id)
	rec = doReq(t, g.h, "POST", "/api/shares/"+g.id+"/open", bob, "")
	wantRefusal(t, "a bearer's open", rec, http.StatusBadRequest, "web-session-only")

	inbox := createInbox(t, g.h, `{"name":"Drop","receive":true}`)
	admin := g.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	rec = g.req(t, "POST", "/api/shares/"+inbox+"/open", admin, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("the owner's open of an inbox = %d %s, want 404", rec.Code, rec.Body)
	}
	setsNoAccessCookie(t, "an inbox's open", rec, inbox)
}

// The owner opens their own share the same way: their links-off share's
// page opens in their browser.
func TestTheOwnerOpensTheirOwnLinksOffShare(t *testing.T) {
	g := newGrantFix(t, "", true)
	admin := g.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	addr, app := g.open(t, g.id, admin)
	if app == nil {
		t.Fatal("the owner's open set no cookie")
	}
	file, _ := g.hop(t, g.id, addr)
	wantOK(t, "the owner's page", g.sharePage(t, app), "a.txt")
	wantOK(t, "the owner's download", g.download(t, file), "alpha bytes")
}

// While sharing with people is paused a grant opens nothing: alice's open
// is refused and her cookie meets the password form, while the owner still
// opens their own share.
func TestAPauseLeavesTheOpenToTheOwner(t *testing.T) {
	g := newGrantFix(t, "s3cret-share", false)
	app, file := g.opened(t)
	if err := g.db.PauseSharing(time.Now()); err != nil {
		t.Fatal(err)
	}
	rec := g.req(t, "POST", "/api/shares/"+g.id+"/open", g.session, "")
	wantRefusal(t, "alice's open while paused", rec, http.StatusNotFound, "not-found")
	setsNoAccessCookie(t, "alice's open while paused", rec, g.id)
	wantPasswordForm(t, "the share page with alice's cookie", g.sharePage(t, app))
	wantPasswordForm(t, "the download with alice's cookie", g.download(t, file))

	admin := g.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	addr, owner := g.open(t, g.id, admin)
	if owner == nil {
		t.Fatal("the owner's open while paused set no cookie")
	}
	ownerFile, _ := g.hop(t, g.id, addr)
	wantOK(t, "the owner's page while paused", g.sharePage(t, owner), "a.txt")
	wantOK(t, "the owner's download while paused", g.download(t, ownerFile), "alpha bytes")
}

// Review focus: a person removed from a share with it open in a browser is
// refused on their next request, on both origins, by the same cookie: the
// links-off page while the links are off, the password form once they are
// on.
func TestARemovedGranteesCookieStopsAtOnce(t *testing.T) {
	g := newGrantFix(t, "s3cret-share", true)
	app, file := g.opened(t)
	wantOK(t, "before the removal", g.sharePage(t, app), "a.txt")
	wantOK(t, "the file before the removal", g.download(t, file), "alpha bytes")

	g.removeGrant(t)
	wantLinksOffPage(t, "the share page after the removal", g.sharePage(t, app))
	wantLinksOffPage(t, "the download after the removal", g.download(t, file))

	setLinksOff(t, g.h, g.id, false)
	wantPasswordForm(t, "the share page with the links on", g.sharePage(t, app))
	wantPasswordForm(t, "the download with the links on", g.download(t, file))
}

// A grant through a group ends with the membership: the person leaving the
// group is refused at once on both origins.
func TestGroupExitStopsTheCookie(t *testing.T) {
	g := newGrantFix(t, "", true)
	g.removeGrant(t)
	grp, err := g.db.CreateGroup("Design", metadb.DefaultAdminName, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := g.db.AddGroupMember(grp.ID, "alice", metadb.DefaultAdminName, time.Now()); err != nil {
		t.Fatal(err)
	}
	g.grant(t, g.id, metadb.GrantInput{Kind: metadb.GrantGroup, Name: grp.ID})
	app, file := g.opened(t)
	wantOK(t, "the page through the group", g.sharePage(t, app), "a.txt")
	wantOK(t, "the file through the group", g.download(t, file), "alpha bytes")

	if err := g.db.RemoveGroupMember(grp.ID, "alice", time.Now()); err != nil {
		t.Fatal(err)
	}
	wantLinksOffPage(t, "the page after leaving the group", g.sharePage(t, app))
	wantLinksOffPage(t, "the file after leaving the group", g.download(t, file))
}

// A grant cookie is checked against the present on each request, not only
// its signature: a pause on sharing with people ends it, and so do a grant
// that is gone and the person's account expiring or being suspended, though
// none moved the share's grant generation.
func TestAGrantCookieIsCheckedAgainstThePresent(t *testing.T) {
	g := newGrantFix(t, "", true)
	app, file := g.opened(t)
	if err := g.db.PauseSharing(time.Now()); err != nil {
		t.Fatal(err)
	}
	wantLinksOffPage(t, "the page while paused", g.sharePage(t, app))
	wantLinksOffPage(t, "the file while paused", g.download(t, file))
	if err := g.db.ResumeSharing(time.Now()); err != nil {
		t.Fatal(err)
	}
	app, file = g.opened(t)
	wantOK(t, "the page after Resume", g.sharePage(t, app), "a.txt")

	// A grant gone without the share's generation moving (a row deleted by
	// hand) is met by the access rule itself.
	execRaw(t, g.dir, `DELETE FROM share_user_grants WHERE share_id = ? AND username = 'alice'`, g.id)
	wantLinksOffPage(t, "the page with the grant row gone", g.sharePage(t, app))
	wantLinksOffPage(t, "the file with the grant row gone", g.download(t, file))
	g.grant(t, g.id, metadb.GrantInput{Kind: metadb.GrantUser, Name: "alice"})
	app, file = g.opened(t)
	wantOK(t, "the page granted again", g.sharePage(t, app), "a.txt")

	// An account's expiry passing moves nothing: the cookie meets it at its
	// next use.
	execRaw(t, g.dir, `UPDATE users SET account_expires_at = ? WHERE username = 'alice'`, time.Now().Add(-time.Second).UnixNano())
	wantLinksOffPage(t, "the page of an expired account", g.sharePage(t, app))
	wantLinksOffPage(t, "the file of an expired account", g.download(t, file))
	execRaw(t, g.dir, `UPDATE users SET account_expires_at = NULL WHERE username = 'alice'`)
	app, file = g.opened(t)
	wantOK(t, "the page after the expiry is cleared", g.sharePage(t, app), "a.txt")

	// Suspending the account moves no share's generation either.
	yes := true
	if _, err := g.db.UpdateUser("alice", metadb.Settings{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}
	wantLinksOffPage(t, "the page of a suspended account", g.sharePage(t, app))
	wantLinksOffPage(t, "the file of a suspended account", g.download(t, file))
}

// An admitted request is answered without a Set-Cookie for the grant
// cookie: it lives what it was minted for and is never renewed.
func TestTheGrantCookieIsNotRenewed(t *testing.T) {
	g := newGrantFix(t, "s3cret-share", false)
	app, file := g.opened(t)
	for what, rec := range map[string]*httptest.ResponseRecorder{
		"the share page": g.sharePage(t, app),
		"the download":   g.download(t, file),
		"the view":       browse(t, g.h, "GET", hopFile, "/view/"+g.id+"/"+g.slug, "", file),
		"the zip":        browse(t, g.h, "GET", hopFile, "/zip/"+g.id, "", file),
		"the status":     onHost(t, g.h, "GET", hopApp, "/share/"+g.id+"/status", "", app),
	} {
		if rec.Code != http.StatusOK {
			t.Errorf("%s = %d %.200s, want 200", what, rec.Code, rec.Body)
		}
		setsNoAccessCookie(t, what, rec, g.id)
	}
}

// The hop token carries the session and the expiry of the cookie it sets:
// the file origin's cookie is bound to the session that opened the share
// and ends when the app origin's does, never later than the session.
func TestAHopTokenCarriesItsSession(t *testing.T) {
	g := newGrantFix(t, "s3cret-share", true)
	addr, app := g.open(t, g.id, g.session)
	sid := g.sessionID(t)
	u, _ := url.Parse(addr)
	token := u.Query().Get("token")
	parts := strings.Split(token, ".")
	if len(parts) != 4 || parts[0] != sid {
		t.Fatalf("hop token %q, want <session>.<cookie expiry>.<hop expiry>.<mac> naming %s", token, sid)
	}
	appParts := strings.Split(app.Value, ".")
	if len(appParts) != 3 || appParts[0] != sid || appParts[1] != parts[1] {
		t.Fatalf("app cookie %q and hop token %q name different sessions or expiries", app.Value, token)
	}
	file, _ := g.hop(t, g.id, addr)
	fileParts := strings.Split(file.Value, ".")
	if len(fileParts) != 3 || fileParts[0] != sid || fileParts[1] != parts[1] {
		t.Fatalf("file cookie %q, want the hop's session and expiry", file.Value)
	}
	if !file.Expires.Equal(app.Expires) {
		t.Errorf("file cookie expires %v, app cookie %v", file.Expires, app.Expires)
	}
	alice, err := g.db.User("alice")
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range alice.Tokens {
		if tok.ID == sid && app.Expires.After(tok.IdleUntil) {
			t.Errorf("the cookie expires %v, after the public session's idle limit %v", app.Expires, tok.IdleUntil)
		}
	}
	if app.Expires.After(time.Now().Add(grantAccessTTL)) {
		t.Errorf("the cookie expires %v, past grantAccessTTL", app.Expires)
	}
	// A tampered token sets nothing, and the share's links stay off for it.
	q := u.Query()
	q.Set("token", sid+"."+parts[1]+"."+parts[2]+"."+strings.Repeat("0", 64))
	u.RawQuery = q.Encode()
	rec := browse(t, g.h, "GET", hopFile, u.RequestURI(), "")
	wantLinksOffPage(t, "a tampered hop token", rec)
}

// A session ended any other way than a sign-out (here revoked from the
// device list) ends the grant on the file origin as well as on the app
// origin, though the file origin's cookie is still in the browser.
func TestTheFileOriginCookieEndsWithTheSession(t *testing.T) {
	g := newGrantFix(t, "", true)
	app, file := g.opened(t)
	wantOK(t, "the file before", g.download(t, file), "alpha bytes")
	if err := g.db.RevokeToken("alice", g.sessionID(t)); err != nil {
		t.Fatal(err)
	}
	wantLinksOffPage(t, "the file after the revoke", g.download(t, file))
	wantLinksOffPage(t, "the page after the revoke", g.sharePage(t, app))
}

// A web sign-out clears the grant cookie on both origins (the sign-out's
// answer on the app origin, the clear on the file origin), and the session
// it ended refuses a cookie kept anyway.
func TestSignOutEndsGrantAccess(t *testing.T) {
	g := newGrantFix(t, "", true)
	app, file := g.opened(t)
	out := g.req(t, "DELETE", "/api/web/session", g.session, "", func(r *http.Request) { r.AddCookie(app) })
	if out.Code != http.StatusOK {
		t.Fatalf("sign out = %d %s", out.Code, out.Body)
	}
	cleared := false
	for _, line := range out.Header().Values("Set-Cookie") {
		if strings.HasPrefix(line, "hd_"+g.id+"=;") && strings.Contains(line, "Max-Age=0") {
			cleared = true
		}
	}
	if !cleared {
		t.Errorf("the sign-out did not clear hd_%s: %q", g.id, out.Header().Values("Set-Cookie"))
	}
	var answer map[string]string
	unmarshal(t, out, &answer)
	var clearCookie *http.Cookie
	for _, c := range out.Result().Cookies() {
		if c.Name == accessClearCookie {
			clearCookie = c
		}
	}
	u, err := url.Parse(answer["accessClear"])
	if err != nil || clearCookie == nil {
		t.Fatalf("sign out answered %s, cookie %v", out.Body, clearCookie)
	}
	rec := clearOn(t, g.h, u.Host, u.RequestURI(), file, clearCookie)
	if !strings.Contains(strings.Join(rec.Header().Values("Set-Cookie"), "\n"), "hd_"+g.id+"=;") {
		t.Errorf("the file origin's clear left hd_%s: %q", g.id, rec.Header().Values("Set-Cookie"))
	}
	wantLinksOffPage(t, "the page with a kept cookie", g.sharePage(t, app))
	wantLinksOffPage(t, "the file with a kept cookie", g.download(t, file))
}

// A session past its limits ends the grant on both origins.
func TestAnExpiredSessionEndsGrantAccess(t *testing.T) {
	g := newGrantFix(t, "s3cret-share", true)
	app, file := g.opened(t)
	execRaw(t, g.dir, `UPDATE tokens SET idle_until = ? WHERE id = ?`, time.Now().Add(-time.Second).UnixNano(), g.sessionID(t))
	wantLinksOffPage(t, "the page after the session expired", g.sharePage(t, app))
	wantLinksOffPage(t, "the file after the session expired", g.download(t, file))
}

// A navigation the person made on the app origin, carrying their web
// session, skips the password form: Sec-Fetch-Site none (typed, pasted, a
// bookmark, across the re-access bounce too) or same-origin. Anything else,
// another site's link above all, gets the password form, with the line that
// opens the share in HyperDrop, and mints nothing.
func TestASignedInNavigationSkipsThePasswordForm(t *testing.T) {
	g := newGrantFix(t, "s3cret-share", false)
	for _, site := range []string{"none", "same-origin"} {
		rec := signedNav(t, g.h, hopApp, "/share/"+g.id+"?dir=x", g.session, site)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("%s navigation = %d %.300s, want 303", site, rec.Code, rec.Body)
		}
		app := accessCookieOf(rec, g.id)
		if app == nil {
			t.Fatalf("%s navigation set no grant cookie", site)
		}
		_, q := hopTarget(t, rec, g.id)
		if q.Get("next") != "/share/"+g.id+"?dir=x" {
			t.Errorf("%s navigation hop next = %q", site, q.Get("next"))
		}
		file, _ := g.hop(t, g.id, rec.Header().Get("Location"))
		wantOK(t, site+": the file", g.download(t, file), "alpha bytes")
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s navigation Cache-Control = %q, want no-store", site, cc)
		}
	}

	open := `href="https://` + hopApp + `/app/shared/` + g.id + `"`
	for _, site := range []string{"cross-site", "same-site", ""} {
		rec := signedNav(t, g.h, hopApp, "/share/"+g.id, g.session, site)
		wantPasswordForm(t, "a "+site+" navigation", rec)
		if !strings.Contains(rec.Body.String(), "Open it in HyperDrop") || !strings.Contains(rec.Body.String(), open) {
			t.Errorf("a %q navigation's form lacks the line opening the share in HyperDrop: %.600s", site, rec.Body)
		}
		setsNoAccessCookie(t, "a "+site+" navigation", rec, g.id)
	}

	// Someone the share is not shared with gets the form.
	seedUser(t, g.db, "bob")
	bob := g.signInAs(t, "bob", "bob-pw")
	rec := signedNav(t, g.h, hopApp, "/share/"+g.id, bob, "none")
	wantPasswordForm(t, "bob's navigation", rec)
	setsNoAccessCookie(t, "bob's navigation", rec, g.id)

	// A typed address on the file origin is bounced to the app origin's
	// re-access route, which sends the signed-in person back through the hop.
	bounce := signedNav(t, g.h, hopFile, "/view/"+g.id+"/"+g.slug, "", "none")
	reaccess, err := url.Parse(bounce.Header().Get("Location"))
	if bounce.Code != http.StatusSeeOther || err != nil || reaccess.Host != hopApp {
		t.Fatalf("file origin without a cookie = %d %q", bounce.Code, bounce.Header().Get("Location"))
	}
	rec = signedNav(t, g.h, hopApp, reaccess.RequestURI(), g.session, "none")
	if accessCookieOf(rec, g.id) == nil {
		t.Fatalf("re-access of a signed-in navigation = %d %.300s, want a grant cookie", rec.Code, rec.Body)
	}
	file, landed := g.hop(t, g.id, rec.Header().Get("Location"))
	if file == nil || !strings.HasPrefix(landed.Header().Get("Location"), "/view/"+g.id+"/"+g.slug) {
		t.Fatalf("the re-access hop = %q, cookie %v", landed.Header().Get("Location"), file)
	}

	// A share whose links are off: the same navigation opens it, another
	// site's link gets the links-off page with the line.
	setLinksOff(t, g.h, g.id, true)
	rec = signedNav(t, g.h, hopApp, "/share/"+g.id, g.session, "none")
	if rec.Code != http.StatusSeeOther || accessCookieOf(rec, g.id) == nil {
		t.Fatalf("a links-off navigation = %d, want 303 and a grant cookie", rec.Code)
	}
	rec = signedNav(t, g.h, hopApp, "/share/"+g.id, g.session, "cross-site")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), open) {
		t.Fatalf("a cross-site links-off navigation = %d %.600s, want the links-off page with the line", rec.Code, rec.Body)
	}
	setsNoAccessCookie(t, "a cross-site links-off navigation", rec, g.id)
}

// A grant cookie or hop token names its share: share A's never opens share
// B, though the same person views both.
func TestAGrantHopDoesNotOpenAnotherShare(t *testing.T) {
	g := newGrantFix(t, "s3cret-share", true)
	other, otherSlug := g.makeShare(t, "s3cret-share", true)
	g.grant(t, other, metadb.GrantInput{Kind: metadb.GrantUser, Name: "alice"})
	addr, app := g.open(t, g.id, g.session)
	u, _ := url.Parse(addr)
	u.Path = "/access/" + other
	rec := browse(t, g.h, "GET", hopFile, u.RequestURI(), "")
	if accessCookieOf(rec, other) != nil || accessCookieOf(rec, g.id) != nil {
		t.Fatalf("share A's hop token on share B set %q", rec.Header().Values("Set-Cookie"))
	}
	wantLinksOffPage(t, "share A's hop token on share B", rec)
	file, _ := g.hop(t, g.id, addr)

	asOther := func(c *http.Cookie) *http.Cookie { return &http.Cookie{Name: "hd_" + other, Value: c.Value} }
	wantLinksOffPage(t, "share A's app cookie on share B",
		browse(t, g.h, "GET", hopApp, "/share/"+other, "", asOther(app)))
	wantLinksOffPage(t, "share A's file cookie on share B",
		onHost(t, g.h, "GET", hopFile, "/download/"+other+"/"+otherSlug, "", asOther(file)))
	wantLinksOffPage(t, "share A's cookie under its own name on share B",
		onHost(t, g.h, "GET", hopFile, "/download/"+other+"/"+otherSlug, "", file))
}

// A person the share is shared with downloads one file through the web
// client's ticket, past the password and with the links off.
func TestAGranteeTicketDownloads(t *testing.T) {
	g := newGrantFix(t, "s3cret-share", true)
	path := ticketURL(t, g.h, g.aliceDevice, g.id, g.slug)
	wantOK(t, "alice's ticket", onHost(t, g.h, "GET", hopFile, path, ""), "alpha bytes")
	setLinksOff(t, g.h, g.id, false)
	path = ticketURL(t, g.h, g.aliceDevice, g.id, g.slug)
	wantOK(t, "alice's ticket with the links on", onHost(t, g.h, "GET", hopFile, path, ""), "alpha bytes")
}

// A ticket is checked against the present when it is spent: one issued
// before the person lost the share opens nothing after.
func TestATicketDiesWithTheGrant(t *testing.T) {
	g := newGrantFix(t, "s3cret-share", false)
	path := ticketURL(t, g.h, g.aliceDevice, g.id, g.slug)
	g.removeGrant(t)
	rec := onHost(t, g.h, "GET", hopFile, path, "")
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "alpha bytes") {
		t.Fatalf("a ticket after the removal = %d %.200s, want 404", rec.Code, rec.Body)
	}
}

// The client of someone the share is shared with fetches a links-off
// share's file with its bearer on /download (`hyperdrop fetch`), counted as
// someone pulling the share; the owner's own fetch is not counted, /view
// takes no bearer, and a bearer the share is not shared with reads nothing.
func TestAGranteesBearerFetchesALinksOffShare(t *testing.T) {
	g := newGrantFix(t, "", true)
	wantOK(t, "the owner's fetch", onHost(t, g.h, "GET", hopFile, "/download/"+g.id+"/"+g.slug, testToken), "alpha bytes")
	if n := visitorsOf(t, g.hd, g.h, g.id); n != 0 {
		t.Fatalf("the owner's fetch counted %d visitors", n)
	}
	wantOK(t, "alice's fetch", onHost(t, g.h, "GET", hopFile, "/download/"+g.id+"/"+g.slug, g.aliceDevice), "alpha bytes")
	if n := visitorsOf(t, g.hd, g.h, g.id); n != 1 {
		t.Fatalf("alice's fetch counted %d visitors, want 1", n)
	}
	wantLinksOffPage(t, "alice's bearer on /view", onHost(t, g.h, "GET", hopFile, "/view/"+g.id+"/"+g.slug, g.aliceDevice))
	bob := seedUser(t, g.db, "bob")
	wantLinksOffPage(t, "bob's bearer", onHost(t, g.h, "GET", hopFile, "/download/"+g.id+"/"+g.slug, bob))
	g.removeGrant(t)
	wantLinksOffPage(t, "alice's bearer after the removal", onHost(t, g.h, "GET", hopFile, "/download/"+g.id+"/"+g.slug, g.aliceDevice))
}

// A visitor's password cookie is untouched by the grants: the web client's
// open sets no grant cookie over it, and removing the person's grant leaves
// the password cookie opening the share on both origins, while the grant
// cookie stops.
func TestAPasswordCookieIsUnaffectedByGrantRemoval(t *testing.T) {
	g := newGrantFix(t, "s3cret-share", false)
	unlock := browse(t, g.h, "POST", hopApp, "/unlock/"+g.id, "password=s3cret-share&next=/share/"+g.id)
	appPassword := accessCookieOf(unlock, g.id)
	if appPassword == nil {
		t.Fatal("the unlock set no cookie")
	}
	hop, _ := hopTarget(t, unlock, g.id)
	filePassword := accessCookieOf(browse(t, g.h, "GET", hopFile, hop, ""), g.id)
	if filePassword == nil {
		t.Fatal("the password hop set no cookie")
	}

	addr, set := g.open(t, g.id, g.session, appPassword)
	if addr != "/share/"+g.id || set != nil {
		t.Fatalf("open over a password cookie = %q, cookie %v; want the page and no cookie", addr, set)
	}
	app, file := g.opened(t)

	g.removeGrant(t)
	wantPasswordForm(t, "the grant cookie after the removal", g.sharePage(t, app))
	wantPasswordForm(t, "the file grant cookie after the removal", g.download(t, file))
	wantOK(t, "the password cookie after the removal", g.sharePage(t, appPassword), "a.txt")
	wantOK(t, "the file password cookie after the removal", g.download(t, filePassword), "alpha bytes")
}

// sitePage makes one of the admin's shares that opens as a page
// (entry index.html, which loads style.css), with password ("" for none),
// shared with alice, and answers its id.
func (g grantFix) sitePage(t *testing.T, password string) string {
	t.Helper()
	body := `{"name":"Site","entry":"index.html"}`
	if password != "" {
		body = `{"name":"Site","entry":"index.html","password":"` + password + `"}`
	}
	rec := doReq(t, g.h, "POST", "/api/shares", testToken, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var made struct{ ID string }
	unmarshal(t, rec, &made)
	uploadGetSlug(t, g.h, made.ID, "index.html", `<html><link rel="stylesheet" href="style.css">site page</html>`)
	uploadGetSlug(t, g.h, made.ID, "style.css", "body{color:red}")
	g.grant(t, made.ID, metadb.GrantInput{Kind: metadb.GrantUser, Name: "alice"})
	return made.ID
}

// asset is a sandboxed page's stylesheet load: cross-site, no cookie.
func asset(t *testing.T, h http.Handler, target string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("GET", target, nil)
	r.Host = hopFile
	r.Header.Set("Sec-Fetch-Dest", "style")
	r.Header.Set("Sec-Fetch-Mode", "no-cors")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// A share that opens as a page, with its links on and no password, needs
// no grant: the web client's open answers its page and sets nothing, and
// the page and its stylesheet are served as to anyone.
func TestAPageShareWithItsLinksOnOpensAsForAnyone(t *testing.T) {
	g := newGrantFix(t, "", false)
	id := g.sitePage(t, "")
	addr, app := g.open(t, id, g.session)
	if addr != "/share/"+id || app != nil {
		t.Fatalf("open = %q, cookie %v; want the page and no cookie", addr, app)
	}
	wantOK(t, "the page", browse(t, g.h, "GET", hopFile, "/site/"+id+"/index.html", ""), "site page")
	wantOK(t, "its stylesheet", asset(t, g.h, "/site/"+id+"/style.css"), "color:red")
}

// A share that opens as a page, with its links on and a password: the grant
// cookie opens the page, which is sent to a granted address as for a right
// password, and the page's stylesheet is served on that site grant with no
// cookie at all.
func TestAPageShareWithAPasswordOpensThroughTheSiteGrant(t *testing.T) {
	g := newGrantFix(t, "", false)
	id := g.sitePage(t, "s3cret-site")
	addr, app := g.open(t, id, g.session)
	if app == nil {
		t.Fatalf("open = %q set no cookie", addr)
	}
	file, _ := g.hop(t, id, addr)
	plain := browse(t, g.h, "GET", hopFile, "/site/"+id+"/index.html", "", file)
	granted, err := url.Parse(plain.Header().Get("Location"))
	if plain.Code != http.StatusFound || err != nil || !strings.HasPrefix(granted.Path, "/site/"+id+"/") ||
		!strings.HasSuffix(granted.Path, "/index.html") || granted.Path == "/site/"+id+"/index.html" {
		t.Fatalf("the page with the grant cookie = %d %q, want 302 to a granted address", plain.Code, plain.Header().Get("Location"))
	}
	wantOK(t, "the granted page", browse(t, g.h, "GET", hopFile, granted.Path, "", file), "site page")
	css := strings.TrimSuffix(granted.Path, "index.html") + "style.css"
	wantOK(t, "its stylesheet on the site grant", asset(t, g.h, css), "color:red")
	wantPasswordForm(t, "the page without the cookie", browse(t, g.h, "GET", hopFile, "/site/"+id+"/index.html?"+reaccessMark+"=1", ""))
}

// A share that opens as a page and whose links are off opens for the people
// it is shared with and for its owner: the grant cookie opens the page at an
// address carrying a named site grant, and the page's stylesheet, which
// brings no cookie, is served on that grant. The grant opens no page, the
// share's password grant opens nothing while the links are off, and taking
// the person's access away ends the grant with the cookie.
func TestAPageShareWithItsLinksOffOpensForThePeopleItIsSharedWith(t *testing.T) {
	g := newGrantFix(t, "", false)
	id := g.sitePage(t, "s3cret-site")
	addr, _ := g.open(t, id, g.session)
	file, _ := g.hop(t, id, addr)
	plain := browse(t, g.h, "GET", hopFile, "/site/"+id+"/index.html", "", file)
	passGrant, err := url.Parse(plain.Header().Get("Location"))
	if plain.Code != http.StatusFound || err != nil || !strings.HasSuffix(passGrant.Path, "/index.html") {
		t.Fatalf("the page with the grant cookie = %d %q, want 302 to a granted address", plain.Code, plain.Header().Get("Location"))
	}
	passCSS := strings.TrimSuffix(passGrant.Path, "index.html") + "style.css"
	wantOK(t, "its stylesheet on the site grant while the links are on", asset(t, g.h, passCSS), "color:red")
	setLinksOff(t, g.h, id, true)

	// The password's site grant opens nothing while the links are off, and
	// a stranger gets the links-off page.
	if rec := asset(t, g.h, passCSS); rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), "color:red") {
		t.Errorf("the password's site grant once the links are off = %d %.200s, want it refused", rec.Code, rec.Body)
	}
	wantLinksOffPage(t, "the page with no cookie", browse(t, g.h, "GET", hopFile, "/site/"+id+"/index.html", ""))

	// The web client's open mints the cookie, and the page is sent to an
	// address with a named site grant and served there.
	addr, app := g.open(t, id, g.session)
	if app == nil {
		t.Fatalf("open of a links-off page share = %q set no cookie", addr)
	}
	file, _ = g.hop(t, id, addr)
	plain = browse(t, g.h, "GET", hopFile, "/site/"+id+"/index.html", "", file)
	named, err := url.Parse(plain.Header().Get("Location"))
	if plain.Code != http.StatusFound || err != nil || !strings.HasPrefix(named.Path, "/site/"+id+"/") ||
		!strings.HasSuffix(named.Path, "/index.html") || named.Path == passGrant.Path {
		t.Fatalf("the page with the grant cookie = %d %q, want 302 to a named grant's address", plain.Code, plain.Header().Get("Location"))
	}
	page := browse(t, g.h, "GET", hopFile, named.Path, "", file)
	wantOK(t, "the page at the named grant's address", page, "site page")
	if cc := page.Header().Get("Cache-Control"); !strings.Contains(cc, "private") && !strings.Contains(cc, "no-store") {
		t.Errorf("the page's Cache-Control = %q, want it kept out of shared caches", cc)
	}
	// A password grant's address is sent on to a named one, never served.
	if rec := browse(t, g.h, "GET", hopFile, passGrant.Path, "", file); rec.Code != http.StatusFound ||
		!strings.HasSuffix(rec.Header().Get("Location"), "/index.html") || rec.Header().Get("Location") == passGrant.Path {
		t.Errorf("the password grant's address with the grant cookie = %d %q, want 302 to a named grant's address", rec.Code, rec.Header().Get("Location"))
	}

	css := strings.TrimSuffix(named.Path, "index.html") + "style.css"
	sheet := asset(t, g.h, css)
	wantOK(t, "its stylesheet on the named grant, with no cookie", sheet, "color:red")
	if cc := sheet.Header().Get("Cache-Control"); !strings.Contains(cc, "private") && !strings.Contains(cc, "no-store") {
		t.Errorf("the stylesheet's Cache-Control = %q, want it kept out of shared caches", cc)
	}
	if rp := sheet.Header().Get("Referrer-Policy"); rp != "no-referrer" {
		t.Errorf("the stylesheet's Referrer-Policy = %q, want no-referrer", rp)
	}

	// The named grant opens no page: not as a navigation, and not under a
	// subresource destination a client wrote itself.
	wantLinksOffPage(t, "the page on the named grant alone", browse(t, g.h, "GET", hopFile, named.Path, ""))
	wantLinksOffPage(t, "the page on the named grant under a claimed stylesheet load", asset(t, g.h, named.Path))
	// Nor any other route.
	wantLinksOffPage(t, "the share page on nothing", browse(t, g.h, "GET", hopApp, "/share/"+id, ""))

	// The owner opens it the same way.
	owner := g.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	ownerAddr, ownerApp := g.open(t, id, owner)
	if ownerApp == nil {
		t.Fatalf("the owner's open of a links-off page share = %q set no cookie", ownerAddr)
	}

	// A signed-in navigation is carried in as for any links-off share.
	if nav := signedNav(t, g.h, hopApp, "/share/"+id, g.session, "none"); nav.Code >= 400 {
		t.Errorf("a signed-in navigation = %d %.200s, want it carried on", nav.Code, nav.Body)
	}

	// Taking alice's access away ends the cookie and the named grant.
	if err := g.db.RemoveGrant(id, metadb.GrantUser, "alice", metadb.DefaultAdminName, time.Now()); err != nil {
		t.Fatal(err)
	}
	if rec := asset(t, g.h, css); rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), "color:red") {
		t.Errorf("the named grant after the person's access was removed = %d %.200s, want it refused", rec.Code, rec.Body)
	}
	wantLinksOffPage(t, "the page with the cookie after the removal", browse(t, g.h, "GET", hopFile, named.Path, "", file))
}

// A named site grant is bound to its share, its session and its message:
// another share's grant, another session's, a grant cookie's value and a
// password's site grant verify as none.
func TestANamedSiteGrantVerifiesOnlyAsItself(t *testing.T) {
	g := newGrantFix(t, "", false)
	id := g.sitePage(t, "")
	other := g.sitePage(t, "")
	exp := time.Now().Add(time.Hour)
	v, err := g.hd.viewMeta(id)
	if err != nil {
		t.Fatal(err)
	}
	o, err := g.hd.viewMeta(other)
	if err != nil {
		t.Fatal(err)
	}
	named := g.hd.signNamedSiteGrant(v, "ab12", exp)
	if !isGrantShaped(named) {
		t.Fatalf("a named site grant %q is not a grant-shaped segment", named)
	}
	if session, ok := g.hd.namedSiteGrantSigned(named, v); !ok || session != "ab12" {
		t.Fatalf("a named site grant verifies as (%q, %v) for its own share, want its session", session, ok)
	}
	if _, ok := g.hd.namedSiteGrantSigned(named, o); ok {
		t.Error("a named site grant verifies for another share")
	}
	if _, ok := g.hd.namedSiteGrantSigned(strings.Replace(named, "sab12.", "sab13.", 1), v); ok {
		t.Error("a named site grant verifies for another session")
	}
	if g.hd.grantValid(named, v.ID, v.PasswordGen) {
		t.Error("a named site grant verifies as a password's site grant")
	}
	if _, ok := g.hd.namedSiteGrantSigned(g.hd.signGrant(v.ID, v.PasswordGen, exp), v); ok {
		t.Error("a password's site grant verifies as a named site grant")
	}
	if _, ok := g.hd.namedSiteGrantSigned(g.hd.signNamedSiteGrant(v, "ab12", time.Now().Add(-time.Minute)), v); ok {
		t.Error("an expired named site grant verifies")
	}
	bumped := v
	bumped.GrantGen++
	if _, ok := g.hd.namedSiteGrantSigned(named, bumped); ok {
		t.Error("a named site grant verifies past the share's grant generation")
	}
	if g.hd.namedSiteGrantHolds(named, v) {
		t.Error("a named site grant of a session that does not exist holds")
	}
}

// What a named site grant alone is answered: a finished file's bytes, and no
// page of the server's own. An unfurler gets no link card and a file still
// uploading no waiting page, each of which would name the share; the
// redirect that hands the grant out is kept out of every cache; and the
// grant ends with the session whose cookie it came from.
func TestANamedSiteGrantOpensBytesAndNothingElse(t *testing.T) {
	g := newGrantFix(t, "", false)
	id := g.sitePage(t, "")
	// namedBase opens the share's page with alice's grant cookie and answers
	// the redirect and the granted address's folder.
	namedBase := func(id string) (*httptest.ResponseRecorder, string) {
		t.Helper()
		setLinksOff(t, g.h, id, true)
		addr, _ := g.open(t, id, g.session)
		file, _ := g.hop(t, id, addr)
		plain := browse(t, g.h, "GET", hopFile, "/site/"+id+"/index.html", "", file)
		named, err := url.Parse(plain.Header().Get("Location"))
		if plain.Code != http.StatusFound || err != nil || !strings.HasSuffix(named.Path, "/index.html") {
			t.Fatalf("the page with the grant cookie = %d %q, want 302 to a named grant's address", plain.Code, plain.Header().Get("Location"))
		}
		return plain, strings.TrimSuffix(named.Path, "index.html")
	}
	plain, base := namedBase(id)
	if cc, rp := plain.Header().Get("Cache-Control"), plain.Header().Get("Referrer-Policy"); cc != "no-store" || rp != "no-referrer" {
		t.Errorf("the redirect that hands the grant out: Cache-Control %q, Referrer-Policy %q; want no-store and no-referrer", cc, rp)
	}
	wantOK(t, "a stylesheet on the grant", asset(t, g.h, base+"style.css"), "color:red")

	// The share's id is the request's own, and the page's line for the
	// people it is shared with links it; nothing else of the share is named.
	words := []string{"Site", "style.css", "later.css"}
	bot := httptest.NewRequest("GET", base+"style.css", nil)
	bot.Host = hopFile
	bot.Header.Set("Sec-Fetch-Dest", "image")
	bot.Header.Set("User-Agent", "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)")
	card := httptest.NewRecorder()
	g.h.ServeHTTP(card, bot)
	wantLinksOffPage(t, "an unfurler on the grant", card)
	namesNothing(t, "an unfurler on the grant", card, words...)

	// A share with a file still uploading, a page share's whole-share wait
	// included.
	waiting := g.sitePage(t, "")
	if _, err := g.db.DeclareFile(waiting, "later.css", 9); err != nil {
		t.Fatal(err)
	}
	_, waitingBase := namedBase(waiting)
	for _, name := range []string{"later.css", "style.css"} {
		pending := asset(t, g.h, waitingBase+name)
		wantLinksOffPage(t, name+" of a share still uploading, on the grant", pending)
		namesNothing(t, name+" of a share still uploading, on the grant", pending, words...)
	}

	if rec := g.req(t, "DELETE", "/api/web/session", g.session, ""); rec.Code >= 300 {
		t.Fatalf("sign-out = %d %s", rec.Code, rec.Body)
	}
	if rec := asset(t, g.h, base+"style.css"); rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), "color:red") {
		t.Errorf("the grant after its session signed out = %d %.200s, want it refused", rec.Code, rec.Body)
	}
}

// The password form of a share whose links are off answers the links-off
// page whatever grant cookie the request carries: a right password there
// would set password cookies that open nothing and take the grant cookie's
// place.
func TestAGrantCookieDoesNotUnlockALinksOffShare(t *testing.T) {
	g := newGrantFix(t, "s3cret-share", true)
	app, _ := g.opened(t)
	rec := browse(t, g.h, "POST", hopApp, "/unlock/"+g.id, "password=s3cret-share&next=/share/"+g.id, app)
	wantLinksOffPage(t, "a right password with a grant cookie", rec)
	setsNoAccessCookie(t, "a right password with a grant cookie", rec, g.id)
	wantOK(t, "the grant cookie still", g.sharePage(t, app), "a.txt")
}

// An expired share has no page to open: the owner's open of one is 404 and
// mints nothing.
func TestOpenOfAnExpiredShareMintsNothing(t *testing.T) {
	g := newGrantFix(t, "s3cret-share", true)
	execRaw(t, g.dir, `UPDATE shares SET expires_at = ? WHERE id = ?`, time.Now().Add(-time.Hour).UnixNano(), g.id)
	admin := g.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	rec := g.req(t, "POST", "/api/shares/"+g.id+"/open", admin, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("the owner's open of an expired share = %d %s, want 404", rec.Code, rec.Body)
	}
	setsNoAccessCookie(t, "an expired share's open", rec, g.id)
}
