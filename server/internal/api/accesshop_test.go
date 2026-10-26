package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/shareid"
)

const (
	hopApp  = "share.example.com"
	hopFile = "files.share.example.com"
)

// splitHandler is a handler whose origin split is live, returned with the
// *handler behind it so a test can sign a token the way the server does.
func splitHandler(t *testing.T) (*handler, http.Handler) {
	t.Helper()
	dom, err := domain.Load(filepath.Join(t.TempDir(), "domain"), "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	if err := dom.Adopt(hopApp); err != nil {
		t.Fatal(err)
	}
	hh := newHandler(testBackend(t), "2.0.0", dom, nil, Deployment{})
	return hh, hh.routes()
}

// hopShare makes a password-protected share holding one file
// and returns its id and the file's slug.
func hopShare(t *testing.T, h http.Handler, password string) (string, string) {
	t.Helper()
	id := createProtectedShare(t, h, password)
	return id, uploadGetSlug(t, h, id, "a.txt", "protected bytes")
}

// browse sends one request as a browser would: to host, carrying cookies,
// marked as a top-level navigation.
func browse(t *testing.T, h http.Handler, method, host, target, form string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if form != "" {
		r = httptest.NewRequest(method, target, strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	r.Host = host
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// accessCookieOf is the hd_<id> cookie a response sets, or nil.
func accessCookieOf(rec *httptest.ResponseRecorder, id string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == "hd_"+id && c.MaxAge >= 0 && c.Value != "" {
			return c
		}
	}
	return nil
}

// wantNoAccessDomain fails when any Set-Cookie line for an access cookie
// names a Domain: hd_<id> is host-only on whichever origin set it.
func wantNoAccessDomain(t *testing.T, rec *httptest.ResponseRecorder, what string) {
	t.Helper()
	for _, line := range rec.Header().Values("Set-Cookie") {
		if !strings.HasPrefix(line, "hd_") || strings.HasPrefix(line, visitorCookie+"=") {
			continue
		}
		if strings.Contains(strings.ToLower(line), "domain=") {
			t.Errorf("%s: access cookie %q carries a Domain attribute", what, line)
		}
	}
}

// hopTarget is the files-origin address an app-origin unlock sends the
// browser to, with its query parsed.
func hopTarget(t *testing.T, rec *httptest.ResponseRecorder, id string) (path string, q url.Values) {
	t.Helper()
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("unlock = %d %s, want 303", rec.Code, rec.Body)
	}
	u, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "https" || u.Host != hopFile || u.Path != "/access/"+id {
		t.Fatalf("unlock Location = %q, want https://%s/access/%s", u, hopFile, id)
	}
	return u.RequestURI(), u.Query()
}

// The whole flow a recipient of a protected single-file share takes: the
// link opens on the file origin without a cookie and gets the password form
// there; the form posts to the app origin, which sets its own host-only
// cookie and sends the browser through the file origin's access route; that
// route sets the file origin's host-only cookie and forwards to the file.
func TestUnlockHopsThroughTheFileOriginAndServesTheFile(t *testing.T) {
	_, h := splitHandler(t)
	id, slug := hopShare(t, h, "s3cret")
	view := "/view/" + id + "/" + slug

	form := browse(t, h, "GET", hopFile, view, "")
	if !strings.Contains(form.Body.String(), "Password required") {
		t.Fatalf("file origin without a cookie = %d %.200s, want the password form", form.Code, form.Body)
	}
	if got := formAction(form.Body.String()); got != `action="https://`+hopApp+`/unlock/`+id+`"` {
		t.Fatalf("form action = %s", got)
	}

	unlock := browse(t, h, "POST", hopApp, "/unlock/"+id, "password=s3cret&next="+url.QueryEscape(view))
	wantNoAccessDomain(t, unlock, "unlock")
	if accessCookieOf(unlock, id) == nil {
		t.Fatalf("unlock set no access cookie on the app origin: %q", unlock.Header().Values("Set-Cookie"))
	}
	hop, q := hopTarget(t, unlock, id)
	if q.Get("next") != view {
		t.Fatalf("hop next = %q, want %q", q.Get("next"), view)
	}

	landed := browse(t, h, "GET", hopFile, hop, "")
	wantNoAccessDomain(t, landed, "access hop")
	fileCookie := accessCookieOf(landed, id)
	if fileCookie == nil {
		t.Fatalf("access hop = %d set no access cookie: %q", landed.Code, landed.Header().Values("Set-Cookie"))
	}
	if landed.Code != http.StatusSeeOther || landed.Header().Get("Location") != view {
		t.Fatalf("access hop = %d Location %q, want 303 to %s", landed.Code, landed.Header().Get("Location"), view)
	}
	if cc := landed.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("access hop Cache-Control = %q, want no-store", cc)
	}

	served := browse(t, h, "GET", hopFile, view, "", fileCookie)
	if served.Code != 200 || served.Body.String() != "protected bytes" {
		t.Fatalf("file with the hop's cookie = %d %.200s", served.Code, served.Body)
	}
}

// An unlock whose next is the listing forwards back to the app origin.
func TestTheAccessHopForwardsAPageBackToTheAppOrigin(t *testing.T) {
	_, h := splitHandler(t)
	id, _ := hopShare(t, h, "s3cret")
	unlock := browse(t, h, "POST", hopApp, "/unlock/"+id, "password=s3cret&next=/share/"+id)
	hop, _ := hopTarget(t, unlock, id)
	landed := browse(t, h, "GET", hopFile, hop, "")
	if want := "https://" + hopApp + "/share/" + id; landed.Header().Get("Location") != want {
		t.Fatalf("hop Location = %q, want %q", landed.Header().Get("Location"), want)
	}
	if accessCookieOf(landed, id) == nil {
		t.Fatal("hop set no file-origin cookie")
	}
}

// ?pw= opened as a page on the app origin takes the same hop, so the files
// its listing links to open on the file origin's own cookie.
func TestAPasswordInTheAddressHopsThroughTheFileOrigin(t *testing.T) {
	_, h := splitHandler(t)
	id, _ := hopShare(t, h, "s3cret")
	rec := browse(t, h, "GET", hopApp, "/share/"+id+"?pw=s3cret", "")
	wantNoAccessDomain(t, rec, "?pw= on the app origin")
	_, q := hopTarget(t, rec, id)
	if q.Get("next") != "/share/"+id {
		t.Fatalf("hop next = %q, want the listing without pw", q.Get("next"))
	}

	// On the file origin the cookie it sets is the one that origin needs.
	id2, slug := hopShare(t, h, "other")
	rec = browse(t, h, "GET", hopFile, "/view/"+id2+"/"+slug+"?pw=other", "")
	wantNoAccessDomain(t, rec, "?pw= on the file origin")
	if accessCookieOf(rec, id2) == nil {
		t.Fatalf("?pw= on the file origin set no cookie: %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/view/"+id2+"/"+slug {
		t.Fatalf("?pw= on the file origin Location = %q, want the same address without pw", loc)
	}
}

// The hop sets a cookie only for a token this server signed for THIS share,
// at its current password generation, and still unexpired.
func TestTheAccessHopRefusesABadToken(t *testing.T) {
	hh, h := splitHandler(t)
	id, _ := hopShare(t, h, "s3cret")
	other, _ := hopShare(t, h, "s3cret")
	gen := func(id string) int {
		v, err := hh.viewMeta(id)
		if err != nil {
			t.Fatal(err)
		}
		return v.PasswordGen
	}
	soon := time.Now().Add(time.Minute)
	for name, token := range map[string]string{
		"another share's token": hh.signAccessHop(other, gen(other), soon),
		"an expired token":      hh.signAccessHop(id, gen(id), time.Now().Add(-time.Second)),
		"an old generation":     hh.signAccessHop(id, gen(id)+1, soon),
		"a tampered token":      tamper(hh.signAccessHop(id, gen(id), soon)),
		"the cookie's value":    hh.signAccess(id, gen(id), soon),
		"a site grant":          hh.signGrant(id, gen(id), soon),
		"no token":              "",
	} {
		rec := browse(t, h, "GET", hopFile, "/access/"+id+"?token="+url.QueryEscape(token)+"&next=/share/"+id, "")
		if c := accessCookieOf(rec, id); c != nil {
			t.Errorf("%s: the hop set %s", name, c.Name)
		}
		if rec.Code != http.StatusSeeOther {
			t.Errorf("%s: hop = %d, want 303 onward to the password form", name, rec.Code)
		}
	}
	good := hh.signAccessHop(id, gen(id), soon)
	if rec := browse(t, h, "GET", hopFile, "/access/"+id+"?token="+url.QueryEscape(good), ""); accessCookieOf(rec, id) == nil {
		t.Fatalf("a good token set no cookie: %d", rec.Code)
	}
}

func tamper(token string) string {
	b := []byte(token)
	last := len(b) - 1
	if b[last] == '0' {
		b[last] = '1'
	} else {
		b[last] = '0'
	}
	return string(b)
}

// The onward address is one of this share's own public routes on one of
// this server's two origins, whatever next says.
func TestTheAccessHopIsNoOpenRedirect(t *testing.T) {
	hh, h := splitHandler(t)
	id, _ := hopShare(t, h, "s3cret")
	other, slug := hopShare(t, h, "s3cret")
	v, _ := hh.viewMeta(id)
	token := url.QueryEscape(hh.signAccessHop(id, v.PasswordGen, time.Now().Add(time.Minute)))
	fallback := "https://" + hopApp + "/share/" + id
	for _, next := range []string{
		"https://evil.example/", "//evil.example/", "/\\evil.example", "/\t/evil.example",
		"/view/" + other + "/" + slug, "/share/" + other, "/api/me", "/view/" + id + "/../../api/me",
		"javascript:alert(1)", "",
	} {
		rec := browse(t, h, "GET", hopFile, "/access/"+id+"?token="+token+"&next="+url.QueryEscape(next), "")
		if loc := rec.Header().Get("Location"); loc != fallback {
			t.Errorf("next %q: Location = %q, want %q", next, loc, fallback)
		}
	}
}

// A Receive Inbox never reaches the hop: its unlock stays on the app origin,
// where its page and its upload live, and the hop answers 404 for it.
func TestAnInboxUnlockTakesNoHop(t *testing.T) {
	hh, h := splitHandler(t)
	id := createInbox(t, h, `{"name":"drop","receive":true,"password":"s3cret"}`)
	unlock := browse(t, h, "POST", hopApp, "/unlock/"+id, "password=s3cret")
	wantNoAccessDomain(t, unlock, "inbox unlock")
	if unlock.Code != http.StatusSeeOther || unlock.Header().Get("Location") != "/receive/"+id {
		t.Fatalf("inbox unlock = %d Location %q, want 303 to /receive/%s", unlock.Code, unlock.Header().Get("Location"), id)
	}
	if accessCookieOf(unlock, id) == nil {
		t.Fatal("inbox unlock set no cookie")
	}
	v, err := hh.viewMeta(id)
	if err != nil {
		t.Fatal(err)
	}
	token := url.QueryEscape(hh.signAccessHop(id, v.PasswordGen, time.Now().Add(time.Minute)))
	if rec := browse(t, h, "GET", hopFile, "/access/"+id+"?token="+token, ""); rec.Code != 404 || accessCookieOf(rec, id) != nil {
		t.Fatalf("hop for an inbox = %d, want 404 and no cookie", rec.Code)
	}
}

// One host serves both halves when there is no domain, so the unlock
// redirects straight to next and the cookie it sets is host-only there.
func TestWithoutASplitTheUnlockTakesNoHop(t *testing.T) {
	h := newTestAPI(t)
	id, slug := hopShare(t, h, "s3cret")
	view := "/view/" + id + "/" + slug
	unlock := browse(t, h, "POST", "localhost:8081", "/unlock/"+id, "password=s3cret&next="+url.QueryEscape(view))
	wantNoAccessDomain(t, unlock, "single-origin unlock")
	if unlock.Code != http.StatusSeeOther || unlock.Header().Get("Location") != view {
		t.Fatalf("unlock = %d Location %q, want 303 to %s", unlock.Code, unlock.Header().Get("Location"), view)
	}
	c := accessCookieOf(unlock, id)
	if c == nil {
		t.Fatal("no cookie")
	}
	if rec := browse(t, h, "GET", "localhost:8081", view, "", c); rec.Code != 200 || rec.Body.String() != "protected bytes" {
		t.Fatalf("file = %d %.200s", rec.Code, rec.Body)
	}
}

// GET /access/clear on the file origin clears every access cookie the
// request carries there, with the attributes the hop set it with, and
// touches no grouping cookie. It answers a picture, so the web client's
// <img> loads it without an error.
func TestAccessClearClearsTheFileOriginsAccessCookies(t *testing.T) {
	_, h := splitHandler(t)
	id, slug := hopShare(t, h, "s3cret")
	unlock := browse(t, h, "POST", hopApp, "/unlock/"+id, "password=s3cret&next=/view/"+id+"/"+slug)
	hop, _ := hopTarget(t, unlock, id)
	landed := browse(t, h, "GET", hopFile, hop, "")
	fileCookie := accessCookieOf(landed, id)
	if fileCookie == nil {
		t.Fatal("the hop set no cookie")
	}
	var setAttrs []string
	for _, line := range landed.Header().Values("Set-Cookie") {
		if strings.HasPrefix(line, "hd_"+id+"=") {
			for _, a := range strings.Split(line, "; ")[1:] {
				if !strings.HasPrefix(a, "Expires=") {
					setAttrs = append(setAttrs, a)
				}
			}
		}
	}

	r := httptest.NewRequest("GET", "/access/clear", nil)
	r.Host = hopFile
	r.Header.Set("Sec-Fetch-Dest", "image")
	r.Header.Set("Sec-Fetch-Site", "same-site")
	r.AddCookie(fileCookie)
	r.AddCookie(&http.Cookie{Name: visitorCookie, Value: "v"})
	r.AddCookie(&http.Cookie{Name: visitorCookieName(id), Value: "v"})
	r.AddCookie(&http.Cookie{Name: "hd_short", Value: "v"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/gif" || !strings.HasPrefix(rec.Body.String(), "GIF89a") {
		t.Fatalf("clear = %d %q %q, want a 200 GIF", rec.Code, rec.Header().Get("Content-Type"), rec.Body)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("clear Cache-Control = %q, want no-store", cc)
	}
	lines := rec.Header().Values("Set-Cookie")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "hd_"+id+"=;") {
		t.Fatalf("clear set %q, want one clear of hd_%s", lines, id)
	}
	if !strings.Contains(lines[0], "Max-Age=0") {
		t.Fatalf("clear %q has no Max-Age=0", lines[0])
	}
	var clearAttrs []string
	for _, a := range strings.Split(lines[0], "; ")[1:] {
		if a != "Max-Age=0" {
			clearAttrs = append(clearAttrs, a)
		}
	}
	slices.Sort(setAttrs)
	slices.Sort(clearAttrs)
	if !slices.Equal(setAttrs, clearAttrs) {
		t.Fatalf("clear attributes %q, want the hop's %q", clearAttrs, setAttrs)
	}
}

// The clear is a file-origin path: on the app origin it gets the 308 every
// payload path gets, and nothing is cleared there.
func TestAccessClearIsMisroutedOnTheAppOrigin(t *testing.T) {
	_, h := splitHandler(t)
	rec := browse(t, h, "GET", hopApp, "/access/clear", "", &http.Cookie{Name: "hd_Qx7mK2pR9v", Value: "x"})
	if rec.Code != http.StatusPermanentRedirect || rec.Header().Get("Location") != "https://"+hopFile+"/access/clear" {
		t.Fatalf("clear on the app origin = %d %q, want 308 to the file origin", rec.Code, rec.Header().Get("Location"))
	}
	if lines := rec.Header().Values("Set-Cookie"); len(lines) != 0 {
		t.Fatalf("clear on the app origin set %q", lines)
	}
}

// "clear" can never be a share id, and the literal route takes precedence
// over the hop's wildcard, so the two patterns never meet.
func TestAccessClearIsNotTheHop(t *testing.T) {
	if shareid.ValidID("clear") {
		t.Fatal(`"clear" is a valid share id, so /access/clear could name a share`)
	}
	_, h := splitHandler(t)
	rec := browse(t, h, "GET", hopFile, "/access/clear?token=x&next=/share/x", "")
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/gif" || rec.Header().Get("Location") != "" {
		t.Fatalf("/access/clear = %d %q Location %q, want the clear, not the hop", rec.Code,
			rec.Header().Get("Content-Type"), rec.Header().Get("Location"))
	}
}
