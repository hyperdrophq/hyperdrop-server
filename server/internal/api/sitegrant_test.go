package api

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// A grant is the access cookie's value carried in the path instead:
// "<expUnix>.<hex HMAC>". grantRe pulls it out of a /site address.
var grantRe = regexp.MustCompile(`^/site/([A-Za-z0-9]+)/(\d+\.[0-9a-f]{64})/(.*)$`)

// protectedSite makes a site share (an index and a stylesheet beside it)
// and then locks it with a password through PATCH, the order in which a
// person turns a working site into a protected one.
func protectedSite(t *testing.T, h http.Handler, pw string) string {
	t.Helper()
	id := siteShare(t, h, "index.html", "assets/style.css", "docs/index.html")
	if rec := setEntry(t, h, id, "index.html"); rec.Code != 200 {
		t.Fatalf("set entry = %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken, `{"password":"`+pw+`"}`); rec.Code != 200 {
		t.Fatalf("set password = %d %s", rec.Code, rec.Body)
	}
	return id
}

// grantedEntry unlocks the share link and returns the granted /site address
// it redirects to, plus the grant itself.
func grantedEntry(t *testing.T, h http.Handler, id, pw string) (location, grant string) {
	t.Helper()
	rec := pageGet(t, h, "/share/"+id+"?pw="+pw)
	if rec.Code != 302 {
		t.Fatalf("/share unlocked = %d, want 302 to the site; body %s", rec.Code, rec.Body)
	}
	loc := rec.Header().Get("Location")
	m := grantRe.FindStringSubmatch(loc)
	if m == nil || m[1] != id || m[3] != "index.html" {
		t.Fatalf("Location = %q, want /site/%s/<grant>/index.html", loc, id)
	}
	return loc, m[2]
}

// fileGetWith fetches a path on the FILE origin with extra headers and
// cookies, the way a browser loads a page's subresources.
func fileGetWith(t *testing.T, h http.Handler, path string, headers map[string]string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("GET", path, nil)
	r.Host = "files.drop.example.com"
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// What a share's link opens is decided by entry, listing and media alone.
// Adding a password changes who may open it, never what opens: a site is a
// site behind the password form too.
func TestAPasswordDoesNotChangeWhatTheLinkOpens(t *testing.T) {
	t.Run("site", func(t *testing.T) {
		h, _ := withDomain(t, "drop.example.com")
		id := protectedSite(t, h, "hunter2")

		var sh struct{ Entry string }
		unmarshal(t, doReq(t, h, "GET", "/api/shares/"+id, testToken, ""), &sh)
		if sh.Entry != "index.html" {
			t.Fatalf("entry after the password = %q, want index.html", sh.Entry)
		}

		loc, grant := grantedEntry(t, h, id, "hunter2")
		page := fileGet(t, h, loc)
		if page.Code != 200 || page.Body.String() != "body of index.html" {
			t.Fatalf("granted index = %d %q", page.Code, page.Body)
		}
		if got := page.Header().Get("Content-Security-Policy"); got != sandboxCSP {
			t.Errorf("granted page CSP = %q, want the sandbox", got)
		}
		// The page's own stylesheet, requested the way the sandboxed page
		// requests it: a cross-site subresource with no cookie at all. This
		// is the request the cookie gate can never honour.
		css := fileGetWith(t, h, "/site/"+id+"/"+grant+"/assets/style.css",
			map[string]string{"Sec-Fetch-Dest": "style", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Site": "cross-site"}, nil)
		if css.Code != 200 || css.Body.String() != "body of assets/style.css" {
			t.Fatalf("granted stylesheet = %d %q", css.Code, css.Body)
		}
	})
	t.Run("gallery", func(t *testing.T) {
		h, _ := withDomain(t, "drop.example.com")
		id := createShareBody(t, h, `{"name":"Trip","media":true}`)
		uploadGetSlug(t, h, id, "a.jpg", "x")
		if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken, `{"password":"hunter2"}`); rec.Code != 200 {
			t.Fatalf("set password = %d %s", rec.Code, rec.Body)
		}
		rec := pageGet(t, h, "/share/"+id+"?pw=hunter2")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `id="lb"`) {
			t.Fatalf("protected gallery = %d, want the gallery page", rec.Code)
		}
	})
	t.Run("listing", func(t *testing.T) {
		h, _ := withDomain(t, "drop.example.com")
		id := createShareBody(t, h, `{"name":"Docs","listing":true}`)
		uploadGetSlug(t, h, id, "only.pdf", "x")
		if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken, `{"password":"hunter2"}`); rec.Code != 200 {
			t.Fatalf("set password = %d %s", rec.Code, rec.Body)
		}
		rec := pageGet(t, h, "/share/"+id+"?pw=hunter2")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "only.pdf") {
			t.Fatalf("protected listing = %d, want the listing", rec.Code)
		}
	})
}

// An expiry is the same kind of edit: it decides how long the link lives,
// never what it opens.
func TestAnExpiryDoesNotChangeWhatTheLinkOpens(t *testing.T) {
	expire := func(t *testing.T, h http.Handler, id string) {
		t.Helper()
		if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken, `{"expiresInSeconds":3600}`); rec.Code != 200 {
			t.Fatalf("set expiry = %d %s", rec.Code, rec.Body)
		}
	}
	t.Run("site", func(t *testing.T) {
		h, _ := withDomain(t, "drop.example.com")
		id := siteShare(t, h, "index.html", "assets/style.css")
		setEntry(t, h, id, "index.html")
		expire(t, h, id)
		rec := pageGet(t, h, "/share/"+id)
		if rec.Code != 302 || rec.Header().Get("Location") != "/site/"+id+"/index.html" {
			t.Fatalf("expiring site = %d %q, want 302 to /site/%s/index.html", rec.Code, rec.Header().Get("Location"), id)
		}
	})
	t.Run("gallery", func(t *testing.T) {
		h, _ := withDomain(t, "drop.example.com")
		id := createShareBody(t, h, `{"name":"Trip","media":true}`)
		uploadGetSlug(t, h, id, "a.jpg", "x")
		expire(t, h, id)
		rec := pageGet(t, h, "/share/"+id)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `id="lb"`) {
			t.Fatalf("expiring gallery = %d, want the gallery page", rec.Code)
		}
	})
	t.Run("listing", func(t *testing.T) {
		h, _ := withDomain(t, "drop.example.com")
		id := createShareBody(t, h, `{"name":"Docs","listing":true}`)
		uploadGetSlug(t, h, id, "only.pdf", "x")
		expire(t, h, id)
		rec := pageGet(t, h, "/share/"+id)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "only.pdf") {
			t.Fatalf("expiring listing = %d, want the listing", rec.Code)
		}
	})
}

// A /site link copied while the share was open keeps working after a
// password is added: it asks for the password like every other link, and
// once unlocked lands on the granted form of the same page.
func TestAPlainSiteLinkOnAProtectedShareAsksForThePassword(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := protectedSite(t, h, "hunter2")
	plain := "/site/" + id + "/docs/index.html"

	form := fileGet(t, h, plain)
	if form.Code != 200 || !strings.Contains(form.Body.String(), "password-protected") {
		t.Fatalf("plain link without the password = %d, want the password form; body %.200s", form.Code, form.Body)
	}
	if strings.Contains(form.Body.String(), "body of docs/index.html") {
		t.Fatal("the page's bytes leaked past the password form")
	}
	if !strings.Contains(form.Body.String(), `name="next" value="`+plain+`"`) {
		t.Error("the form does not return the visitor to the page they asked for")
	}

	cookies := unlockCookies(t, h, id, "hunter2")
	rec := fileGetWith(t, h, plain, nil, cookies)
	if rec.Code != 302 {
		t.Fatalf("plain link with the cookie = %d, want 302 to the granted address", rec.Code)
	}
	m := grantRe.FindStringSubmatch(rec.Header().Get("Location"))
	if m == nil || m[1] != id || m[3] != "docs/index.html" {
		t.Fatalf("Location = %q, want /site/%s/<grant>/docs/index.html", rec.Header().Get("Location"), id)
	}
	if page := fileGet(t, h, rec.Header().Get("Location")); page.Code != 200 || page.Body.String() != "body of docs/index.html" {
		t.Fatalf("granted page = %d %q", page.Code, page.Body)
	}

	// The form itself sends the visitor back to the plain address, which
	// then takes the redirect above.
	r := httptest.NewRequest("POST", "/unlock/"+id, strings.NewReader("password=hunter2&next="+plain))
	r.Host = "drop.example.com"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post := httptest.NewRecorder()
	h.ServeHTTP(post, r)
	if post.Code != 303 || post.Header().Get("Location") != plain {
		t.Fatalf("unlock = %d %q, want 303 back to %s", post.Code, post.Header().Get("Location"), plain)
	}
}

// A grant only this server could have signed opens the share; anything
// else is a visitor without the password.
func TestAForgedGrantIsRefused(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := protectedSite(t, h, "hunter2")
	forged := "/site/" + id + "/9999999999." + strings.Repeat("0", 64) + "/index.html"
	rec := fileGet(t, h, forged)
	if rec.Code == 200 && rec.Body.String() == "body of index.html" {
		t.Fatal("a forged grant served the page")
	}
	if !strings.Contains(rec.Body.String(), "password-protected") {
		t.Errorf("forged grant = %d, want the password form", rec.Code)
	}
}

// A grant that does not verify but a cookie that does is a visitor holding
// a stale address: they are sent to a fresh grant rather than to the form.
func TestAnInvalidGrantWithAValidCookieIsReissued(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := protectedSite(t, h, "hunter2")
	cookies := unlockCookies(t, h, id, "hunter2")
	stale := "/site/" + id + "/9999999999." + strings.Repeat("0", 64) + "/docs/index.html"
	rec := fileGetWith(t, h, stale, nil, cookies)
	if rec.Code != 302 {
		t.Fatalf("stale grant with the cookie = %d, want 302", rec.Code)
	}
	m := grantRe.FindStringSubmatch(rec.Header().Get("Location"))
	if m == nil || m[3] != "docs/index.html" {
		t.Fatalf("Location = %q, want a fresh grant on docs/index.html", rec.Header().Get("Location"))
	}
	if page := fileGet(t, h, rec.Header().Get("Location")); page.Code != 200 {
		t.Fatalf("reissued grant = %d", page.Code)
	}
}

// Changing the password revokes every granted address at once, the way it
// already revokes every cookie.
func TestChangingThePasswordRevokesAGrant(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := protectedSite(t, h, "hunter2")
	loc, _ := grantedEntry(t, h, id, "hunter2")
	if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken, `{"password":"changed"}`); rec.Code != 200 {
		t.Fatalf("change password = %d %s", rec.Code, rec.Body)
	}
	rec := fileGet(t, h, loc)
	if rec.Code == 200 && rec.Body.String() == "body of index.html" {
		t.Fatal("a grant survived a password change")
	}
}

// A grant names one share. Two shares behind the same password do not
// share it.
func TestAGrantIsBoundToItsShare(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	a := protectedSite(t, h, "hunter2")
	b := protectedSite(t, h, "hunter2")
	_, grant := grantedEntry(t, h, a, "hunter2")
	rec := fileGet(t, h, "/site/"+b+"/"+grant+"/index.html")
	if rec.Code == 200 && rec.Body.String() == "body of index.html" {
		t.Fatal("share A's grant opened share B")
	}
}

// The directory redirect keeps the grant: a page reached at .../docs must
// land on .../docs/ under the same grant, or its relative references would
// resolve against an address the password gate refuses.
func TestARelativeRedirectKeepsTheGrant(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := protectedSite(t, h, "hunter2")
	_, grant := grantedEntry(t, h, id, "hunter2")
	base := "/site/" + id + "/" + grant + "/"
	rec := fileGet(t, h, base+"docs")
	if rec.Code != 301 || rec.Header().Get("Location") != base+"docs/" {
		t.Fatalf("directory under a grant = %d %q, want 301 to %s", rec.Code, rec.Header().Get("Location"), base+"docs/")
	}
	if idx := fileGet(t, h, base); idx.Code != 200 || idx.Body.String() != "body of index.html" {
		t.Fatalf("granted root = %d %q, want the index", idx.Code, idx.Body)
	}
}

// Once the password is removed the grant means nothing, so an address
// still carrying one is sent to the plain form of the same page instead of
// answering 404 for a file the share plainly holds.
func TestAnOldGrantOnAnOpenShareRedirectsToThePlainPath(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := protectedSite(t, h, "hunter2")
	loc, _ := grantedEntry(t, h, id, "hunter2")
	if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken, `{"password":""}`); rec.Code != 200 {
		t.Fatalf("remove password = %d %s", rec.Code, rec.Body)
	}
	rec := fileGet(t, h, loc)
	if rec.Code != 301 || rec.Header().Get("Location") != "/site/"+id+"/index.html" {
		t.Fatalf("old grant on an open share = %d %q, want 301 to the plain path", rec.Code, rec.Header().Get("Location"))
	}
}

// A granted page tells the browser to send no Referer, so the grant in its
// address never reaches a third-party host the page loads from.
func TestAGrantedPageSendsNoReferer(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := protectedSite(t, h, "hunter2")
	loc, _ := grantedEntry(t, h, id, "hunter2")
	if got := fileGet(t, h, loc).Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q, want no-referrer", got)
	}
}

// The listing of a protected share links its pages through a grant, so a
// page opened from the file list resolves its stylesheet too, and the line
// that used to explain why it could not is gone.
func TestAProtectedListingLinksPagesThroughAGrant(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := protectedSite(t, h, "hunter2")
	rec := pageGet(t, h, "/share/"+id+"?files=1&pw=hunter2")
	if rec.Code != 200 {
		t.Fatalf("listing = %d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "has a password") {
		t.Error("the listing still says its pages open as files")
	}
	hrefs := regexp.MustCompile(`href="(/site/[^"]+)"`).FindAllStringSubmatch(body, -1)
	if len(hrefs) == 0 {
		t.Fatal("no /site links on the listing")
	}
	for _, m := range hrefs {
		if !grantRe.MatchString(m[1]) {
			t.Errorf("listing links %s without a grant", m[1])
		}
	}
}
