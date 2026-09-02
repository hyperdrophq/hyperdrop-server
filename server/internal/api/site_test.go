package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// siteShare makes a share holding a small site and returns its ID. Paths are
// uploaded in the order given; the first is the natural entry point.
func siteShare(t *testing.T, h http.Handler, files ...string) string {
	t.Helper()
	id := createShare(t, h, "site")
	for _, p := range files {
		uploadGetSlug(t, h, id, p, "body of "+p)
	}
	return id
}

// fileGet fetches a path on the FILE origin, which is where payload routes
// answer once a domain is configured.
func fileGet(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	return req(t, h, "GET", "files.drop.example.com", path)
}

// The bug this whole route exists for. A page served at /view/{id}/{slug}
// resolves href="style.css" to /view/{id}/style.css, which names nothing, so
// every relative reference in a shared page is dead. Addressed by relpath it
// resolves.
func TestARelativeAssetResolvesByPath(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := siteShare(t, h, "index.html", "style.css")

	if rec := fileGet(t, h, "/view/"+id+"/style.css"); rec.Code != 404 {
		t.Fatalf("the old shape still 404s: /view by filename = %d", rec.Code)
	}
	rec := fileGet(t, h, "/site/"+id+"/style.css")
	if rec.Code != 200 {
		t.Fatalf("/site by relpath = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/css") {
		t.Errorf("Content-Type = %q, want text/css", got)
	}
}

// A directory request is its index, at the root and nested. The trailing
// slash is what a relative href inside that page resolves against, so a
// request without one must redirect rather than serve: without the slash
// every asset would be looked up one directory too high.
func TestADirectoryRequestIsItsIndex(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := siteShare(t, h, "index.html", "docs/index.html", "docs/a.css")

	for _, tc := range []struct {
		path string
		want string // the body we expect to be served
	}{
		{"/site/" + id + "/", "body of index.html"},
		{"/site/" + id + "/docs/", "body of docs/index.html"},
	} {
		rec := fileGet(t, h, tc.path)
		if rec.Code != 200 {
			t.Fatalf("GET %s = %d, want 200", tc.path, rec.Code)
		}
		if rec.Body.String() != tc.want {
			t.Errorf("GET %s served %q, want %q", tc.path, rec.Body, tc.want)
		}
	}

	for _, tc := range []struct{ from, to string }{
		{"/site/" + id, "/site/" + id + "/"},
		{"/site/" + id + "/docs", "/site/" + id + "/docs/"},
	} {
		rec := fileGet(t, h, tc.from)
		if rec.Code != 301 {
			t.Fatalf("GET %s = %d, want 301", tc.from, rec.Code)
		}
		if got := rec.Header().Get("Location"); got != tc.to {
			t.Errorf("GET %s -> %q, want %q", tc.from, got, tc.to)
		}
	}
}

// A share with no index has no directory listing to fall back on: /site serves
// files, and the listing page is /share's job on the app origin.
func TestADirectoryWithNoIndexIsNotFound(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := siteShare(t, h, "a.txt", "docs/b.txt")
	for _, p := range []string{"/site/" + id + "/", "/site/" + id + "/docs/", "/site/" + id + "/docs"} {
		if rec := fileGet(t, h, p); rec.Code != 404 {
			t.Errorf("GET %s = %d, want 404", p, rec.Code)
		}
	}
}

// The server stores on Linux and serves back what it was sent, so the index
// lookup is exact. A Swift or Go caller that matched case-insensitively (as a
// Mac filesystem does) would offer a site the server then cannot open.
func TestIndexMatchingIsCaseSensitive(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := siteShare(t, h, "Index.html")
	if rec := fileGet(t, h, "/site/"+id+"/"); rec.Code != 404 {
		t.Errorf("Index.html served as an index: %d", rec.Code)
	}
	if rec := fileGet(t, h, "/site/"+id+"/Index.html"); rec.Code != 200 {
		t.Errorf("Index.html by its own name = %d, want 200", rec.Code)
	}
}

// Matching against the share's stored paths IS the traversal defence: a path
// the share does not hold cannot be served however it is spelled. A slug is
// refused for the same reason — it is not a relpath the share contains.
func TestSiteRefusesAnythingTheShareDoesNotHold(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := createShare(t, h, "site")
	slug := uploadGetSlug(t, h, id, "index.html", "hello")

	for _, p := range []string{
		"/site/" + id + "/" + slug,
		"/site/" + id + "/../../../etc/passwd",
		"/site/" + id + "/%2e%2e%2f%2e%2e%2fetc%2fpasswd",
		"/site/" + id + "/./index.html",
		"/site/" + id + "//index.html",
		"/site/" + id + "/nope.html",
	} {
		if rec := fileGet(t, h, p); rec.Code == 200 {
			t.Errorf("GET %s served 200, want a refusal", p)
		}
	}
}

// The sandbox is the reason uploads on one origin cannot reach each other.
// /site must carry it exactly as /view does, or the new route is a hole in the old
// route's defence.
func TestSiteCarriesTheSandbox(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := siteShare(t, h, "index.html", "art.svg", "style.css")

	for _, p := range []string{"index.html", "art.svg"} {
		csp := fileGet(t, h, "/site/"+id+"/"+p).Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "sandbox") {
			t.Errorf("%s: no sandbox CSP (got %q)", p, csp)
		}
		if strings.Contains(csp, "allow-same-origin") {
			t.Errorf("%s: sandbox grants allow-same-origin (%q)", p, csp)
		}
	}
}

// A protected share is refused outright rather than served half of itself.
// The page would load (a navigation carries dest=document, which the cookie
// rule honours) and every stylesheet and script under it would be refused,
// because openDests excludes them on the file origin. That is an unstyled
// page with no explanation.
func TestSiteRefusesAProtectedShare(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"s","password":"hunter2"}`)
	var cr struct{ ID string }
	unmarshal(t, rec, &cr)
	uploadGetSlug(t, h, cr.ID, "index.html", "secret")

	// Even holding a valid access cookie, which is the strong case: the
	// viewer knows the password and still gets nothing here.
	cookies := unlockCookies(t, h, cr.ID, "hunter2")
	for _, p := range []string{"/site/" + cr.ID + "/", "/site/" + cr.ID + "/index.html"} {
		r := httptest.NewRequest("GET", p, nil)
		r.Host = "files.drop.example.com"
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 404 {
			t.Errorf("GET %s (unlocked) = %d, want 404", p, w.Code)
		}
	}
	// The bare form redirects without reading the share at all, which is
	// fine: it lands on the 404 above and says nothing about the share.
	if rec := fileGet(t, h, "/site/"+cr.ID); rec.Code != 301 {
		t.Errorf("GET /site/{id} on a protected share = %d, want 301", rec.Code)
	}
}

// The origin split covers /site like every other payload route: an uploaded page
// must never be reachable on the hostname that serves the listing, the
// password form and the note page.
func TestSiteIsPinnedToTheFileOrigin(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := siteShare(t, h, "index.html")

	rec := req(t, h, "GET", "drop.example.com", "/site/"+id+"/index.html")
	if rec.Code != http.StatusPermanentRedirect {
		t.Fatalf("/site on the app origin = %d, want 308", rec.Code)
	}
	if got, want := rec.Header().Get("Location"),
		"https://files.drop.example.com/site/"+id+"/index.html"; got != want {
		t.Errorf("Location = %q, want %q", got, want)
	}
	if rec := req(t, h, "POST", "drop.example.com", "/site/"+id+"/index.html"); rec.Code != 404 {
		t.Errorf("non-GET on the wrong origin = %d, want 404", rec.Code)
	}
}

// setEntry PATCHes a share's entry point.
func setEntry(t *testing.T, h http.Handler, id, entry string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"entry": entry})
	return doReq(t, h, "PATCH", "/api/shares/"+id, testToken, string(body))
}

// pageGet fetches a path on the APP origin, where /share answers.
func pageGet(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	return req(t, h, "GET", "drop.example.com", path)
}

// The share link opens the page rather than the file list it is built from,
// and ?files=1 is the listing's own address — the only way back, since the
// site page is the user's own HTML and nothing may be injected into it.
func TestAnEntryPointRedirectsTheShareLink(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := siteShare(t, h, "index.html", "style.css")

	if rec := pageGet(t, h, "/share/"+id); rec.Code != 200 {
		t.Fatalf("with no entry, /share = %d, want the listing", rec.Code)
	}
	if rec := setEntry(t, h, id, "index.html"); rec.Code != 200 {
		t.Fatalf("PATCH entry = %d %s", rec.Code, rec.Body)
	}
	rec := pageGet(t, h, "/share/"+id)
	if rec.Code != 302 {
		t.Fatalf("/share with an entry = %d, want 302", rec.Code)
	}
	if got, want := rec.Header().Get("Location"), "/site/"+id+"/index.html"; got != want {
		t.Errorf("Location = %q, want %q", got, want)
	}
	if rec := pageGet(t, h, "/share/"+id+"?files=1"); rec.Code != 200 {
		t.Errorf("/share?files=1 = %d, want the listing", rec.Code)
	}
	// And it is reversible.
	if rec := setEntry(t, h, id, ""); rec.Code != 200 {
		t.Fatalf("clearing the entry = %d %s", rec.Code, rec.Body)
	}
	if rec := pageGet(t, h, "/share/"+id); rec.Code != 200 {
		t.Errorf("after clearing, /share = %d, want the listing", rec.Code)
	}
}

// A website is one unit from the visitor's point of view. Landing on an early
// index.html while CSS, scripts or images are still pending renders a broken
// site, so both the share link and direct site paths wait for the full
// manifest rather than only for the requested file.
func TestWebsiteWaitsUntilEveryFileIsUploaded(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	rec := doReq(t, h, "POST", "/api/shares", testToken,
		`{"name":"site","folder":true,"entry":"index.html","files":[{"path":"index.html","size":5},{"path":"style.css","size":6}]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var cr struct{ ID string }
	unmarshal(t, rec, &cr)
	uploadGetSlug(t, h, cr.ID, "index.html", "index")

	for _, got := range []*httptest.ResponseRecorder{
		pageGet(t, h, "/share/"+cr.ID),
		fileGet(t, h, "/site/"+cr.ID+"/index.html"),
	} {
		if got.Code != http.StatusOK {
			t.Fatalf("pending website = %d, want waiting page", got.Code)
		}
		body := got.Body.String()
		if !strings.Contains(body, "website will open automatically") ||
			!strings.Contains(body, `const shareID = "`+cr.ID+`"`) {
			t.Fatalf("pending website did not show whole-share progress: %s", body)
		}
	}

	uploadGetSlug(t, h, cr.ID, "style.css", "styles")
	if got := pageGet(t, h, "/share/"+cr.ID); got.Code != http.StatusFound {
		t.Fatalf("completed /share = %d, want redirect", got.Code)
	}
	if got := fileGet(t, h, "/site/"+cr.ID+"/index.html"); got.Code != http.StatusOK || got.Body.String() != "index" {
		t.Fatalf("completed site = %d %q", got.Code, got.Body)
	}
}

// The entry is stored without being checked against the file list, because it
// is set at creation when a manifest's files are all still pending. So it is
// resolved here, and a value naming nothing falls back to the listing rather
// than redirecting into a 404.
func TestAnEntryThatNamesNothingFallsBackToTheListing(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := siteShare(t, h, "index.html", "style.css")
	if rec := setEntry(t, h, id, "missing.html"); rec.Code != 200 {
		t.Fatalf("PATCH = %d %s", rec.Code, rec.Body)
	}
	if rec := pageGet(t, h, "/share/"+id); rec.Code != 200 {
		t.Errorf("/share = %d, want the listing", rec.Code)
	}
}

// A protected share never redirects, because /site refuses it: the redirect
// would land on a 404. The listing says why instead.
func TestAProtectedShareNeverRedirectsToItsSite(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	rec := doReq(t, h, "POST", "/api/shares", testToken,
		`{"name":"s","password":"hunter2","entry":"index.html"}`)
	if rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var cr struct{ ID string }
	unmarshal(t, rec, &cr)
	uploadGetSlug(t, h, cr.ID, "index.html", "hi")
	uploadGetSlug(t, h, cr.ID, "style.css", "body{}")

	page := req(t, h, "GET", "drop.example.com", "/share/"+cr.ID+"?pw=hunter2")
	if page.Code != 200 {
		t.Fatalf("/share unlocked = %d, want the listing", page.Code)
	}
	if !strings.Contains(page.Body.String(), "has a password") {
		t.Error("the listing does not explain why the pages open as files")
	}
}

// An entry point has to be a relative path: it becomes a URL under /site/{id}/.
func TestAnInvalidEntryIsRefused(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := siteShare(t, h, "index.html")
	for _, bad := range []string{"../escape.html", "/abs.html", "."} {
		if rec := setEntry(t, h, id, bad); rec.Code != 400 {
			t.Errorf("PATCH entry=%q = %d, want 400", bad, rec.Code)
		}
	}
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"s","entry":"../x.html"}`)
	if rec.Code != 400 {
		t.Errorf("POST with a traversal entry = %d, want 400", rec.Code)
	}
}

// HTML rows are addressed by relpath, because that is the only address a
// relative href inside them can resolve against. Everything else keeps the
// slug, which is the identity a content replacement donates.
func TestTheListingLinksHTMLByPathAndTheRestBySlug(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := createShare(t, h, "site")
	uploadGetSlug(t, h, id, "index.html", "<html>")
	cssSlug := uploadGetSlug(t, h, id, "style.css", "body{}")

	body := pageGet(t, h, "/share/"+id).Body.String()
	if !strings.Contains(body, `href="/site/`+id+`/index.html"`) {
		t.Error("index.html is not linked by relpath")
	}
	if !strings.Contains(body, `href="/view/`+id+`/`+cssSlug+`"`) {
		t.Error("style.css lost its slug View link")
	}
}
