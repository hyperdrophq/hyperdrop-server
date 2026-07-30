package api

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/store"
)

// withDomain builds a handler whose domain is already configured, so the
// origin split is live. Adopt rather than Set: Set verifies the domain
// resolves HERE, which no unit test can arrange.
func withDomain(t *testing.T, name string) (http.Handler, *store.Store) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dom, err := domain.Load(filepath.Join(t.TempDir(), "domain"), "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	if err := dom.Adopt(name); err != nil {
		t.Fatalf("Adopt(%q): %v", name, err)
	}
	return New(st, testUsers(t), "2.0.0", dom), st
}

// createShareWithPassword makes a password-protected share holding one file
// and returns its ID.
func createShareWithPassword(t *testing.T, h http.Handler, name, password string) string {
	t.Helper()
	rec := doReq(t, h, "POST", "/api/shares", testToken,
		`{"name":"`+name+`","password":"`+password+`"}`)
	if rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var cr struct{ ID string }
	unmarshal(t, rec, &cr)
	uploadGetSlug(t, h, cr.ID, "a.txt", "data")
	return cr.ID
}

func req(t *testing.T, h http.Handler, method, host, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, nil)
	r.Host = host
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// The whole point of the split: an uploaded .html must not be servable from
// the origin that hosts the listing, the password form and the note page.
func TestPayloadOnTheAppOriginRedirectsToTheFileOrigin(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := createShare(t, h, "mine")

	rec := req(t, h, "GET", "drop.example.com", "/v/"+id+"/whatever")
	if rec.Code != http.StatusPermanentRedirect {
		t.Fatalf("code = %d, want 308", rec.Code)
	}
	if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "https://shares.drop.example.com/v/") {
		t.Errorf("Location = %q, want the file origin", loc)
	}
}

func TestListingOnTheFileOriginRedirectsBack(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := createShare(t, h, "mine")

	rec := req(t, h, "GET", "shares.drop.example.com", "/s/"+id)
	if rec.Code != http.StatusPermanentRedirect {
		t.Fatalf("code = %d, want 308", rec.Code)
	}
	if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "https://drop.example.com/s/") {
		t.Errorf("Location = %q, want the app origin", loc)
	}
}

// Only GETs are links somebody might hold. Anything else on the wrong origin
// is a mistake or a probe, and must not be redirected into a replay.
func TestNonGetOnTheWrongOriginIs404(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := createShare(t, h, "mine")
	rec := req(t, h, "POST", "shares.drop.example.com", "/p/"+id)
	if rec.Code != http.StatusNotFound {
		t.Errorf("code = %d, want 404", rec.Code)
	}
}

// Sniffing routes around every decision made from the declared Content-Type.
func TestEveryResponseCarriesNoSniff(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := createShare(t, h, "mine")
	for _, c := range []struct{ host, path string }{
		{"drop.example.com", "/s/" + id},
		{"drop.example.com", "/api/health"},
		{"shares.drop.example.com", "/z/" + id},
	} {
		rec := req(t, h, "GET", c.host, c.path)
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s%s: X-Content-Type-Options = %q", c.host, c.path, got)
		}
	}
}

// A share unlocked on the app origin has to stay unlocked when its files
// download from the file origin, so the cookie is scoped to cover both.
func TestAccessCookieIsScopedToCoverBothOrigins(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := createShareWithPassword(t, h, "secret", "pw123")

	r := httptest.NewRequest("GET", "/s/"+id+"?pw=pw123", nil)
	r.Host = "drop.example.com"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)

	var found *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if strings.HasPrefix(c.Name, "hd_") {
			found = c
		}
	}
	if found == nil {
		t.Fatalf("no access cookie set (code %d)", rec.Code)
	}
	if found.Domain != "drop.example.com" {
		t.Errorf("cookie Domain = %q, want drop.example.com so shares.* receives it", found.Domain)
	}
}

// Script on the file origin would read a share the viewer had unlocked by
// fetching it with the cookie attached. A person never reaches a share's
// BYTES that way — they navigate, or save the link.
//
// The rule is per-origin: our own pages live on the app origin and do fetch
// their own JSON (the status poll, a note's envelope), and no upload is ever
// served from there, so the refusal belongs on the file origin.
func TestAccessCookieIsNotHonouredForAScriptedFetch(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id := createShareWithPassword(t, h, "secret", "pw123")

	unlock := httptest.NewRequest("GET", "/s/"+id+"?pw=pw123", nil)
	unlock.Host = "drop.example.com"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, unlock)
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("no cookie to replay (code %d)", rec.Code)
	}

	// A navigation with the cookie is fine.
	nav := httptest.NewRequest("GET", "/s/"+id, nil)
	nav.Host = "drop.example.com"
	nav.Header.Set("Sec-Fetch-Dest", "document")
	for _, c := range cookies {
		nav.AddCookie(c)
	}
	navRec := httptest.NewRecorder()
	h.ServeHTTP(navRec, nav)
	// A single-file share redirects straight to its file — which IS the
	// unlocked answer; the locked answer is the password form.
	if navRec.Code != http.StatusFound {
		t.Fatalf("navigation with a valid cookie = %d, want the unlocked redirect", navRec.Code)
	}
	if loc := navRec.Header().Get("Location"); !strings.Contains(loc, "/v/") {
		t.Fatalf("navigation redirected to %q, want the file", loc)
	}

	// The same cookie on a fetch()/XHR for the BYTES is not honoured: the
	// password form comes back instead of the file.
	slug := strings.TrimPrefix(navRec.Header().Get("Location"), "/v/"+id+"/")
	x := httptest.NewRequest("GET", "/v/"+id+"/"+slug, nil)
	x.Host = "shares.drop.example.com"
	x.Header.Set("Sec-Fetch-Dest", "empty")
	x.Header.Set("Sec-Fetch-Mode", "cors")
	for _, c := range cookies {
		x.AddCookie(c)
	}
	xRec := httptest.NewRecorder()
	h.ServeHTTP(xRec, x)
	if !strings.Contains(xRec.Body.String(), "password") {
		t.Errorf("scripted fetch got %d, want the password form: %.200s", xRec.Code, xRec.Body)
	}
}
