package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// testUnlocks is an unlocks value in the minted shape, for tests that sign a
// file-link cookie themselves.
const testUnlocks = "AAAAAAAAAAAAAAAAAAAAAA"

// plainUnlocks is the unlocks cookie a plain-HTTP server's browser holds for
// testUnlocks.
func plainUnlocks() *http.Cookie {
	return &http.Cookie{Name: unlocksCookiePlain, Value: testUnlocks}
}

// unlocksOf is the unlocks cookie an answer sets, or fails.
func unlocksOf(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == unlocksCookieSecure || c.Name == unlocksCookiePlain {
			return c
		}
	}
	t.Fatalf("no unlocks cookie in %q", rec.Header().Values("Set-Cookie"))
	return nil
}

// unlockedFileLink posts a file link's form with the right password, ticked
// when keep, and answers the hdf_<fileKey> and unlocks cookies it set.
func unlockedFileLink(t *testing.T, h http.Handler, host, key string, keep bool, cookies ...*http.Cookie) (hdf, unlocks *http.Cookie) {
	t.Helper()
	form := url.Values{"password": {"hunter2-share"}}
	if keep {
		form.Set("keep", "1")
	}
	rec := browse(t, h, "POST", host, "/f/"+key+"/unlock", form.Encode(), cookies...)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("unlock = %d %.200s", rec.Code, rec.Body)
	}
	for _, c := range rec.Result().Cookies() {
		switch c.Name {
		case fileCookieName(key):
			hdf = c
		case unlocksCookieSecure, unlocksCookiePlain:
			unlocks = c
		}
	}
	if hdf == nil {
		t.Fatalf("unlock set %q, want hdf_%s", rec.Header().Values("Set-Cookie"), key)
	}
	return hdf, unlocks
}

// createProtectedShareAs makes a share protected by pw as the account token
// names and returns its id.
func createProtectedShareAs(t *testing.T, h http.Handler, token, pw string) string {
	t.Helper()
	rec := doReq(t, h, "POST", "/api/shares", token, `{"name":"secret","password":"`+pw+`"}`)
	if rec.Code != 201 && rec.Code != 200 {
		t.Fatalf("create share: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		ID string `json:"id"`
	}
	unmarshal(t, rec, &out)
	return out.ID
}

// opens reports whether a navigation to the file link with cookies serves
// the file's bytes.
func opens(t *testing.T, h http.Handler, host, key, body string, cookies ...*http.Cookie) bool {
	t.Helper()
	return browse(t, h, "GET", host, "/f/"+key, "", cookies...).Body.String() == body
}

// A file link's unlock sets the unlocks cookie beside hdf_<fileKey>: Path=/,
// host-only, HttpOnly, SameSite=Lax, living the kept kind's lifetime, under
// the bare name over plain HTTP. The file-link cookie opens the link only
// beside the unlocks cookie it was signed under, and a second unlock in the
// same browser signs under the same one.
func TestAFileLinkCookieOpensOnlyBesideItsUnlocksCookie(t *testing.T) {
	h := newTestAPI(t)
	_, _, key := protectedFileLink(t, h)
	hdf, unlocks := unlockedFileLink(t, h, "example.com", key, false)
	if unlocks == nil || unlocks.Name != unlocksCookiePlain {
		t.Fatalf("unlocks cookie = %+v, want %s", unlocks, unlocksCookiePlain)
	}
	if unlocks.Path != "/" || unlocks.Domain != "" || !unlocks.HttpOnly || unlocks.SameSite != http.SameSiteLaxMode ||
		unlocks.MaxAge != int(accessKeepTTL/time.Second) || !validVisitor(unlocks.Value) {
		t.Errorf("unlocks cookie = %+v, want Path=/ host-only HttpOnly Lax Max-Age=%d", unlocks, int(accessKeepTTL/time.Second))
	}
	if !opens(t, h, "example.com", key, "data", hdf, unlocks) {
		t.Fatal("the unlocked file link did not open")
	}
	if opens(t, h, "example.com", key, "data", hdf) {
		t.Fatal("hdf_ opened the link without its unlocks cookie")
	}
	other := &http.Cookie{Name: unlocksCookiePlain, Value: "BBBBBBBBBBBBBBBBBBBBBB"}
	if opens(t, h, "example.com", key, "data", hdf, other) {
		t.Fatal("hdf_ opened the link beside another browser's unlocks cookie")
	}
	if opens(t, h, "example.com", key, "data", hdf, &http.Cookie{Name: unlocksCookiePlain, Value: unlocks.Value + "x"}) {
		t.Fatal("hdf_ opened the link beside an unlocks value out of shape")
	}
	if !opens(t, h, "example.com", key, "data", hdf, other, unlocks) {
		t.Fatal("a stray unlocks cookie hid the real one")
	}

	again, second := unlockedFileLink(t, h, "example.com", key, true, unlocks)
	if second == nil || second.Value != unlocks.Value {
		t.Fatalf("a second unlock set unlocks %+v, want the browser's own %q again", second, unlocks.Value)
	}
	if !opens(t, h, "example.com", key, "data", again, unlocks) {
		t.Fatal("the second unlock did not open the link")
	}
}

// A file-link cookie signed without an unlocks value, as no server issues
// now, opens nothing.
func TestAFileLinkCookieWithoutAnUnlocksBindingOpensNothing(t *testing.T) {
	h, hh := newTestAPIParts(t)
	id, _, key := protectedFileLink(t, h)
	gen := passwordGen(t, hh, id)
	exp := time.Now().Add(20 * time.Hour)
	for name, value := range map[string]string{
		"unticked": hh.signScoped(fileLinkScope, key, gen, exp),
		"kept":     hh.signScoped(fileLinkKeepScope, key, gen, exp),
	} {
		c := &http.Cookie{Name: fileCookieName(key), Value: value}
		if opens(t, h, "example.com", key, "data", c) || opens(t, h, "example.com", key, "data", c, plainUnlocks()) {
			t.Errorf("an unbound %s file-link cookie opened the link", name)
		}
	}
}

// A web sign-out on a server with one origin clears the unlocks cookie with
// the attributes it was set with, which ends every file link's unlock in the
// browser, ticked or not.
func TestASingleOriginSignOutEndsFileLinkUnlocks(t *testing.T) {
	f := newWebFixture(t, false)
	id := createProtectedShareAs(t, f.h, f.aliceDevice, "hunter2-share")
	slug := uploadGetSlugAs(t, f.h, f.aliceDevice, id, "a.txt", "data")
	key := mintFileKey(t, f.h, f.aliceDevice, id, slug)
	for _, keep := range []bool{false, true} {
		hdf, unlocks := unlockedFileLink(t, f.h, "example.com", key, keep)
		if !opens(t, f.h, "example.com", key, "data", hdf, unlocks) {
			t.Fatalf("keep=%v: the unlocked file link did not open", keep)
		}
		raw := f.signIn(t, false)
		rec := f.req(t, "DELETE", "/api/web/session", raw, "", func(r *http.Request) { r.AddCookie(unlocks) })
		if rec.Code != http.StatusNoContent {
			t.Fatalf("sign out = %d %s", rec.Code, rec.Body)
		}
		wantUnlocksCleared(t, rec, unlocks)
		if opens(t, f.h, "example.com", key, "data", hdf) {
			t.Fatalf("keep=%v: the file link opened after the sign-out", keep)
		}
	}
}

// On a split server the unlocks cookie lives on the file origin under the
// __Host- prefix, and the sign-out's clear there removes it, which ends every
// file link's unlock; the bare name is never honoured over HTTPS, so a
// sibling host cannot plant one.
func TestTheFileOriginsClearEndsFileLinkUnlocks(t *testing.T) {
	f := newWebFixture(t, true)
	files := "files." + webAppHost
	id := createProtectedShareAs(t, f.h, f.aliceDevice, "hunter2-share")
	slug := uploadGetSlugAs(t, f.h, f.aliceDevice, id, "a.txt", "data")
	key := mintFileKey(t, f.h, f.aliceDevice, id, slug)
	hdf, unlocks := unlockedFileLink(t, f.h, files, key, true)
	if unlocks == nil || unlocks.Name != unlocksCookieSecure || !unlocks.Secure || unlocks.Path != "/" || unlocks.Domain != "" {
		t.Fatalf("unlocks cookie = %+v, want %s Secure Path=/ host-only", unlocks, unlocksCookieSecure)
	}
	if !opens(t, f.h, files, key, "data", hdf, unlocks) {
		t.Fatal("the unlocked file link did not open")
	}
	if opens(t, f.h, files, key, "data", hdf, &http.Cookie{Name: unlocksCookiePlain, Value: unlocks.Value}) {
		t.Fatal("the bare unlocks name was honoured over HTTPS")
	}

	clearURL, clearCookie := signOutAnswer(t, f)
	u, err := url.Parse(clearURL)
	if err != nil || clearCookie == nil {
		t.Fatalf("sign out answered %q, cookie %v", clearURL, clearCookie)
	}
	rec := clearOn(t, f.h, u.Host, u.RequestURI(), clearCookie, unlocks)
	wantUnlocksCleared(t, rec, unlocks)
	if opens(t, f.h, files, key, "data", hdf) {
		t.Fatal("the file link opened after the clear")
	}

	// Without the sign-out's pair the clear leaves the unlocks cookie alone.
	rec = clearOn(t, f.h, files, "/access/clear?t=forged", unlocks)
	if lines := rec.Header().Values("Set-Cookie"); len(lines) != 0 {
		t.Fatalf("an unpaired clear set %q", lines)
	}
}

// wantUnlocksCleared fails unless the answer clears the unlocks cookie with
// the name, path, domain and flags it was set with.
func wantUnlocksCleared(t *testing.T, rec *httptest.ResponseRecorder, set *http.Cookie) {
	t.Helper()
	for _, line := range rec.Header().Values("Set-Cookie") {
		if !strings.HasPrefix(line, set.Name+"=") {
			continue
		}
		c, err := http.ParseSetCookie(line)
		if err != nil {
			t.Fatal(err)
		}
		if c.Value != "" || c.MaxAge >= 0 || c.Path != set.Path || c.Domain != set.Domain ||
			c.Secure != set.Secure || c.HttpOnly != set.HttpOnly || c.SameSite != set.SameSite {
			t.Fatalf("unlocks clear %q, want the attributes of %+v with Max-Age=0", line, set)
		}
		return
	}
	t.Fatalf("no clear of %s in %q", set.Name, rec.Header().Values("Set-Cookie"))
}
