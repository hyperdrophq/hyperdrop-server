package api

import (
	"net/url"
	"strings"
	"testing"
)

func TestBrowserFormFlow(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"secret","password":"hunter2"}`)
	var cr struct{ ID string }
	unmarshal(t, rec, &cr)
	slug := uploadGetSlug(t, h, cr.ID, "a.txt", "data")

	// GET a protected route with no auth → HTML form, 200, no bytes
	form := doReq(t, h, "GET", "/share/"+cr.ID, "", "")
	if form.Code != 200 || !strings.Contains(form.Body.String(), "<form") ||
		!strings.Contains(strings.ToLower(form.Body.String()), "password") {
		t.Fatalf("expected password form, got %d %s", form.Code, form.Body)
	}

	// POST correct password → 303 redirect + Set-Cookie
	body := url.Values{"password": {"hunter2"}, "next": {"/share/" + cr.ID}}.Encode()
	sub := doReqForm(t, h, "POST", "/unlock/"+cr.ID, body)
	if sub.Code != 303 {
		t.Fatalf("submit = %d, want 303", sub.Code)
	}
	cookie := sub.Header().Get("Set-Cookie")
	if !strings.HasPrefix(cookie, "hd_"+cr.ID+"=") {
		t.Fatalf("no access cookie: %q", cookie)
	}

	// Re-request WITH the cookie → 200 + bytes
	authed := doReqWithHeader(t, h, "GET", "/download/"+cr.ID+"/"+slug, "Cookie", strings.SplitN(cookie, ";", 2)[0])
	if authed.Code != 200 || authed.Body.String() != "data" {
		t.Fatalf("with cookie: %d %q", authed.Code, authed.Body)
	}

	// Wrong password → form again, no cookie
	badBody := url.Values{"password": {"nope"}}.Encode()
	bad := doReqForm(t, h, "POST", "/unlock/"+cr.ID, badBody)
	if bad.Header().Get("Set-Cookie") != "" {
		t.Fatal("wrong password set a cookie")
	}
}

func TestPasswordSubmitOpenRedirect(t *testing.T) {
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"secret","password":"hunter2"}`)
	var cr struct{ ID string }
	unmarshal(t, rec, &cr)
	slug := uploadGetSlug(t, h, cr.ID, "a.txt", "data")

	// A protocol-relative "next" must NOT be honored — browsers treat
	// "//evil.com" as an absolute, cross-origin redirect (CWE-601).
	body := url.Values{"password": {"hunter2"}, "next": {"//evil.com"}}.Encode()
	sub := doReqForm(t, h, "POST", "/unlock/"+cr.ID, body)
	if sub.Code != 303 {
		t.Fatalf("submit = %d, want 303", sub.Code)
	}
	if loc := sub.Header().Get("Location"); loc != "/share/"+cr.ID {
		t.Fatalf("open redirect not closed: Location = %q, want /share/%s", loc, cr.ID)
	}

	// A backslash-prefixed "next" must also be rejected — browsers normalize
	// "\" to "/", so "/\evil.com" would become "//evil.com" (CWE-601).
	backslashBody := url.Values{"password": {"hunter2"}, "next": {"/\\evil.com"}}.Encode()
	subBackslash := doReqForm(t, h, "POST", "/unlock/"+cr.ID, backslashBody)
	if subBackslash.Code != 303 {
		t.Fatalf("submit = %d, want 303", subBackslash.Code)
	}
	if loc := subBackslash.Header().Get("Location"); loc != "/share/"+cr.ID {
		t.Fatalf("backslash open redirect not closed: Location = %q, want /share/%s", loc, cr.ID)
	}

	// A normal, local "next" (e.g. a direct-download link) is still honored.
	next := "/download/" + cr.ID + "/" + slug
	body2 := url.Values{"password": {"hunter2"}, "next": {next}}.Encode()
	sub2 := doReqForm(t, h, "POST", "/unlock/"+cr.ID, body2)
	if sub2.Code != 303 {
		t.Fatalf("submit = %d, want 303", sub2.Code)
	}
	if loc := sub2.Header().Get("Location"); loc != next {
		t.Fatalf("valid next not honored: Location = %q, want %q", loc, next)
	}
}
