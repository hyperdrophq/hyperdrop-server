package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// unlockCookies returns the access cookies a viewer holds after entering the
// password for a protected share.
func unlockCookies(t *testing.T, h http.Handler, id, pw string) []*http.Cookie {
	t.Helper()
	r := httptest.NewRequest("GET", "/share/"+id+"?pw="+pw, nil)
	r.Host = "drop.example.com"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("no access cookie after unlock (code %d)", rec.Code)
	}
	return cookies
}

// createProtectedFile makes a password-protected share holding one file and
// returns its id and the file's slug.
func createProtectedFile(t *testing.T, h http.Handler, pw, name, content string) (string, string) {
	t.Helper()
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"secret","password":"`+pw+`"}`)
	if rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var cr struct{ ID string }
	unmarshal(t, rec, &cr)
	return cr.ID, uploadGetSlug(t, h, cr.ID, name, content)
}

// fileReq builds a GET for a share's file on the FILE origin with the given
// fetch metadata and access cookies.
func fileReq(path, dest, mode string, cookies []*http.Cookie) *http.Request {
	r := httptest.NewRequest("GET", path, nil)
	r.Host = "file.drop.example.com"
	if dest != "" {
		r.Header.Set("Sec-Fetch-Dest", dest)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	if mode != "" {
		r.Header.Set("Sec-Fetch-Mode", mode)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

// Every user's uploads are served from ONE origin, file.<domain>. So an
// uploaded .html is same-origin with every other share's payload, and the
// viewer's access cookie rides along on the subresource loads that page can
// make. An <iframe> (or a <script>) is a document context the embedding page
// reads directly, so those request shapes never get a protected file's bytes.
//
// The other half of the answer is the sandbox below, which takes away the
// same-origin privilege that makes any of these readable at all.
func TestUploadedPageCannotReadAnUnlockedShareAsADocumentSubresource(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id, slug := createProtectedFile(t, h, "pw123", "a.txt", "TOP-SECRET-PAYLOAD")
	cookies := unlockCookies(t, h, id, "pw123")

	for _, dest := range []string{"iframe", "frame", "fencedframe", "script", "style", "worker"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, fileReq("/view/"+id+"/"+slug, dest, "no-cors", cookies))
		if strings.Contains(rec.Body.String(), "TOP-SECRET-PAYLOAD") {
			t.Errorf("Sec-Fetch-Dest=%s: same-origin script was handed the protected bytes (code %d)",
				dest, rec.Code)
		}
	}
}

// A fetch()/XHR is not how a person opens a share, and it is the most direct
// read an uploaded page can attempt.
func TestScriptedFetchOnTheFileOriginIsRefused(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id, slug := createProtectedFile(t, h, "pw123", "a.txt", "TOP-SECRET-PAYLOAD")
	cookies := unlockCookies(t, h, id, "pw123")

	for _, mode := range []string{"cors", "no-cors", "same-origin"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, fileReq("/view/"+id+"/"+slug, "empty", mode, cookies))
		if strings.Contains(rec.Body.String(), "TOP-SECRET-PAYLOAD") {
			t.Errorf("mode=%s: fetch() was handed the protected bytes (code %d)", mode, rec.Code)
		}
	}
}

// An uploaded page runs on the file origin, so its script is same-origin with
// every other share's bytes. The sandbox puts it in an OPAQUE origin instead:
// it can still render and run its own script, but it cannot read a response
// from file.<domain> through any channel — not an iframe's document, not a
// canvas, not a credentialed fetch. allow-same-origin would hand that
// privilege straight back and must never appear.
func TestUploadedDocumentTypesAreSandboxed(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"pages"}`)
	var cr struct{ ID string }
	unmarshal(t, rec, &cr)

	for _, name := range []string{"page.html", "doc.xhtml", "draw.svg", "feed.xml"} {
		slug := uploadGetSlug(t, h, cr.ID, name, "<x>hi</x>")
		for _, route := range []string{"/view/", "/download/"} {
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, fileReq(route+cr.ID+"/"+slug, "document", "navigate", nil))
			csp := rr.Header().Get("Content-Security-Policy")
			if !strings.Contains(csp, "sandbox") {
				t.Errorf("%s%s: no sandbox CSP (got %q)", route, name, csp)
			}
			if strings.Contains(csp, "allow-same-origin") {
				t.Errorf("%s%s: sandbox grants allow-same-origin (%q)", route, name, csp)
			}
		}
	}
}

// Sandboxing a plain download or an image would cost the file its own origin
// for no gain — only content a browser can turn into a document can read
// anything.
func TestOrdinaryFilesAreNotSandboxed(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"files"}`)
	var cr struct{ ID string }
	unmarshal(t, rec, &cr)

	for _, name := range []string{"notes.txt", "photo.png", "clip.mp4", "report.pdf"} {
		slug := uploadGetSlug(t, h, cr.ID, name, "bytes")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, fileReq("/view/"+cr.ID+"/"+slug, "document", "navigate", nil))
		if csp := rr.Header().Get("Content-Security-Policy"); csp != "" {
			t.Errorf("%s: unexpected CSP %q", name, csp)
		}
	}
}

// A navigation is how a person actually opens a share — the control for the
// tests above.
func TestNavigationWithAValidCookieStillGetsTheFile(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id, slug := createProtectedFile(t, h, "pw123", "a.txt", "TOP-SECRET-PAYLOAD")
	cookies := unlockCookies(t, h, id, "pw123")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, fileReq("/view/"+id+"/"+slug, "document", "navigate", cookies))
	if !strings.Contains(rec.Body.String(), "TOP-SECRET-PAYLOAD") {
		t.Fatalf("navigation did not get the file: code %d body %.200s", rec.Code, rec.Body)
	}
}

// "Save Link As…", and any <a download>, is a NAVIGATION that carries an
// empty destination — measured in Chrome 141:
//
//	dest="empty" mode="navigate" site="same-origin"
//
// Reading `empty` alone as "this is a script" therefore refused the cookie for
// an ordinary download of a protected file. A fetch()/XHR is never
// mode=navigate, so the pair separates them.
func TestSavingAProtectedLinkToDiskKeepsTheCookie(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id, slug := createProtectedFile(t, h, "pw123", "a.txt", "TOP-SECRET-PAYLOAD")
	cookies := unlockCookies(t, h, id, "pw123")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, fileReq("/download/"+id+"/"+slug, "empty", "navigate", cookies))
	if !strings.Contains(rec.Body.String(), "TOP-SECRET-PAYLOAD") {
		t.Fatalf("download did not get the file: code %d body %.200s", rec.Code, rec.Body)
	}
}

// A client with no Sec-Fetch headers at all (curl, an old browser, the app
// itself) must keep working — the headers are a hint, not an authorisation.
func TestPlainClientWithNoSecFetchHeadersStillGetsTheFile(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id, slug := createProtectedFile(t, h, "pw123", "a.txt", "TOP-SECRET-PAYLOAD")
	cookies := unlockCookies(t, h, id, "pw123")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, fileReq("/view/"+id+"/"+slug, "", "", cookies))
	if !strings.Contains(rec.Body.String(), "TOP-SECRET-PAYLOAD") {
		t.Fatalf("plain client did not get the file: code %d body %.200s", rec.Code, rec.Body)
	}
}

// The listing and waiting pages poll their own share's status with fetch(),
// which is `dest: empty, mode: cors`. That request is on the APP origin, where
// nothing but our own pages is ever served — so refusing it as "scripted" only
// broke the poll. It 401'd, the page reloaded on 401, and a protected share
// with an upload still running reloaded itself every 1.5 s.
func TestStatusPollFromOurOwnPageKeepsTheCookie(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id, _ := createProtectedFile(t, h, "pw123", "a.txt", "TOP-SECRET-PAYLOAD")
	cookies := unlockCookies(t, h, id, "pw123")

	r := httptest.NewRequest("GET", "/share/"+id+"/status", nil)
	r.Host = "drop.example.com"
	r.Header.Set("Sec-Fetch-Dest", "empty")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 200 {
		t.Fatalf("status poll = %d, want 200: %s", rec.Code, rec.Body)
	}
}

// …and without the cookie it still refuses, or the password would be
// bypassable by asking for the JSON instead of the page.
func TestStatusPollWithoutACookieIsStillRefused(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	id, _ := createProtectedFile(t, h, "pw123", "a.txt", "TOP-SECRET-PAYLOAD")

	r := httptest.NewRequest("GET", "/share/"+id+"/status", nil)
	r.Host = "drop.example.com"
	r.Header.Set("Sec-Fetch-Dest", "empty")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 401 {
		t.Fatalf("status poll without a cookie = %d, want 401", rec.Code)
	}
}

// A secure note decrypts in the browser, so the note page has to READ its own
// envelope with fetch(). Once payloads moved to file.<domain> that fetch
// became cross-origin — a 308 to another origin with no CORS headers, i.e. a
// network error — so no note could decrypt at all. The envelope is served
// from the app origin instead, beside the page that reads it.
func TestNoteEnvelopeIsReadableFromTheNotePage(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"n","kind":"note"}`)
	if rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var cr struct{ ID string }
	unmarshal(t, rec, &cr)
	envelope := `{"v":1,"alg":"AES-256-GCM","nonce":"x","ct":"y"}`
	uploadGetSlug(t, h, cr.ID, "note.hdnote", envelope)

	// The page names an app-origin URL…
	page := httptest.NewRequest("GET", "/share/"+cr.ID, nil)
	page.Host = "drop.example.com"
	pr := httptest.NewRecorder()
	h.ServeHTTP(pr, page)
	if !strings.Contains(pr.Body.String(), `"/share/`+cr.ID+`/note"`) {
		t.Fatalf("note page does not fetch its envelope from the app origin: %.400s", pr.Body)
	}

	// …and that URL answers the page's own fetch() with the envelope.
	r := httptest.NewRequest("GET", "/share/"+cr.ID+"/note", nil)
	r.Host = "drop.example.com"
	r.Header.Set("Sec-Fetch-Dest", "empty")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "AES-256-GCM") {
		t.Fatalf("envelope fetch = %d %.200s", rr.Code, rr.Body)
	}
	// It carries attacker-supplied bytes on OUR origin, so it must never be
	// renderable as a document: a forced JSON type, nosniff, and a
	// disposition that makes a navigation download it instead of showing it.
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("envelope Content-Type = %q, want application/json", ct)
	}
	if d := rr.Header().Get("Content-Disposition"); !strings.HasPrefix(d, "attachment") {
		t.Errorf("envelope Content-Disposition = %q, want attachment", d)
	}
}

// A password-protected note keeps its password: the envelope route is the
// bytes, so it is gated exactly like /view.
func TestProtectedNoteEnvelopeNeedsTheCookie(t *testing.T) {
	h, _ := withDomain(t, "drop.example.com")
	rec := doReq(t, h, "POST", "/api/shares", testToken, `{"name":"n","kind":"note","password":"pw123"}`)
	if rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var cr struct{ ID string }
	unmarshal(t, rec, &cr)
	uploadGetSlug(t, h, cr.ID, "note.hdnote", `{"v":1,"alg":"AES-256-GCM"}`)

	r := httptest.NewRequest("GET", "/share/"+cr.ID+"/note", nil)
	r.Host = "drop.example.com"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, r)
	if rr.Code == 200 && strings.Contains(rr.Body.String(), "AES-256-GCM") {
		t.Fatal("protected note envelope served without the password")
	}

	cookies := unlockCookies(t, h, cr.ID, "pw123")
	r2 := httptest.NewRequest("GET", "/share/"+cr.ID+"/note", nil)
	r2.Host = "drop.example.com"
	r2.Header.Set("Sec-Fetch-Dest", "empty")
	r2.Header.Set("Sec-Fetch-Mode", "cors")
	for _, c := range cookies {
		r2.AddCookie(c)
	}
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, r2)
	if rr2.Code != 200 || !strings.Contains(rr2.Body.String(), "AES-256-GCM") {
		t.Fatalf("unlocked note envelope = %d %.200s", rr2.Code, rr2.Body)
	}
}
