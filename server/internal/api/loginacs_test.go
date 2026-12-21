package api

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hyperdrop/server/internal/auditlog"
	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/login/saml"
	"hyperdrop/server/internal/login/samltest"
	"hyperdrop/server/internal/metadb"
)

// The identity provider's answer by HTTP-POST: the ACS checks it for the
// live start its state names and keeps only the checked result under that
// start, and the callback takes the start and the result together, once.

// acsAddr is the address the browser posts to the ACS and follows to the
// callback from in these tests, so the callback lockout's count can be read.
const acsAddr = "198.51.100.40:4000"

// acsGuessKey is acsAddr's key on the callback lockout.
var acsGuessKey = loginGuessPrefix + addrKey("198.51.100.40")

// formPost makes a request a form post from the provider's page.
func formPost(r *http.Request) {
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://idp.example.net")
	r.Header.Set("Sec-Fetch-Dest", "document")
}

// postToACS is the provider's page posting the body as a form to the ACS of
// the login id on f, a navigation from another site from acsAddr.
func postToACS(t *testing.T, f webFixture, id, body string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	edit = append([]func(*http.Request){navigation("cross-site"), formPost, from(acsAddr)}, edit...)
	r := httptest.NewRequest("POST", "/login/"+id+"/acs", strings.NewReader(body))
	r.Host = f.host()
	for _, e := range edit {
		e(r)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, r)
	return rec
}

// acsSends fails unless rec is the ACS's 303 to the callback of the login
// id with state, setting no cookie.
func acsSends(t *testing.T, rec *httptest.ResponseRecorder, id, state string) {
	t.Helper()
	want := "/login/" + id + "/callback?" + url.Values{"state": {state}}.Encode()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
		t.Fatalf("the ACS = %d to %q, want 303 to %q (%s)", rec.Code, rec.Header().Get("Location"), want, rec.Body)
	}
	if v := rec.Header().Values("Set-Cookie"); len(v) != 0 {
		t.Fatalf("the ACS set cookies %v", v)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("the ACS answered Cache-Control %q, want no-store", cc)
	}
}

// acsLands fails unless rec is the ACS's refusal: a 303 to the sign-in page
// with login-expired, setting no cookie.
func acsLands(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	acsLandsWith(t, what, rec, "login-expired")
}

// acsStartsHere fails unless rec is the ACS's answer to a post whose state
// is not one this server mints: a 303 to the sign-in page with start-here,
// setting no cookie.
func acsStartsHere(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	acsLandsWith(t, what, rec, "start-here")
}

// acsLandsWith fails unless rec is a 303 to the sign-in page with the
// outcome code, setting no cookie.
func acsLandsWith(t *testing.T, what string, rec *httptest.ResponseRecorder, code string) {
	t.Helper()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/app/sign-in?login="+code {
		t.Fatalf("%s: the ACS = %d to %q, want 303 to the sign-in page with %s (%s)",
			what, rec.Code, rec.Header().Get("Location"), code, rec.Body)
	}
	if v := rec.Header().Values("Set-Cookie"); len(v) != 0 {
		t.Fatalf("%s: the ACS set cookies %v", what, v)
	}
}

// acsBusy fails unless rec is the ACS's answer to a post the book has no
// room for: a 303 to the sign-in page with the outcome "error", which the
// page words as a try again, setting no cookie.
func acsBusy(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/app/sign-in?login=error" ||
		rec.Header().Get("Retry-After") != "" {
		t.Fatalf("%s: the ACS = %d to %q (Retry-After %q), want 303 to the sign-in page with error (%s)",
			what, rec.Code, rec.Header().Get("Location"), rec.Header().Get("Retry-After"), rec.Body)
	}
	if v := rec.Header().Values("Set-Cookie"); len(v) != 0 {
		t.Fatalf("%s: the ACS set cookies %v", what, v)
	}
}

// toCallback follows the ACS's 303 rec to the callback on f, a navigation
// from the provider's site carrying the sign-in cookie when cookie is set.
func toCallback(t *testing.T, f webFixture, rec *httptest.ResponseRecorder, cookie string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	loc := rec.Header().Get("Location")
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(loc, "/login/") {
		t.Fatalf("the ACS = %d to %q, want 303 to a callback (%s)", rec.Code, loc, rec.Body)
	}
	edit = append([]func(*http.Request){navigation("cross-site"), from(acsAddr)}, edit...)
	if cookie != "" {
		edit = append(edit, withCookie(loginCookie, cookie))
	}
	return f.req(t, "GET", loc, "", "", edit...)
}

// samlStart opens the start of the login id on f as the sign-in page does,
// with edit applied to the request, failing unless it sends the browser to the provider, and answers the
// provider's address and the sign-in cookie.
func samlStart(t *testing.T, f webFixture, id string, keep bool, edit ...func(*http.Request)) (string, string) {
	t.Helper()
	k := "0"
	if keep {
		k = "1"
	}
	edit = append([]func(*http.Request){navigation("same-origin")}, edit...)
	rec := f.req(t, "GET", "/login/"+id+"/start?keep="+k+"&purpose=sign-in", "", "", edit...)
	cookie := loginCookieOf(rec)
	if rec.Code != http.StatusFound || cookie == "" {
		t.Fatalf("start = %d to %q, want 302 to the provider with a sign-in cookie", rec.Code, rec.Header().Get("Location"))
	}
	return rec.Header().Get("Location"), cookie
}

// samlSignInRec runs a whole browser sign-in through the SAML login id on
// f: the start, the person at the fake's page, the form posted to the ACS
// and the callback the ACS sends the browser to with the sign-in cookie,
// whose answer it returns.
func samlSignInRec(t *testing.T, f webFixture, fake *samltest.Fake, id string, keep bool) *httptest.ResponseRecorder {
	t.Helper()
	authURL, cookie := samlStart(t, f, id, keep)
	posted := fake.Answer(t, authURL)
	return toCallback(t, f, postToACS(t, f, id, posted.Encode()), cookie)
}

// samlSignIn is samlSignInRec's answer as the browser reads it.
func samlSignIn(t *testing.T, f webFixture, fake *samltest.Fake, id string, keep bool) *http.Response {
	t.Helper()
	return samlSignInRec(t, f, fake, id, keep).Result()
}

// bookHolds is how many results b keeps and their bytes; a mark is no
// result. It fails the test's process unless b's total is exactly those
// bytes and keptEntryBytes for each entry.
func bookHolds(b *answerBook) (int, int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, bytes := 0, int64(0)
	for _, a := range b.m {
		if a.answer != nil {
			n++
			bytes += a.answer.size()
		}
	}
	if want := bytes + int64(len(b.m))*keptEntryBytes; b.total != want {
		panic(fmt.Sprintf("the book's total is %d bytes, want %d for %d entries", b.total, want, len(b.m)))
	}
	return n, bytes
}

// bookMarks is how many marks b holds.
func bookMarks(b *answerBook) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, a := range b.m {
		if a.answer == nil {
			n++
		}
	}
	return n
}

// keep claims the start of state raw in b and keeps answer under the claim,
// as the ACS does for an answer that passes its check; a nil answer leaves
// the claim as a mark.
func (b *answerBook) keep(raw string, answer *checkedAnswer, by signInAddr, expires, now time.Time) error {
	c, err := b.claim(raw, by, expires, now)
	if err != nil || answer == nil {
		return err
	}
	return b.fill(raw, c, answer, now)
}

// drop forgets whatever b holds for the start of state raw, so the start
// takes a post again.
func (b *answerBook) drop(raw string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.remove(loginStartKey(raw))
}

// sized is a checked result of n bytes.
func sized(n int) *checkedAnswer {
	return &checkedAnswer{idn: companylogin.Identity{Subject: strings.Repeat("s", n)}, result: companylogin.ResultOK}
}

// keptFor answers the result b keeps for the start of state raw, failing
// unless it keeps one.
func keptFor(t *testing.T, b *answerBook, raw string) checkedAnswer {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	a, ok := b.m[loginStartKey(raw)]
	if !ok || a.answer == nil {
		t.Fatalf("the book keeps no result for the start")
	}
	return *a.answer
}

// bookEmpty fails unless f's answer book keeps nothing.
func bookEmpty(t *testing.T, what string, f webFixture) {
	t.Helper()
	if n, total := bookHolds(f.hd.postedAnswers); n != 0 || total != 0 {
		t.Fatalf("%s: the book keeps %d answers of %d bytes, want none", what, n, total)
	}
}

// liveSAML is a SAML login reaching the fake, its details adopted with the
// server's redirect address, on, auto-creating no account, with u-1 bound
// to alice.
func (s samlFixture) liveSAML(t *testing.T) string {
	t.Helper()
	id := s.createKind(t, "saml")
	s.adoptSAML(t, id)
	if _, err := s.f.db.SetProviderEnabled(id, true, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: id, Subject: "u-1", Username: "alice"}, false, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	return id
}

// adoptSAML saves the fake's metadata as the login id's details and adopts
// them straight in the store, with the server's redirect address.
func (s samlFixture) adoptSAML(t *testing.T, id string) {
	t.Helper()
	s.adoptSAMLWith(t, id, nil)
}

// adoptSAMLWith is adoptSAML with extra over the details.
func (s samlFixture) adoptSAMLWith(t *testing.T, id string, extra map[string]any) {
	t.Helper()
	if rec := s.credentials(t, id, jsonBody(t, s.byDocument(extra), true)); rec.Code != http.StatusOK {
		t.Fatalf("details = %d %s", rec.Code, rec.Body)
	}
	redirect, err := s.f.hd.redirectURL(id)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := s.f.db.PendingCredentials(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.f.db.AdoptPendingCredentials(id, metadb.Adoption{Proven: pc, RedirectURL: redirect}, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// landsSignedIn fails unless rec is the callback signing the browser in to the
// web client.
func landsSignedIn(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/app/" || !setsNamedCookie(rec, webCookie) {
		t.Fatalf("%s: callback = %d to %q setting %v, want signed in", what, rec.Code, rec.Header().Get("Location"),
			rec.Header().Values("Set-Cookie"))
	}
}

// guesses is how many guesses acsAddr has spent on the callback lockout.
func guesses(f webFixture) int { return len(failures(f.hd.limits.login, acsGuessKey)) }

func TestASAMLSignIn(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	authURL, cookie := samlStart(t, s.f, id, false)
	posted := s.idp.Answer(t, authURL)
	state := posted.Get("RelayState")
	if state != cookie {
		t.Fatalf("the provider's RelayState %q is not the start's state %q", state, cookie)
	}
	acs := postToACS(t, s.f, id, posted.Encode())
	acsSends(t, acs, id, state)
	kept := keptFor(t, s.f.hd.postedAnswers, state)
	if kept.result != companylogin.ResultOK || kept.idn.Subject != "u-1" || kept.idn.Tenant != s.idp.EntityID() {
		t.Fatalf("the book keeps %+v, want u-1 proved by the provider", kept)
	}
	if k, _ := kindOf("saml"); k.postBinding.resultMax != 1280 {
		t.Fatalf("a SAML result's bound = %d bytes, want 1,280", k.postBinding.resultMax)
	}
	if n, total := bookHolds(s.f.hd.postedAnswers); n != 1 || total != kept.size() || total > 1280 {
		t.Fatalf("the book keeps %d results of %d bytes, want the checked one of %d bytes", n, total, kept.size())
	}
	landsSignedIn(t, "a bound person", toCallback(t, s.f, acs, cookie))
	bookEmpty(t, "after the sign-in", s.f)

	resp := samlSignIn(t, s.f, s.idp, id, true)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/app/" {
		t.Fatalf("a kept sign-in = %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	bookEmpty(t, "after the second sign-in", s.f)
}

func TestTheACSKeepsNothingWithoutALiveStart(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	answer := "PHNhbWxwOlJlc3BvbnNlLz4="
	form := func(state string) string {
		return url.Values{"SAMLResponse": {answer}, "RelayState": {state}}.Encode()
	}
	now := time.Now()
	expired := newLoginState()
	if _, err := s.f.db.CreateLoginStart(metadb.LoginStart{ProviderID: id, Nonce: "n-1", Purpose: purposeSignIn}, expired,
		now.Add(-metadb.LoginStartTTL-time.Minute)); err != nil {
		t.Fatal(err)
	}
	parked := newLoginState()
	if _, err := s.f.db.CreateLoginStart(metadb.LoginStart{ProviderID: id, Nonce: "n-2", Purpose: purposeSignIn}, parked, now); err != nil {
		t.Fatal(err)
	}
	st, err := s.f.db.ConsumeLoginStart(parked, now)
	if err != nil {
		t.Fatal(err)
	}
	st.VerifiedSubject = "u-1"
	if err := s.f.db.ParkLoginStart(st, "choose", now); err != nil {
		t.Fatal(err)
	}
	_, live := samlStart(t, s.f, id, false)
	before := guesses(s.f)
	for _, c := range []struct {
		what, login, body string
	}{
		{"an unknown state", id, form(newLoginState())},
		{"an expired start", id, form(expired)},
		{"a parked start", id, form(parked)},
		{"a live start at another login's ACS", "other-login", form(live)},
		{"a live start at an unknown login's ACS", "", form(live)},
	} {
		login := c.login
		if login == "" {
			login = "0123456789abcdef"
		}
		acsLands(t, c.what, postToACS(t, s.f, login, c.body))
		bookEmpty(t, c.what, s.f)
	}
	if n := guesses(s.f); n != before {
		t.Fatalf("the ACS's refusals counted %d guesses on the callback lockout", n-before)
	}
	if _, err := s.f.db.LiveLoginStart(live, time.Now()); err != nil {
		t.Fatalf("a refused post spent the live start: %v", err)
	}

	// An OpenID Connect login's start: its kind takes no posted answer.
	o := newLoginTestFixture(t)
	oid := o.live(t, "oidc")
	_, ostate := samlStart(t, o.f, oid, false)
	acsLands(t, "an oidc login's start", postToACS(t, o.f, oid, form(ostate)))
	bookEmpty(t, "an oidc login's start", o.f)
	if n := guesses(o.f); n != 0 {
		t.Fatalf("the oidc refusal counted %d guesses", n)
	}
}

// mustRedirect is the redirect address of the login id on f.
func mustRedirect(t *testing.T, f webFixture, id string) string {
	t.Helper()
	redirect, err := f.hd.redirectURL(id)
	if err != nil {
		t.Fatal(err)
	}
	return redirect
}

func TestASecondPostReplacesNothing(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	authURL, cookie := samlStart(t, s.f, id, false)
	posted := s.idp.Answer(t, authURL)
	first := postToACS(t, s.f, id, posted.Encode())
	acsSends(t, first, id, cookie)
	other := url.Values{"SAMLResponse": {"b3RoZXIgYnl0ZXM="}, "RelayState": {cookie}}
	acsLands(t, "a second post", postToACS(t, s.f, id, other.Encode()))
	acsLands(t, "the same post again", postToACS(t, s.f, id, posted.Encode()))
	if n, total := bookHolds(s.f.hd.postedAnswers); n != 1 || total != keptFor(t, s.f.hd.postedAnswers, cookie).size() {
		t.Fatalf("the book keeps %d results of %d bytes, want the first alone", n, total)
	}
	landsSignedIn(t, "the callback after a second post", toCallback(t, s.f, first, cookie))
	bookEmpty(t, "after the sign-in", s.f)
}

func TestATileSignInLandsOnTheSignInPage(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	landsSignedIn(t, "a sign-in", samlSignInRec(t, s.f, s.idp, id, false))
	before := guesses(s.f)

	// A post that names no start the server could have made lands on
	// start-here: no RelayState, an empty one, or one of another shape (a
	// provider's start address, the state of another service).
	tile := s.idp.Unsolicited(t, "")
	tile.Del("RelayState")
	acsStartsHere(t, "the provider's tile with no state", postToACS(t, s.f, id, tile.Encode()))
	tile.Set("RelayState", "")
	acsStartsHere(t, "the provider's tile with an empty state", postToACS(t, s.f, id, tile.Encode()))
	shaped := newLoginState()
	for what, relay := range map[string]string{
		"an address":                    "https://share.example.com/app/",
		"a lower-case state":            strings.ToLower(shaped),
		"a state one character longer":  shaped + "A",
		"a state one character shorter": shaped[1:],
		"a state with padding":          shaped[1:] + "=",
		"a state past 80 bytes":         strings.Repeat(shaped, 4),
	} {
		tile = s.idp.Unsolicited(t, relay)
		acsStartsHere(t, "the provider's tile with "+what, postToACS(t, s.f, id, tile.Encode()))
	}
	bookEmpty(t, "the provider's tiles", s.f)

	// A state of the server's own shape that names no start is one that
	// ran out, or one the server never made: login-expired.
	tile = s.idp.Unsolicited(t, newLoginState())
	acsLands(t, "a well-shaped state naming no start", postToACS(t, s.f, id, tile.Encode()))
	bookEmpty(t, "a well-shaped state naming no start", s.f)
	if n := guesses(s.f); n != before {
		t.Fatalf("a tile counted %d guesses", n-before)
	}
}

func TestALoginStateHasItsShape(t *testing.T) {
	t.Parallel()
	for range 1000 {
		if state := newLoginState(); !loginStateShaped(state) {
			t.Fatalf("a minted state %q is not of the shape", state)
		}
	}
	shaped := newLoginState()
	for _, s := range []string{"", strings.ToLower(shaped), shaped + "A", shaped[1:], shaped[1:] + "0", shaped[1:] + "1",
		shaped[1:] + "8", shaped[1:] + "=", shaped[1:] + "\xc3", shaped[2:] + "é"} {
		if loginStateShaped(s) {
			t.Errorf("%q is of the shape", s)
		}
	}
}

func TestTheFormIsBounded(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	_, state := samlStart(t, s.f, id, false)
	sized := func(n int, state string) string {
		head := "RelayState=" + url.QueryEscape(state) + "&SAMLResponse="
		return head + strings.Repeat("A", n-len(head))
	}
	acsLands(t, "a form of one byte over", postToACS(t, s.f, id, sized(postedFormMax+1, state)))
	bookEmpty(t, "a form of one byte over", s.f)

	var mp bytes.Buffer
	w := multipart.NewWriter(&mp)
	_ = w.WriteField("SAMLResponse", "PHg+")
	_ = w.WriteField("RelayState", state)
	_ = w.Close()
	acsLands(t, "a multipart form", postToACS(t, s.f, id, mp.String(), func(r *http.Request) {
		r.Header.Set("Content-Type", w.FormDataContentType())
	}))
	acsLands(t, "no content type", postToACS(t, s.f, id, "SAMLResponse=PHg%2B&RelayState="+state, func(r *http.Request) {
		r.Header.Del("Content-Type")
	}))
	for what, body := range map[string]string{
		"the answer twice": "SAMLResponse=PHg%2B&SAMLResponse=PHk%2B&RelayState=" + state,
		"the state twice":  "SAMLResponse=PHg%2B&RelayState=" + state + "&RelayState=" + state,
		"no answer":        "RelayState=" + state,
		"an empty answer":  "SAMLResponse=&RelayState=" + state,
		"a broken escape":  "SAMLResponse=PHg%ZZ&RelayState=" + state,
	} {
		acsLands(t, what, postToACS(t, s.f, id, body))
	}
	for what, body := range map[string]string{
		"no state":          "SAMLResponse=PHg%2B",
		"a semicolon state": "SAMLResponse=PHg%2B&RelayState=" + state + ";x",
	} {
		acsStartsHere(t, what, postToACS(t, s.f, id, body))
	}
	bookEmpty(t, "the malformed forms", s.f)

	// A start stored under a state not of the shape the server mints is
	// never looked up: its post lands on start-here and keeps nothing.
	now := time.Now()
	odd := strings.ToLower(newLoginState())
	if _, err := s.f.db.CreateLoginStart(metadb.LoginStart{ProviderID: id, Nonce: "n-odd", Purpose: purposeSignIn}, odd, now); err != nil {
		t.Fatal(err)
	}
	acsStartsHere(t, "a live start's state of another shape", postToACS(t, s.f, id, "SAMLResponse=PHg%2B&RelayState="+odd))
	bookEmpty(t, "a live start's state of another shape", s.f)

	// A form whose other fields do not decode, and a form of exactly
	// postedFormMax bytes, are read and their answers judged: these prove
	// nothing, and leave their start's mark.
	acsLandsWith(t, "fields that do not decode", postToACS(t, s.f, id, "o%ZZ=1&SAMLResponse=PHg%2B&RelayState="+state+"&other=x%ZZ"), "login-mismatch")
	if bookMarks(s.f.hd.postedAnswers) != 1 {
		t.Fatal("a judged answer left no mark of its start")
	}
	s.f.hd.postedAnswers.drop(state)
	acsLandsWith(t, "a form of postedFormMax bytes", postToACS(t, s.f, id, sized(postedFormMax, state)), "login-mismatch")
	s.f.hd.postedAnswers.drop(state)

	rec := postToACS(t, s.f, id, "SAMLResponse=PHg%2B&RelayState="+state, navigation("same-origin"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a same-origin post = %d %s, want 400", rec.Code, rec.Body)
	}
	rec = postToACS(t, s.f, id, "SAMLResponse=PHg%2B&RelayState="+state, func(r *http.Request) { r.Header.Set("Sec-Fetch-Dest", "iframe") })
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a post into a frame = %d %s, want 400", rec.Code, rec.Body)
	}
	bookEmpty(t, "the refused posts", s.f)
}

func TestKeptAnswersAreCapped(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	firstURL, first := samlStart(t, s.f, id, false)
	secondURL, _ := samlStart(t, s.f, id, false)
	acsSends(t, postToACS(t, s.f, id, s.idp.Answer(t, firstURL).Encode()), id, first)
	b := s.f.hd.postedAnswers
	size := keptFor(t, b, first).size()
	b.mu.Lock()
	b.max = 2*(size+keptEntryBytes) - 1
	b.mu.Unlock()
	acsBusy(t, "a post past the cap", postToACS(t, s.f, id, s.idp.Answer(t, secondURL).Encode()))
	if n, total := bookHolds(b); n != 1 || total != size {
		t.Fatalf("the book keeps %d results of %d bytes, want the first alone", n, total)
	}
}

func TestAKeptAnswerGoesWithItsStart(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	landsSignedIn(t, "a sign-in", samlSignInRec(t, s.f, s.idp, id, false))
	bookEmpty(t, "after a sign-in", s.f)

	// A person proved without the required value: the result is kept,
	// and the callback refuses it, leaving neither the start nor its result.
	r := newSAMLFixture(t)
	staff := r.createKind(t, "saml")
	r.adoptSAMLWith(t, staff, map[string]any{"requiredClaim": "groups", "requiredValue": "staff"})
	if _, err := r.f.db.SetProviderEnabled(staff, true, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	r.idp.NextSignIn(samltest.Person{Attributes: map[string][]string{"groups": {"contractors"}}})
	authURL, cookie := samlStart(t, r.f, staff, false)
	acs := postToACS(t, r.f, staff, r.idp.Answer(t, authURL).Encode())
	acsSends(t, acs, staff, cookie)
	if kept := keptFor(t, r.f.hd.postedAnswers, cookie); kept.result != companylogin.ResultOtherTenant {
		t.Fatalf("the book keeps %+v, want a person refused for the required value", kept)
	}
	rec := toCallback(t, r.f, acs, cookie)
	landsOn(t, rec, "/app/sign-in?login=no-access&reason=not-a-member")
	if !clearsCookie(rec, loginCookie) {
		t.Fatalf("a refusal kept the sign-in cookie: %v", rec.Header().Values("Set-Cookie"))
	}
	if n := bookEntries(r.f.hd.postedAnswers); n != 0 {
		t.Fatalf("the callback left %d entries in the book, want none", n)
	}
	if _, err := r.f.db.LiveLoginStart(cookie, time.Now()); err == nil {
		t.Fatal("the refused start is still live")
	}

	// A callback that never comes: the result goes when its start expires,
	// at the next keep.
	authURL, cookie = samlStart(t, s.f, id, false)
	acsSends(t, postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode()), id, cookie)
	later := time.Now().Add(metadb.LoginStartTTL + time.Minute)
	if _, ok, _ := s.f.hd.postedAnswers.take(cookie, later); ok {
		t.Fatal("an answer was taken past its start's expiry")
	}
	authURL, cookie = samlStart(t, s.f, id, false)
	acsSends(t, postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode()), id, cookie)
	if err := s.f.hd.postedAnswers.keep("sweeper", sized(1), signInAddrOf("192.0.2.9"), later.Add(time.Minute), later); err != nil {
		t.Fatal(err)
	}
	if n, total := bookHolds(s.f.hd.postedAnswers); n != 1 || total != 1 {
		t.Fatalf("after the sweep the book keeps %d results of %d bytes, want the sweeper's alone", n, total)
	}
	s.f.hd.postedAnswers.drop("sweeper")
	bookEmpty(t, "after the expiry", s.f)
}

func TestACallbackQueryCannotCarryAnAnswer(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	before := guesses(s.f)

	authURL, cookie := samlStart(t, s.f, id, false)
	s.idp.Answer(t, authURL)
	rec := s.callbackAt(t, id, url.Values{"state": {cookie}, "SAMLResponse": {"PHg+"}}, cookie, from(acsAddr))
	landsOn(t, rec, "/app/sign-in?login=login-expired")

	authURL, cookie = samlStart(t, s.f, id, false)
	posted := s.idp.Answer(t, authURL)
	rec = s.callbackAt(t, id, url.Values{"state": {cookie}, "SAMLResponse": {posted.Get("SAMLResponse")}}, cookie, from(acsAddr))
	landsOn(t, rec, "/app/sign-in?login=login-expired")
	mintsNothing(t, "an answer in the query", rec)
	if n := guesses(s.f); n != before {
		t.Fatalf("an answer in the query counted %d guesses", n-before)
	}

	// With an answer kept, a query carrying another one changes nothing:
	// the kept answer is the one judged.
	authURL, cookie = samlStart(t, s.f, id, false)
	posted = s.idp.Answer(t, authURL)
	acs := postToACS(t, s.f, id, posted.Encode())
	acs.Header().Set("Location", acs.Header().Get("Location")+"&SAMLResponse=PHg%2B")
	landsSignedIn(t, "a kept answer with another in the query", toCallback(t, s.f, acs, cookie))
	bookEmpty(t, "after the sign-in", s.f)
}

func TestTheCallbackStillNeedsTheCookie(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	before := guesses(s.f)
	authURL, cookie := samlStart(t, s.f, id, false)
	acs := postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode())
	acsSends(t, acs, id, cookie)
	rec := toCallback(t, s.f, acs, "")
	landsOn(t, rec, "/app/sign-in?login=login-expired")
	mintsNothing(t, "a callback without the cookie", rec)
	if n := guesses(s.f); n != before {
		t.Fatalf("a callback without the cookie counted %d guesses", n-before)
	}

	_, another := samlStart(t, s.f, id, false)
	rec = toCallback(t, s.f, acs, another)
	landsOn(t, rec, "/app/sign-in?login=login-mismatch")
	mintsNothing(t, "a callback with another start's cookie", rec)
	if n := guesses(s.f); n != before+1 {
		t.Fatalf("a callback with another start's cookie counted %d guesses, want 1", n-before)
	}
}

// pendingSAML saves the fake's metadata, with extra, as the details waiting
// in the pending slot of the SAML login id.
func (s samlFixture) pendingSAML(t *testing.T, id string, extra map[string]any) {
	t.Helper()
	if rec := s.credentials(t, id, jsonBody(t, s.byDocument(extra), true)); rec.Code != http.StatusOK {
		t.Fatalf("details = %d %s", rec.Code, rec.Body)
	}
}

// samlTest runs the administrator's test of the login id through the fake,
// the ACS and the callback, and answers the callback's answer, or the ACS's
// when it refuses the answer.
func (s samlFixture) samlTest(t *testing.T, id string) *httptest.ResponseRecorder {
	t.Helper()
	authURL, cookie := s.beginTest(t, id)
	acs := postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode())
	if !strings.HasPrefix(acs.Header().Get("Location"), "/login/") {
		return acs
	}
	return toCallback(t, s.f, acs, cookie)
}

// samlStillPending fails unless the login id is as before and details
// still wait in its pending slot.
func (s samlFixture) samlStillPending(t *testing.T, what, id string, before metadb.LoginProvider) {
	t.Helper()
	p := s.stored(t, id)
	if !p.HasPending || p.HasCredentials != before.HasCredentials || p.Issuer != before.Issuer ||
		(p.VerifiedAt == nil) != (before.VerifiedAt == nil) || (p.VerifiedAt != nil && !p.VerifiedAt.Equal(*before.VerifiedAt)) {
		t.Fatalf("%s: the login changed: %+v, was %+v", what, p, before)
	}
	bookEmpty(t, what, s.f)
}

func TestASAMLTestSignIn(t *testing.T) {
	t.Parallel()
	t.Run("adopts", func(t *testing.T) {
		t.Parallel()
		s := newSAMLFixture(t)
		id := s.createKind(t, "saml")
		s.pendingSAML(t, id, nil)
		rec := s.samlTest(t, id)
		landsOn(t, rec, "/app/admin/teams/logins?tested="+id)
		mintsNothing(t, "the test", rec)
		p := s.stored(t, id)
		if !p.HasCredentials || p.HasPending || p.VerifiedAt == nil || p.Issuer != s.idp.EntityID() ||
			p.RedirectURL != mustRedirect(t, s.f, id) {
			t.Fatalf("after the test = %+v", p)
		}
		bookEmpty(t, "after the test", s.f)
	})
	t.Run("cancelled", func(t *testing.T) {
		t.Parallel()
		s := newSAMLFixture(t)
		id := s.createKind(t, "saml")
		s.pendingSAML(t, id, nil)
		before := s.stored(t, id)
		s.idp.Tamper("status-denied")
		rec := s.samlTest(t, id)
		landsRefused(t, rec, "cancelled")
		mintsNothing(t, "a cancelled test", rec)
		if v := rec.Header().Values("Set-Cookie"); len(v) != 0 {
			t.Fatalf("the ACS set cookies %v", v)
		}
		s.samlStillPending(t, "a cancelled test", id, before)
	})
	t.Run("a bad proof", func(t *testing.T) {
		t.Parallel()
		s := newSAMLFixture(t)
		id := s.createKind(t, "saml")
		s.pendingSAML(t, id, nil)
		before := s.stored(t, id)
		authURL, cookie := s.beginTest(t, id)
		by, held := s.f.hd.loginStarts.addrOf(cookie, time.Now())
		if !held {
			t.Fatal("the test's start holds no address")
		}
		s.idp.Tamper("signature")
		landsRefused(t, postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode()), "login-mismatch")
		s.samlStillPending(t, "a test with a forged answer", id, before)
		if got := len(failures(s.f.hd.limits.login, loginGuessPrefix+by.addrKey)); got != 1 {
			t.Fatalf("a forged answer counted %d guesses on the start's address, want 1", got)
		}
		if n := guesses(s.f); n != 0 {
			t.Fatalf("a forged answer counted %d guesses on the posting address, want none", n)
		}
	})
	t.Run("not a member", func(t *testing.T) {
		t.Parallel()
		s := newSAMLFixture(t)
		id := s.createKind(t, "saml")
		s.pendingSAML(t, id, map[string]any{"requiredClaim": "groups", "requiredValue": "staff"})
		before := s.stored(t, id)
		s.idp.NextSignIn(samltest.Person{Attributes: map[string][]string{"groups": {"contractors"}}})
		rec := s.samlTest(t, id)
		landsRefused(t, rec, "no-access")
		if !strings.Contains(rec.Header().Get("Location"), "reason=not-a-member") {
			t.Fatalf("a person without the required value lands on %q, want reason not-a-member", rec.Header().Get("Location"))
		}
		s.samlStillPending(t, "a person without the required value", id, before)
	})
	t.Run("identity taken", func(t *testing.T) {
		t.Parallel()
		s := newSAMLFixture(t)
		id := s.liveSAML(t)
		s.pendingSAML(t, id, nil)
		before := s.stored(t, id)
		landsRefused(t, s.samlTest(t, id), "identity-taken")
		s.samlStillPending(t, "a test as another account's person", id, before)
		if _, err := s.f.db.IdentityOf(metadb.DefaultAdminName); err == nil {
			t.Fatal("the admin was bound by a refused test")
		}
	})
	t.Run("another person", func(t *testing.T) {
		t.Parallel()
		s := newSAMLFixture(t)
		id := s.createKind(t, "saml")
		s.adoptSAML(t, id)
		if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: id, Subject: "u-9", Username: metadb.DefaultAdminName}, false, nil, time.Now()); err != nil {
			t.Fatal(err)
		}
		s.pendingSAML(t, id, nil)
		before := s.stored(t, id)
		landsRefused(t, s.samlTest(t, id), "other-person")
		s.samlStillPending(t, "a test as another person", id, before)
		if _, err := s.f.db.IdentityBySubject(id, "u-1"); err == nil {
			t.Fatal("the other person was bound by a refused test")
		}
	})
}

func TestAnAddressChangeOwesNewAddresses(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	old := mustRedirect(t, s.f, id)
	if err := s.f.hd.dom.Adopt(movedHost); err != nil {
		t.Fatal(err)
	}
	moved := s.f
	moved.appHost = movedHost
	base := "https://" + movedHost + "/login/" + id
	rec := moved.req(t, "GET", "/login/"+id+"/start?keep=0&purpose=sign-in", "", "", navigation("same-origin"))
	landsOn(t, rec, "/app/sign-in?login=provider-not-ready")
	view := func() providerOut {
		t.Helper()
		rec := s.admin(t, "GET", providerPath(id, ""), "")
		var p providerOut
		unmarshal(t, rec, &p)
		return p
	}
	if p := view(); p.NeedsRedirect != base+"/callback" || p.VerifiedRedirectURL != old ||
		p.EntityID != base+"/metadata" || p.ACSURL != base+"/acs" {
		t.Fatalf("the login after the move: needsRedirect %q, verified %q, entity id %q, ACS %q",
			p.NeedsRedirect, p.VerifiedRedirectURL, p.EntityID, p.ACSURL)
	}
	meta := moved.req(t, "GET", "/login/"+id+"/metadata", "", "")
	if meta.Code != http.StatusOK || !strings.Contains(meta.Body.String(), `entityID="`+base+`/metadata"`) {
		t.Fatalf("the metadata after the move = %d %s", meta.Code, meta.Body)
	}

	// The administrator's own connect runs through the provider with the
	// new entity id as its audience, and records the new address.
	session := moved.signInAs(t, metadb.DefaultAdminName, testAdminPassword)
	start := moved.req(t, "POST", connectPath(id), session, adminConnect(t, false))
	var out struct {
		URL string `json:"url"`
	}
	if start.Code != http.StatusOK {
		t.Fatalf("connect = %d %s", start.Code, start.Body)
	}
	unmarshal(t, start, &out)
	cookie := loginCookieOf(start)
	s.idp.NextSignIn(samltest.Person{NameID: "u-9"})
	posted := s.idp.Answer(t, out.URL)
	if reqs := s.idp.Requests(); reqs[len(reqs)-1].Issuer != base+"/metadata" {
		t.Fatalf("the connect asked as %q, want the new entity id", reqs[len(reqs)-1].Issuer)
	}
	landsOn(t, toCallback(t, moved, postToACS(t, moved, id, posted.Encode()), cookie), "/app/account?connected="+id)
	if got := s.f.hd.logins.provedRedirect(id); got != base+"/callback" {
		t.Fatalf("the proved address = %q, want %q", got, base+"/callback")
	}
	if rec := s.admin(t, "PATCH", providerPath(id, ""), `{"redirectDone":true,`+stepUpOnly(t)+`}`); rec.Code != http.StatusOK {
		t.Fatalf("done = %d %s", rec.Code, rec.Body)
	}
	if p := view(); p.NeedsRedirect != "" || p.VerifiedRedirectURL != base+"/callback" {
		t.Fatalf("after done: needsRedirect %q, verified %q", p.NeedsRedirect, p.VerifiedRedirectURL)
	}
}

func TestSPMetadataRoute(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.createKind(t, "saml")
	base := "https://" + webAppHost + "/login/" + id
	rec := s.f.req(t, "GET", "/login/"+id+"/metadata", "", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/samlmetadata+xml" ||
		rec.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("metadata = %d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	if want := string(saml.SPMetadata(base+"/metadata", base+"/acs")); rec.Body.String() != want {
		t.Fatalf("metadata = %s, want %s", rec.Body, want)
	}
	for _, want := range []string{`entityID="` + base + `/metadata"`, `Location="` + base + `/acs"`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("the metadata does not name %s: %s", want, rec.Body)
		}
	}
	if rec := s.f.req(t, "GET", "/login/0123456789abcdef/metadata", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("an unknown login's metadata = %d, want 404", rec.Code)
	}
	files := s.f.req(t, "GET", "/login/"+id+"/metadata", "", "", func(r *http.Request) { r.Host = "files." + webAppHost })
	if files.Code != http.StatusPermanentRedirect || files.Header().Get("Location") != base+"/metadata" {
		t.Fatalf("the metadata on the files origin = %d to %q, want 308 to the app origin", files.Code, files.Header().Get("Location"))
	}
	if acs := postToACS(t, s.f, id, "SAMLResponse=PHg%2B&RelayState=x", func(r *http.Request) { r.Host = "files." + webAppHost }); acs.Code != http.StatusNotFound {
		t.Fatalf("a post to the ACS on the files origin = %d, want 404", acs.Code)
	}

	s.drop(t, id)
	oid := s.createKind(t, "oidc")
	if rec := s.f.req(t, "GET", "/login/"+oid+"/metadata", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("an oidc login's metadata = %d, want 404", rec.Code)
	}

	// A server serving no domain has no address to name.
	bare := newWebFixture(t, false)
	p, err := bare.db.CreateLoginProvider("saml", 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if rec := bare.req(t, "GET", "/login/"+p.ID+"/metadata", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("metadata on a server without a domain = %d, want 404", rec.Code)
	}
}

// noAddress is a provider that composes no request.
type noAddress struct{}

func (noAddress) Begin(companylogin.Start) string { return "" }
func (noAddress) Finish(context.Context, companylogin.Start, url.Values) (companylogin.Identity, companylogin.Result) {
	return companylogin.Identity{}, companylogin.ResultBadProof
}

// A provider that answers no address for a start leaves no start behind and
// is the provider-not-ready refusal.
func TestAStartWithNoAddressIsNotReady(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	p := s.stored(t, id)
	r := httptest.NewRequest("GET", "/login/"+id+"/start", nil)
	now := time.Now()
	state, err := s.f.hd.holdLoginStart(r, p, now)
	if err != nil {
		t.Fatal(err)
	}
	authURL, err := s.f.hd.beginLogin(r, noAddress{}, p, metadb.LoginStart{Purpose: purposeSignIn}, state, now)
	if authURL != "" || err == nil || refusalOf(err).code != "provider-not-ready" {
		t.Fatalf("begin = %q, %v; want no address and provider-not-ready", authURL, err)
	}
	if n := loginStartRows(t, s.f.dir); n != 0 {
		t.Fatalf("%d starts stored, want none", n)
	}
	s.f.hd.loginStarts.mu.Lock()
	held := len(s.f.hd.loginStarts.m)
	s.f.hd.loginStarts.mu.Unlock()
	if held != 0 {
		t.Fatalf("%d holds left, want none", held)
	}
}

// Each kept result is charged to the address that made its start, never to
// the one that posts it: one address's starts keep at most its share, while
// another address's result is still kept and signs in.
func TestAnAddressKeepsNoMoreThanItsShare(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	a, b := "198.51.100.61:4000", "198.51.100.62:4000"
	var urls, states []string
	for range 5 {
		authURL, state := samlStart(t, s.f, id, false, from(a))
		urls, states = append(urls, authURL), append(states, state)
	}
	acsSends(t, postToACS(t, s.f, id, s.idp.Answer(t, urls[0]).Encode(), from(b)), id, states[0])
	size := keptFor(t, s.f.hd.postedAnswers, states[0]).size()
	book := s.f.hd.postedAnswers
	book.mu.Lock()
	e := size + keptEntryBytes
	book.shares = answerShares{perAddress: 4 * e, perNetwork: 8 * e, perWideNetwork: 16 * e}
	book.mu.Unlock()
	for i := 1; i < 4; i++ {
		acsSends(t, postToACS(t, s.f, id, s.idp.Answer(t, urls[i]).Encode(), from(b)), id, states[i])
	}
	acsBusy(t, "a post past the address's share", postToACS(t, s.f, id, s.idp.Answer(t, urls[4]).Encode(), from(b)))
	if n, total := bookHolds(book); n != 4 || total != 4*size {
		t.Fatalf("the book keeps %d results of %d bytes, want the address's four", n, total)
	}

	// b's own sign-in, its form posted from a's address, is kept and signs in.
	authURL, cookie := samlStart(t, s.f, id, false, from(b))
	posted := s.idp.Answer(t, authURL)
	acs := postToACS(t, s.f, id, posted.Encode(), from(a))
	acsSends(t, acs, id, cookie)
	landsSignedIn(t, "another address's sign-in", toCallback(t, s.f, acs, cookie))

	// A share freed is a share to spend again, by a start that took no post.
	authURL, state := samlStart(t, s.f, id, false, from(a))
	book.drop(states[0])
	acsSends(t, postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode(), from(b)), id, state)
}

// A start whose row names another login than the route's keeps nothing.
func TestTheACSKeepsNothingForAnotherLoginsStart(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	_, state := samlStart(t, s.f, id, false)
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(s.f.dir, metadb.FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if res, err := raw.Exec(`UPDATE login_starts SET provider_id = 'another-login'`); err != nil {
		t.Fatal(err)
	} else if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("%d start rows moved, want 1", n)
	}
	if st, err := s.f.db.LiveLoginStart(state, time.Now()); err != nil || st.ProviderID != "another-login" {
		t.Fatalf("the moved start = %+v, %v", st, err)
	}
	acsLands(t, "another login's start", postToACS(t, s.f, id, url.Values{"SAMLResponse": {"PHg+"}, "RelayState": {state}}.Encode()))
	bookEmpty(t, "another login's start", s.f)
}

// The book charges a result to every key of its start's address: an IPv4
// address its share, an IPv6 /64 its own, its /48 and its /32 theirs; and
// what is charged goes back exactly when the bytes do, on take, drop and
// sweep.
func TestTheBookChargesTheStartsAddress(t *testing.T) {
	t.Parallel()
	// Each share has room for the results named and keptEntryBytes for each
	// entry.
	e := int64(keptEntryBytes)
	b := newAnswerBook(1<<20, answerShares{perAddress: 100 + 2*e, perNetwork: 200 + 3*e, perWideNetwork: 400 + 5*e})
	now := time.Now()
	until := now.Add(time.Minute)
	keep := func(raw, ip string, n int) error {
		t.Helper()
		return b.keep(raw, sized(n), signInAddrOf(ip), until, now)
	}
	ok := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	full := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, errAnswersFull) {
			t.Fatalf("%s: %v, want errAnswersFull", what, err)
		}
	}
	ok("an IPv4 address's first", keep("v4-1", "198.51.100.1", 60))
	ok("an IPv4 address's share in full", keep("v4-2", "198.51.100.1", 40))
	full("an IPv4 address past its share", keep("v4-3", "198.51.100.1", 1))
	ok("another IPv4 address", keep("v4-4", "198.51.100.2", 100))

	ok("a /64", keep("a1", "2001:db8:1:1::1", 100))
	full("the same /64 past its share", keep("a1-more", "2001:db8:1:1::2", 1))
	ok("a second /64 of the /48", keep("a2", "2001:db8:1:2::1", 100))
	full("a third /64 past the /48's share", keep("a3", "2001:db8:1:3::1", 1))
	ok("a second /48 of the /32", keep("b1", "2001:db8:2:1::1", 100))
	ok("the second /48 in full", keep("b2", "2001:db8:2:2::1", 100))
	full("a third /48 past the /32's share", keep("c1", "2001:db8:3:1::1", 1))
	ok("another /32", keep("d1", "2001:db9::1", 100))
	if n, total := bookHolds(b); n != 8 || total != 700 {
		t.Fatalf("the book keeps %d answers of %d bytes, want 8 of 700", n, total)
	}

	if _, got, release := b.take("a1", now); !got || !release {
		t.Fatalf("take a1 = %v, release %v; want its result and its place freed", got, release)
	}
	ok("the /64 once its answer is taken", keep("a1-again", "2001:db8:1:1::3", 100))
	b.drop("v4-1")
	ok("the IPv4 address once its answer is dropped", keep("v4-5", "198.51.100.1", 60))

	// The sweep at a later keep takes every expired answer and its charges.
	later := until.Add(time.Second)
	ok("the sweeper", b.keep("sweeper", sized(1), signInAddrOf("2001:db8:1:1::9"), later.Add(time.Minute), later))
	b.drop("sweeper")
	b.mu.Lock()
	charged, n, total := len(b.charged), len(b.m), b.total
	b.mu.Unlock()
	if charged != 0 || n != 0 || total != 0 {
		t.Fatalf("after the sweep: %d keys charged, %d answers, %d bytes; want none", charged, n, total)
	}
}

// A start the server holds no address for (it made the start before a
// restart) is charged to one shared key, and its sign-in goes through.
func TestAStartFromBeforeARestartIsChargedApart(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	authURL, cookie := samlStart(t, s.f, id, false)
	s.f.hd.loginStarts.mu.Lock()
	s.f.hd.loginStarts.m = nil
	s.f.hd.loginStarts.mu.Unlock()
	posted := s.idp.Answer(t, authURL)
	acs := postToACS(t, s.f, id, posted.Encode())
	acsSends(t, acs, id, cookie)
	b := s.f.hd.postedAnswers
	b.mu.Lock()
	got := b.charged["addr|"+unheldStart.addrKey]
	b.mu.Unlock()
	if want := keptFor(t, b, cookie).size() + keptEntryBytes; got != want {
		t.Fatalf("the unheld start's result charged %d bytes to the shared key, want %d", got, want)
	}
	landsSignedIn(t, "a start from before a restart", toCallback(t, s.f, acs, cookie))
	bookEmpty(t, "after the sign-in", s.f)
}

// A result is kept for the hand-over to the callback, answerKept, and then
// leaves its bytes to its address's share; a mark of it stays until its start
// expires, so a second post for that start keeps nothing. The accounting
// is exact once the marks go.
func TestAnAnswerIsKeptForTheHandOver(t *testing.T) {
	t.Parallel()
	e := int64(keptEntryBytes)
	b := newAnswerBook(1<<20, answerShares{perAddress: 100 + 2*e, perNetwork: 200 + 4*e, perWideNetwork: 400 + 8*e})
	now := time.Now()
	expires := now.Add(metadb.LoginStartTTL)
	by := signInAddrOf("198.51.100.7")
	if err := b.keep("a", sized(100), by, expires, now); err != nil {
		t.Fatal(err)
	}
	if err := b.keep("b", sized(1), by, expires, now); !errors.Is(err, errAnswersFull) {
		t.Fatalf("a second answer past the share = %v, want errAnswersFull", err)
	}
	if err := b.keep("d", sized(10), signInAddrOf("198.51.100.6"), expires, now); err != nil {
		t.Fatal(err)
	}
	if _, ok, release := b.take("d", now.Add(answerKept)); ok || !release {
		t.Fatalf("a take answerKept after the post = %v, release %v; want no result and the place freed", ok, release)
	}
	if n := bookEntries(b); n != 1 {
		t.Fatalf("the book holds %d entries after the take, want a's alone", n)
	}

	// The sweep at a later keep: a's bytes go back to the address's share,
	// a's mark stays.
	later := now.Add(answerKept + time.Second)
	if err := b.keep("b", sized(100), by, expires, later); err != nil {
		t.Fatalf("the address's answer after the hand-over: %v", err)
	}
	if n, total := bookHolds(b); n != 1 || total != 100 || bookMarks(b) != 1 {
		t.Fatalf("after the sweep: %d answers of %d bytes and %d marks, want b's alone and a's mark", n, total, bookMarks(b))
	}
	if err := b.keep("a", sized(5), signInAddrOf("198.51.100.8"), expires, later); !errors.Is(err, errAnswerKept) {
		t.Fatalf("a second post after the sweep = %v, want errAnswerKept", err)
	}
	b.mu.Lock()
	other := b.charged["addr|"+signInAddrOf("198.51.100.8").addrKey]
	b.mu.Unlock()
	if n, total := bookHolds(b); n != 1 || total != 100 || other != 0 {
		t.Fatalf("a second post kept something: %d answers of %d bytes, %d charged", n, total, other)
	}
	if _, ok, release := b.take("a", later); ok || !release {
		t.Fatalf("the take of a result past its time = %v, release %v; want no result and the place freed", ok, release)
	}

	// A start that expires within answerKept keeps its answer until then.
	short := now.Add(10 * time.Second)
	if err := b.keep("c", sized(50), signInAddrOf("198.51.100.9"), short, now); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := b.take("c", short); ok {
		t.Fatal("an answer was taken at its start's expiry")
	}

	// Past the starts' expiry every mark goes, and nothing stays charged.
	gone := expires.Add(time.Second)
	if err := b.keep("sweeper", sized(1), signInAddrOf("192.0.2.9"), gone.Add(time.Minute), gone); err != nil {
		t.Fatal(err)
	}
	b.drop("sweeper")
	b.mu.Lock()
	charged, n, total := len(b.charged), len(b.m), b.total
	b.mu.Unlock()
	if charged != 0 || n != 0 || total != 0 {
		t.Fatalf("after the starts expired: %d keys charged, %d entries, %d bytes; want none", charged, n, total)
	}
}

// A full book stops another address's result only for the hand-over:
// sixteen addresses filling it with four results of 256 KiB each (far
// past a SAML result's bound, to fill it) leave a seventeenth address's result
// kept once more than answerKept has passed.
func TestAFullBookEmptiesAfterTheHandOver(t *testing.T) {
	t.Parallel()
	b := newAnswerBook(postedAnswersMax, postedAnswerShares)
	now := time.Now()
	expires := now.Add(metadb.LoginStartTTL)
	answer := sized(postedFormMax - 61 - keptEntryBytes)
	for i := range 16 {
		for j := range 4 {
			if err := b.keep(fmt.Sprintf("s-%d-%d", i, j), answer, signInAddrOf(fmt.Sprintf("203.0.113.%d", i+1)), expires, now); err != nil {
				t.Fatalf("address %d, answer %d: %v", i, j, err)
			}
		}
	}
	seventeenth := signInAddrOf("203.0.113.99")
	if err := b.keep("t-1", sized(6000), seventeenth, expires, now.Add(answerKept-time.Second)); !errors.Is(err, errAnswersFull) {
		t.Fatalf("an answer while the book is full = %v, want errAnswersFull", err)
	}
	if err := b.keep("t-2", sized(6000), seventeenth, expires, now.Add(answerKept+time.Second)); err != nil {
		t.Fatalf("an answer after the hand-over: %v", err)
	}
	if n, total := bookHolds(b); n != 1 || total != 6000 || bookMarks(b) != 64 {
		t.Fatalf("the book keeps %d answers of %d bytes and %d marks, want the seventeenth's and 64 marks", n, total, bookMarks(b))
	}
}

// A person whose browser reaches the callback after answerKept lands on
// login-expired, the book holds nothing of the start, and a second post
// keeps nothing.
func TestACallbackAfterTheHandOverIsExpired(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	authURL, cookie := samlStart(t, s.f, id, false)
	posted := s.idp.Answer(t, authURL)
	acs := postToACS(t, s.f, id, posted.Encode())
	acsSends(t, acs, id, cookie)
	b := s.f.hd.postedAnswers
	b.mu.Lock()
	a := b.m[loginStartKey(cookie)]
	a.until = time.Now().Add(-time.Second)
	b.m[loginStartKey(cookie)] = a
	b.mu.Unlock()
	rec := toCallback(t, s.f, acs, cookie)
	landsOn(t, rec, "/app/sign-in?login=login-expired")
	mintsNothing(t, "a callback after the hand-over", rec)
	if n := bookEntries(b); n != 0 {
		t.Fatalf("the callback left %d entries in the book, want none", n)
	}
	acsLands(t, "a second post after the callback", postToACS(t, s.f, id, posted.Encode()))
	if n := bookEntries(b); n != 0 {
		t.Fatalf("a post after the callback left %d entries in the book, want none", n)
	}
}

// A result the ACS checked against the login's details in use is taken by
// the callback only while those details are still in use: details adopted
// between the post and the callback refuse it, as login-expired on the
// start's page, counting no guess and keeping nothing.
func TestAResultCheckedUnderOtherDetailsIsRefused(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	authURL, cookie := samlStart(t, s.f, id, false)
	posted := s.idp.Answer(t, authURL)
	acs := postToACS(t, s.f, id, posted.Encode())
	acsSends(t, acs, id, cookie)
	before, err := s.f.db.LoginProvider(id)
	if err != nil {
		t.Fatal(err)
	}
	for {
		s.adoptSAML(t, id)
		after, err := s.f.db.LoginProvider(id)
		if err != nil {
			t.Fatal(err)
		}
		if !after.VerifiedAt.Equal(*before.VerifiedAt) {
			break
		}
	}
	rec := toCallback(t, s.f, acs, cookie)
	landsOn(t, rec, "/app/sign-in?login=login-expired")
	mintsNothing(t, "a result checked under other details", rec)
	if n := guesses(s.f); n != 0 {
		t.Fatalf("the refused result counted %d guesses, want none", n)
	}
	if n := bookEntries(s.f.hd.postedAnswers); n != 0 {
		t.Fatalf("the callback left %d entries in the book, want none", n)
	}
	landsSignedIn(t, "a sign-in under the details now in use", samlSignInRec(t, s.f, s.idp, id, false))
}

// countingBody counts the reads of a request body.
type countingBody struct {
	r     io.Reader
	reads *atomic.Int64
}

func (c countingBody) Read(p []byte) (int, error) {
	c.reads.Add(1)
	return c.r.Read(p)
}

// A post to the ACS of an id that names no login, or a login whose kind
// takes no posted answer, is answered without its body being read.
func TestTheACSReadsNoBodyForNoLogin(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	oid := s.adopted(t, "oidc")
	for what, id := range map[string]string{"an unknown login": "0123456789abcdef", "an oidc login": oid} {
		reads := &atomic.Int64{}
		body := url.Values{"SAMLResponse": {"PHg+"}, "RelayState": {"x"}}.Encode()
		acsLands(t, what, postToACS(t, s.f, id, "", func(r *http.Request) {
			r.Body = io.NopCloser(countingBody{strings.NewReader(body), reads})
		}))
		if n := reads.Load(); n != 0 {
			t.Fatalf("%s: the body was read %d times", what, n)
		}
	}
}

// samlAddr is the i-th address a test's browser comes from, apart from
// acsAddr and from every other test address.
func samlAddr(i int) string { return fmt.Sprintf("203.0.113.%d:4000", 100+i) }

// samlGuesses is how many guesses the address addr (host:port) has spent on
// the callback lockout of f.
func samlGuesses(f webFixture, addr string) int {
	host, _, _ := strings.Cut(addr, ":")
	return len(failures(f.hd.limits.login, loginGuessPrefix+addrKey(host)))
}

// A forged answer is refused at the ACS as the callback would have refused
// it: on the sign-in page with login-mismatch, keeping nothing, setting no
// cookie and counting one guess on the posting address. Its start takes no
// other post, and the callback that follows lands login-expired.
func TestAForgedAnswerKeepsNothing(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	for i, c := range []struct{ what, sign, tamper string }{
		{"a broken signature", "assertion", "signature"},
		{"an unsigned answer", "none", ""},
		{"another key's signature", "both", "otherkey"},
	} {
		addr := from(samlAddr(i))
		s.idp.Sign(c.sign)
		s.idp.Tamper(c.tamper)
		authURL, cookie := samlStart(t, s.f, id, false, addr)
		acsLandsWith(t, c.what, postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode(), addr), "login-mismatch")
		bookEmpty(t, c.what, s.f)
		s.idp.Sign("assertion")
		acsLands(t, c.what+", then a good answer", postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode(), addr))
		bookEmpty(t, c.what+", then a good answer", s.f)
		rec := s.callbackAt(t, id, url.Values{"state": {cookie}}, cookie, addr)
		landsOn(t, rec, "/app/sign-in?login=login-expired")
		mintsNothing(t, c.what, rec)
		if n := samlGuesses(s.f, samlAddr(i)); n != 1 {
			t.Fatalf("%s: counted %d guesses, want 1", c.what, n)
		}
	}
	landsSignedIn(t, "a good sign-in after the forged ones", samlSignInRec(t, s.f, s.idp, id, false))
}

// Sixteen addresses posting forged answers of 256 KiB to four starts each
// leave the book's bytes as they were, and a seventeenth address signs in.
func TestForgedAnswersLeaveTheBookEmpty(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	for i := range 16 {
		addr := from(samlAddr(i))
		for range 4 {
			authURL, cookie := samlStart(t, s.f, id, false, addr)
			s.idp.Tamper("signature")
			posted := s.idp.Answer(t, authURL)
			// Spaces in the answer are dropped before it is decoded, so the
			// forged answer is judged as signed and fills the whole form.
			head := url.Values{"RelayState": {cookie}, "SAMLResponse": {posted.Get("SAMLResponse")}}.Encode()
			posted.Set("SAMLResponse", posted.Get("SAMLResponse")+strings.Repeat(" ", postedFormMax-len(head)))
			body := posted.Encode()
			if len(body) != postedFormMax {
				t.Fatalf("the forged form is %d bytes, want %d", len(body), postedFormMax)
			}
			acsLandsWith(t, "a forged answer of 256 KiB", postToACS(t, s.f, id, body, addr), "login-mismatch")
		}
	}
	if n, total := bookHolds(s.f.hd.postedAnswers); n != 0 || total != 0 {
		t.Fatalf("the forged answers left %d answers of %d bytes kept, want none", n, total)
	}
	authURL, cookie := samlStart(t, s.f, id, false, from(samlAddr(16)))
	acs := postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode(), from(samlAddr(16)))
	acsSends(t, acs, id, cookie)
	landsSignedIn(t, "a seventeenth address's sign-in", toCallback(t, s.f, acs, cookie, from(samlAddr(16))))
}

// Every published signature-wrapping shape, in the signing mode it wraps,
// and every answer a good signature binds to another party, request or
// place, under each of the three signing modes, is refused at the ACS: it
// keeps nothing and its start signs nobody in.
func TestTheACSRefusesWrappedAndTamperedAnswers(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: id, Subject: samltest.EvilNameID, Username: metadb.DefaultAdminName},
		false, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	i := 0
	refused := func(what string, answer func(authURL string) url.Values) {
		t.Helper()
		addr := from(samlAddr(i))
		i++
		authURL, cookie := samlStart(t, s.f, id, false, addr)
		acsLandsWith(t, what, postToACS(t, s.f, id, answer(authURL).Encode(), addr), "login-mismatch")
		bookEmpty(t, what, s.f)
		rec := s.callbackAt(t, id, url.Values{"state": {cookie}}, cookie, addr)
		landsOn(t, rec, "/app/sign-in?login=login-expired")
		mintsNothing(t, what, rec)
	}
	for _, shape := range []string{"XSW1", "XSW2", "XSW3", "XSW4", "XSW5", "XSW6", "XSW7", "XSW8"} {
		mode := "assertion"
		if shape == "XSW1" || shape == "XSW2" {
			mode = "response"
		}
		s.idp.Sign(mode)
		refused(shape, func(authURL string) url.Values { return s.idp.Wrap(t, s.idp.Answer(t, authURL), shape) })
	}
	for _, mode := range []string{"assertion", "response", "both"} {
		for _, tamper := range []string{"signature", "otherkey", "issuer", "audience", "no-audience", "recipient",
			"destination", "inresponseto", "no-inresponseto", "expired", "notbefore", "two-assertions", "encrypted"} {
			s.idp.Sign(mode)
			s.idp.Tamper(tamper)
			refused(mode+"/"+tamper, func(authURL string) url.Values { return s.idp.Answer(t, authURL) })
		}
	}
	for j := range i {
		if n := samlGuesses(s.f, samlAddr(j)); n != 1 {
			t.Fatalf("the refused answer from %s counted %d guesses, want 1", samlAddr(j), n)
		}
	}
}

// A provider's refusal of the start is the cancel the callback would have
// landed: on the sign-in page with cancelled, keeping nothing.
func TestTheProvidersRefusalLandsCancelledAtTheACS(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	authURL, cookie := samlStart(t, s.f, id, false)
	s.idp.Tamper("status-denied")
	acsLandsWith(t, "the provider's refusal", postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode()), "cancelled")
	bookEmpty(t, "the provider's refusal", s.f)
	if n := guesses(s.f); n != 0 {
		t.Fatalf("the provider's refusal counted %d guesses", n)
	}
	landsOn(t, s.callbackAt(t, id, url.Values{"state": {cookie}}, cookie, from(acsAddr)), "/app/sign-in?login=login-expired")
}

// Nothing a refused answer names reaches the server's log or the audit
// log: the ACS writes no entry, and logs nothing of the answer.
func TestARefusedAnswerReachesNoLog(t *testing.T) {
	buf := captureLog(t)
	s := newSAMLFixture(t)
	auditOn(t, s.f.hd)
	audit := auditFixture{log: s.f.hd.auditLog}
	id := s.liveSAML(t)
	before := len(audit.entries(t))
	const marker = "forged-marker"
	s.idp.NextSignIn(samltest.Person{NameID: marker + "-subject",
		Attributes: map[string][]string{"email": {marker + "@evil.example"}, "displayName": {marker + " name"}}})
	for i, c := range []struct{ sign, tamper, want string }{
		{"assertion", "signature", "login-mismatch"},
		{"none", "", "login-mismatch"},
		{"assertion", "audience", "login-mismatch"},
		{"assertion", "status-denied", "cancelled"},
	} {
		addr := from(samlAddr(i))
		s.idp.Sign(c.sign)
		s.idp.Tamper(c.tamper)
		authURL, _ := samlStart(t, s.f, id, false, addr)
		acsLandsWith(t, c.sign+"/"+c.tamper, postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode(), addr), c.want)
	}
	if strings.Contains(buf.String(), marker) {
		t.Fatalf("the log names what a refused answer said:\n%s", buf)
	}
	if got := audit.entries(t); len(got) != before {
		t.Fatalf("the refused answers wrote %d audit entries: %+v", len(got)-before, got[before:])
	}
}

// The checks one address can force are bounded. Each forged proof counts a
// guess on the posting address's callback lockout, which blocks it after
// pwFailLimit, before any further check; and a start whose answer the ACS
// refused keeps its place on its address's caps through its callback, so a
// loop of start, refused post and callback ends at loginStartsPerAddress
// starts within metadb.LoginStartTTL, whatever the refusal. One failed
// sign-in leaves its address free to sign in at once.
func TestTheChecksAnAddressForcesAreBounded(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	var checks atomic.Int64
	s.f.hd.answerCheckHook = func() { checks.Add(1) }
	loop := func(addr, tamper, want string) {
		t.Helper()
		for i := range loginStartsPerAddress {
			authURL, cookie := samlStart(t, s.f, id, false, from(addr))
			s.idp.Tamper(tamper)
			acsLandsWith(t, fmt.Sprintf("%s's post %d", addr, i), postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode(), from(addr)), want)
			landsOn(t, s.callbackAt(t, id, url.Values{"state": {cookie}}, cookie, from(addr)), "/app/sign-in?login=login-expired")
		}
		rec := s.f.req(t, "GET", "/login/"+id+"/start?keep=0&purpose=sign-in", "", "", navigation("same-origin"), from(addr))
		landsOn(t, rec, "/app/sign-in?login=locked-out")
	}

	// One failed sign-in: one guess, and the address signs in at once.
	once := "198.51.100.90:4000"
	authURL, _ := samlStart(t, s.f, id, false, from(once))
	s.idp.Tamper("signature")
	acsLandsWith(t, "one forged post", postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode(), from(once)), "login-mismatch")
	authURL, cookie := samlStart(t, s.f, id, false, from(once))
	acs := postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode(), from(once))
	acsSends(t, acs, id, cookie)
	landsSignedIn(t, "a sign-in after one forged post", toCallback(t, s.f, acs, cookie, from(once)))
	if n := samlGuesses(s.f, once); n != 1 {
		t.Fatalf("one forged post counted %d guesses, want 1", n)
	}

	// Forged proofs: pwFailLimit checks, then the posting address is
	// blocked before its body is read, and its start cap is spent.
	forger := "198.51.100.91:4000"
	checks.Store(0)
	loop(forger, "signature", "login-mismatch")
	if n := checks.Load(); n != loginStartsPerAddress {
		t.Fatalf("the forger forced %d checks, want %d", n, loginStartsPerAddress)
	}
	if n := samlGuesses(s.f, forger); n != pwFailLimit {
		t.Fatalf("the forger spent %d guesses, want %d", n, pwFailLimit)
	}
	other := "198.51.100.92:4000"
	authURL, cookie = samlStart(t, s.f, id, false, from(other))
	acsLands(t, "a blocked address's post", postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode(), from(forger)))
	if n := checks.Load(); n != loginStartsPerAddress {
		t.Fatalf("a blocked address's post was checked: %d checks", n)
	}
	acs = postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode(), from(other))
	acsSends(t, acs, id, cookie)
	landsSignedIn(t, "the start a blocked address posted to", toCallback(t, s.f, acs, cookie, from(other)))

	// The provider's refusals count no guess, and the start cap still ends
	// the loop.
	canceller := "198.51.100.93:4000"
	checks.Store(0)
	loop(canceller, "status-denied", "cancelled")
	if n := checks.Load(); n != loginStartsPerAddress {
		t.Fatalf("the canceller forced %d checks, want %d", n, loginStartsPerAddress)
	}
	if n := samlGuesses(s.f, canceller); n != 0 {
		t.Fatalf("the provider's refusals counted %d guesses", n)
	}
}

// Posts to one start at the same time run one check: the first claims the
// start, and every other is refused before its answer is read as a proof.
func TestConcurrentPostsToOneStartCheckOnce(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	var checks atomic.Int64
	gate := make(chan struct{})
	s.f.hd.answerCheckHook = func() {
		checks.Add(1)
		<-gate
	}
	authURL, cookie := samlStart(t, s.f, id, false)
	body := s.idp.Answer(t, authURL).Encode()
	const posts = 16
	recs := make([]*httptest.ResponseRecorder, posts)
	var wg sync.WaitGroup
	for i := range posts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			recs[i] = postToACS(t, s.f, id, body, from(fmt.Sprintf("198.51.100.%d:4000", 160+i)))
		}()
	}
	deadline := time.Now().Add(10 * time.Second)
	for checks.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	close(gate)
	wg.Wait()
	if n := checks.Load(); n != 1 {
		t.Fatalf("%d posts to one start ran %d checks, want 1", posts, n)
	}
	var sent *httptest.ResponseRecorder
	for i, rec := range recs {
		if strings.HasPrefix(rec.Header().Get("Location"), "/login/") {
			if sent != nil {
				t.Fatalf("two posts were sent on to the callback")
			}
			sent = rec
			continue
		}
		acsLands(t, fmt.Sprintf("post %d", i), rec)
	}
	if sent == nil {
		t.Fatal("no post was sent on to the callback")
	}
	landsSignedIn(t, "the post that claimed the start", toCallback(t, s.f, sent, cookie))
}

// A forged proof counts on the address that made its start, never on the
// one that posts it: any page can make a visitor's browser post forged
// answers to its own starts, and that must lock out the starts' address
// alone.
func TestAForgedPostChargesTheStartsAddress(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	starter, visitor := "198.51.100.94:4000", "198.51.100.95:4000"
	for i := range pwFailLimit {
		authURL, _ := samlStart(t, s.f, id, false, from(starter))
		s.idp.Tamper("signature")
		acsLandsWith(t, fmt.Sprintf("the visitor's forged post %d", i),
			postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode(), from(visitor)), "login-mismatch")
	}
	if n := samlGuesses(s.f, starter); n != pwFailLimit {
		t.Fatalf("the starts' address spent %d guesses, want %d", n, pwFailLimit)
	}
	if n := samlGuesses(s.f, visitor); n != 0 {
		t.Fatalf("the posting visitor spent %d guesses, want none", n)
	}
	authURL, cookie := samlStart(t, s.f, id, false, from(visitor))
	acs := postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode(), from(visitor))
	acsSends(t, acs, id, cookie)
	landsSignedIn(t, "the visitor's own sign-in", toCallback(t, s.f, acs, cookie, from(visitor)))
}

// A callback that comes while its start's post is being checked keeps the
// start's place on its address's caps when the check refuses the post, and
// the check keeps nothing; a callback after a check that passed frees it.
func TestACallbackDuringACheckKeepsTheStartsPlace(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	var checks atomic.Int64
	gate := make(chan struct{})
	s.f.hd.answerCheckHook = func() {
		checks.Add(1)
		<-gate
	}
	addr := "198.51.100.96:4000"
	authURL, cookie := samlStart(t, s.f, id, false, from(addr))
	s.idp.Tamper("status-denied")
	body := s.idp.Answer(t, authURL).Encode()
	done := make(chan *httptest.ResponseRecorder)
	go func() { done <- postToACS(t, s.f, id, body, from(addr)) }()
	deadline := time.Now().Add(10 * time.Second)
	for checks.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	landsOn(t, s.callbackAt(t, id, url.Values{"state": {cookie}}, cookie, from(addr)), "/app/sign-in?login=login-expired")
	close(gate)
	acsLandsWith(t, "the post checked across the callback", <-done, "cancelled")
	if _, held := s.f.hd.loginStarts.addrOf(cookie, time.Now()); !held {
		t.Fatal("the callback freed the place of a start whose post was being checked")
	}
	bookEmpty(t, "after the check", s.f)

	s.f.hd.answerCheckHook = nil
	authURL, cookie = samlStart(t, s.f, id, false, from(addr))
	acs := postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode(), from(addr))
	landsSignedIn(t, "a sign-in", toCallback(t, s.f, acs, cookie, from(addr)))
	if _, held := s.f.hd.loginStarts.addrOf(cookie, time.Now()); held {
		t.Fatal("a sign-in kept its start's place")
	}
}

// bookEntries is how many entries b holds, marks included.
func bookEntries(b *answerBook) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.m)
}

// A callback whose cookie names no start adds nothing to the answer book,
// whatever the value and whichever login's route it names.
func TestCallbacksWithNoStartLeaveTheBookEmpty(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	for i := range 200 {
		cookie := newLoginState()
		if i%2 == 1 {
			cookie = fmt.Sprintf("not-a-state-%d", i)
		}
		login := id
		if i%3 == 0 {
			login = fmt.Sprintf("%016x", i)
		}
		landsOn(t, s.callbackAt(t, login, url.Values{"state": {cookie}}, cookie, from(acsAddr)), "/app/sign-in?login=login-expired")
	}
	if n := bookEntries(s.f.hd.postedAnswers); n != 0 {
		t.Fatalf("200 callbacks naming no start left %d entries in the book", n)
	}
}

// A callback of a login whose answer comes to the callback leaves nothing
// in the answer book: only a start of a login that answers by HTTP-POST is
// marked there.
func TestCallbacksOfOtherKindsLeaveTheBookEmpty(t *testing.T) {
	eachKindIn(t, callbackKinds, func(t *testing.T, k kindFlow) {
		k.live(t, true)
		asAnna(k)
		for range 3 {
			landsOn(t, k.signIn(t, false).rec, "/app/sign-in?step=choose")
		}
		if n := bookEntries(k.routes().f.hd.postedAnswers); n != 0 {
			t.Fatalf("%d entries in the book after the callbacks", n)
		}
	})
}

// A posted result whose callback never comes goes once its start has
// expired, through the housekeeping's sweep, with no later post or callback
// to sweep the book; a sign-in leaves nothing there at all.
func TestTheHousekeepingForgetsAnExpiredStartsEntry(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	b := s.f.hd.postedAnswers
	landsSignedIn(t, "a sign-in", samlSignInRec(t, s.f, s.idp, id, false))
	if n := bookEntries(b); n != 0 {
		t.Fatalf("the sign-in left %d entries in the book, want none", n)
	}
	authURL, cookie := samlStart(t, s.f, id, false)
	acsSends(t, postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode()), id, cookie)
	srv := &Server{h: s.f.hd}
	srv.ForgetExpired(time.Now())
	if n := bookEntries(b); n != 1 {
		t.Fatalf("a sweep before the start's expiry left %d entries, want the posted result", n)
	}
	srv.ForgetExpired(time.Now().Add(metadb.LoginStartTTL + time.Second))
	b.mu.Lock()
	n, total, charged := len(b.m), b.total, len(b.charged)
	b.mu.Unlock()
	if n != 0 || total != 0 || charged != 0 {
		t.Fatalf("after the start's expiry: %d entries, %d bytes, %d keys charged; want none", n, total, charged)
	}
}

// Starts that go to their callbacks with no post put nothing in the answer
// book: sixteen addresses, each making as many starts at once as an address
// may and sending each to its callback, round after round, leave the book
// empty, and a real sign-in goes through a book with room for one result.
func TestStartsAndCallbacksWithNoPostLeaveTheBookEmpty(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	b := s.f.hd.postedAnswers
	b.mu.Lock()
	b.max = keptEntryBytes + 1280
	b.mu.Unlock()
	for round := range 3 {
		for i := range 16 {
			addr := samlAddr(i)
			var cookies []string
			for range loginStartsPerAddress {
				_, cookie := samlStart(t, s.f, id, false, from(addr))
				cookies = append(cookies, cookie)
			}
			for _, cookie := range cookies {
				landsOn(t, s.callbackAt(t, id, url.Values{"state": {cookie}}, cookie, from(addr)), "/app/sign-in?login=login-expired")
			}
		}
		if n := bookEntries(b); n != 0 {
			t.Fatalf("round %d: starts and callbacks with no post left %d entries in the book", round, n)
		}
	}
	real := samlAddr(16)
	authURL, cookie := samlStart(t, s.f, id, false, from(real))
	acs := postToACS(t, s.f, id, s.idp.Answer(t, authURL).Encode(), from(real))
	acsSends(t, acs, id, cookie)
	landsSignedIn(t, "a sign-in after the starts and callbacks", toCallback(t, s.f, acs, cookie, from(real)))
	if n := bookEntries(b); n != 0 {
		t.Fatalf("the sign-in left %d entries in the book, want none", n)
	}
}

// A post that found its start live and claims it after the start's callback
// consumed it is not checked and keeps nothing, however good its answer.
func TestAPostAfterItsCallbackIsNotChecked(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	id := s.liveSAML(t)
	var checks atomic.Int64
	s.f.hd.answerCheckHook = func() { checks.Add(1) }
	claimed, gate := make(chan struct{}), make(chan struct{})
	s.f.hd.startClaimedHook = func() {
		close(claimed)
		<-gate
	}
	addr := "198.51.100.97:4000"
	authURL, cookie := samlStart(t, s.f, id, false, from(addr))
	body := s.idp.Answer(t, authURL).Encode()
	done := make(chan *httptest.ResponseRecorder)
	go func() { done <- postToACS(t, s.f, id, body, from(addr)) }()
	select {
	case <-claimed:
	case <-time.After(10 * time.Second):
		t.Fatal("the post never claimed its start")
	}
	rec := s.callbackAt(t, id, url.Values{"state": {cookie}}, cookie, from(addr))
	landsOn(t, rec, "/app/sign-in?login=login-expired")
	mintsNothing(t, "a callback before its post is checked", rec)
	close(gate)
	acsLands(t, "the post after its callback", <-done)
	if n := checks.Load(); n != 0 {
		t.Fatalf("a post after its start's callback ran %d checks, want none", n)
	}
	if n := bookEntries(s.f.hd.postedAnswers); n != 0 {
		t.Fatalf("a post after its start's callback left %d entries in the book", n)
	}
	if _, held := s.f.hd.loginStarts.addrOf(cookie, time.Now()); !held {
		t.Fatal("the callback freed the place of a start a post had claimed")
	}
}

// An administrator's test sign-in that binds their account at a login whose
// pushed directory is active puts the account in the pushed groups its
// person is a member of, and the audit log records those group changes as
// the administrator's, as a connect's.
func TestATestSignInRecordsTheGroupsItsBindJoins(t *testing.T) {
	t.Parallel()
	s := newSAMLFixture(t)
	a := s.auditOnFor(t)
	id := s.createKind(t, "saml")
	s.adoptSAML(t, id)
	now := time.Now()
	if err := s.f.db.SetSCIMToken(id, scimTokenHash("hdscim_test-sign-in-groups"), now); err != nil {
		t.Fatal(err)
	}
	u, _, err := s.f.db.SCIMCreateUser(id, metadb.SCIMUserInput{UserName: "boss@acme.example", ExternalID: "u-1",
		DisplayName: "Boss", Email: "boss@acme.example"}, now, metadb.AnySCIMToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.f.db.SCIMCreateGroup(id, metadb.SCIMGroupInput{DisplayName: "Sales", Members: []string{u.ID}},
		now, metadb.AnySCIMToken); err != nil {
		t.Fatal(err)
	}
	if err := s.f.db.BindIdentity(metadb.Identity{ProviderID: id, Subject: "u-1", Username: metadb.DefaultAdminName}, false, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := s.f.db.SetSCIMMatchDone(id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.f.db.ActivateSCIM(id, metadb.DefaultAdminName, 0, now); err != nil {
		t.Fatal(err)
	}
	if err := s.f.db.UnbindIdentity(metadb.DefaultAdminName, now); err != nil {
		t.Fatal(err)
	}
	s.pendingSAML(t, id, nil)
	landsOn(t, s.samlTest(t, id), "/app/admin/teams/logins?tested="+id)
	var synced []auditlog.Entry
	for _, e := range a.waitFor(t, auditlog.ActGroupSynced) {
		if e.Action == auditlog.ActGroupSynced {
			synced = append(synced, e)
		}
	}
	if len(synced) != 1 || synced[0].Target != "Sales" || synced[0].Actor != metadb.DefaultAdminName ||
		synced[0].ActorKind != auditlog.KindUser {
		t.Fatalf("the group entries = %+v, want Sales synced by the administrator", synced)
	}
	if d, ok := synced[0].Detail.(auditlog.GroupSynced); !ok || d.Added != 1 ||
		!slices.Equal(d.Names, []string{metadb.DefaultAdminName}) {
		t.Fatalf("the entry's detail = %#v, want the administrator added", synced[0].Detail)
	}
}
