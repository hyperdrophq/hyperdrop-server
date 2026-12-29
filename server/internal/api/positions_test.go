package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/shareid"
)

// placeBody is a save of one place in a file of 4 bytes committed at 5.
func placeBody(share, slug string, at, ago int64) string {
	return fmt.Sprintf(`{"places":[{"share":%q,"slug":%q,"size":4,"committedMs":5,"atMs":%d,"agoMs":%d}]}`, share, slug, at, ago)
}

func placePath(share, slug string) string {
	return "/api/me/positions/" + share + "/" + slug + "?size=4&committedMs=5"
}

// savePlace saves one place as token and answers its result.
func savePlace(t *testing.T, mux http.Handler, token, share, slug string, at, ago int64) string {
	t.Helper()
	rec := doReq(t, mux, "POST", "/api/me/positions", token, placeBody(share, slug, at, ago))
	if rec.Code != 200 {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Places []struct{ Share, Slug, Result string }
	}
	unmarshal(t, rec, &out)
	if len(out.Places) != 1 || out.Places[0].Share != share || out.Places[0].Slug != slug {
		t.Fatalf("save answered %s", rec.Body)
	}
	return out.Places[0].Result
}

type placeOut struct{ AtMS, AgoMS *int64 }

func readPlace(t *testing.T, mux http.Handler, token, share, slug string) placeOut {
	t.Helper()
	rec := doReq(t, mux, "GET", placePath(share, slug), token, "")
	if rec.Code != 200 {
		t.Fatalf("read: %d %s", rec.Code, rec.Body)
	}
	var out placeOut
	unmarshal(t, rec, &out)
	return out
}

func TestAPlaceFollowsTheAccount(t *testing.T) {
	mux, h := newTestAPIParts(t)
	id, slugs := shareWithFiles(t, mux, "s", map[string]string{"a.mp4": "data"})
	slug := slugs["a.mp4"]
	phone, err := h.db.MintToken("admin", "phone")
	if err != nil {
		t.Fatal(err)
	}
	if p := readPlace(t, mux, phone, id, slug); p.AtMS != nil || p.AgoMS != nil {
		t.Fatalf("a file nobody played answers %+v", p)
	}
	if got := savePlace(t, mux, testToken, id, slug, 61_000, 10_000); got != "kept" {
		t.Fatalf("first save: %s", got)
	}
	p := readPlace(t, mux, phone, id, slug)
	if p.AtMS == nil || *p.AtMS != 61_000 || *p.AgoMS < 10_000 || *p.AgoMS > 40_000 {
		t.Fatalf("the other device reads %+v", p)
	}
	// A stop made a minute ago arrives after one made ten seconds ago.
	if got := savePlace(t, mux, phone, id, slug, 90_000, 60_000); got != "older" {
		t.Fatalf("an older stop: %s", got)
	}
	// Finished: a place at 0, told apart from no place.
	if got := savePlace(t, mux, phone, id, slug, 0, 0); got != "kept" {
		t.Fatalf("finished: %s", got)
	}
	if p := readPlace(t, mux, testToken, id, slug); p.AtMS == nil || *p.AtMS != 0 {
		t.Fatalf("after the end: %+v", p)
	}
	// The same version, its commit time rounded another way.
	for _, q := range []string{"?size=4&committedMs=4", "?size=4&committedMs=6"} {
		if rec := doReq(t, mux, "GET", "/api/me/positions/"+id+"/"+slug+q, testToken, ""); !strings.Contains(rec.Body.String(), `"atMs"`) {
			t.Fatalf("%s: %d %s", q, rec.Code, rec.Body)
		}
	}
	// Another version of the file starts from the beginning.
	for _, q := range []string{"?size=3&committedMs=5", "?size=4&committedMs=7", "?size=4&committedMs=3"} {
		rec := doReq(t, mux, "GET", "/api/me/positions/"+id+"/"+slug+q, testToken, "")
		if rec.Code != 200 || strings.Contains(rec.Body.String(), "atMs") {
			t.Fatalf("%s: %d %s", q, rec.Code, rec.Body)
		}
	}
	// And the place is the account's alone.
	bob := seedUser(t, h.db, "bob")
	if p := readPlace(t, mux, bob, id, slug); p.AtMS != nil {
		t.Fatalf("another account reads %+v", p)
	}
}

// A browser's session can become another person's while a player is open.
func TestARequestForAnotherAccountIsRefused(t *testing.T) {
	mux, h := newTestAPIParts(t)
	id, slugs := shareWithFiles(t, mux, "s", map[string]string{"a.mp4": "data"})
	slug, bob := slugs["a.mp4"], seedUser(t, h.db, "bob")
	if rec := doReq(t, mux, "GET", placePath(id, slug), testToken, ""); !strings.Contains(rec.Body.String(), `"account":"admin"`) {
		t.Fatalf("an answer that names no account: %s", rec.Body)
	}
	named := strings.Replace(placeBody(id, slug, 61_000, 0), `{"places"`, `{"account":"admin","places"`, 1)
	for what, rec := range map[string]*httptest.ResponseRecorder{
		"save": doReq(t, mux, "POST", "/api/me/positions", bob, named),
		"read": doReq(t, mux, "GET", placePath(id, slug)+"&account=admin", bob, ""),
	} {
		if rec.Code != 409 || errCode(t, rec.Body.String()) != "account-changed" {
			t.Errorf("%s: %d %s", what, rec.Code, rec.Body)
		}
	}
	if p := readPlace(t, mux, bob, id, slug); p.AtMS != nil {
		t.Fatalf("bob holds %+v", p)
	}
	if rec := doReq(t, mux, "POST", "/api/me/positions", testToken, named); rec.Code != 200 {
		t.Fatalf("the account itself: %d %s", rec.Code, rec.Body)
	}
}

func TestASaveMovesNothingElse(t *testing.T) {
	mux, h := newTestAPIParts(t)
	id, slugs := shareWithFiles(t, mux, "s", map[string]string{"a.mp4": "data"})
	before := doReq(t, mux, "GET", "/api/shares/"+id, testToken, "").Body.String()
	changes := doReq(t, mux, "GET", "/api/changes", testToken, "").Body.String()
	savePlace(t, mux, testToken, id, slugs["a.mp4"], 61_000, 0)
	if err := h.places.flush(); err != nil {
		t.Fatal(err)
	}
	if after := doReq(t, mux, "GET", "/api/shares/"+id, testToken, "").Body.String(); after != before {
		t.Fatalf("the share changed:\n%s\n%s", before, after)
	}
	if after := doReq(t, mux, "GET", "/api/changes", testToken, "").Body.String(); after != changes {
		t.Fatalf("the change feed moved:\n%s\n%s", changes, after)
	}
}

func TestWhoMayHoldAPlace(t *testing.T) {
	dir := t.TempDir()
	b := testBackendAt(t, dir)
	h := newHandler(b, "2.0.0", testDomain(t), nil, Deployment{})
	mux := h.routes()
	alice, bob := seedUser(t, b.DB, "alice"), seedUser(t, b.DB, "bob")
	// Alice names bob, so she must see the account.
	if err := b.DB.SetWhoSeesWhom(metadb.WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
	slug := shareid.NewSlug()
	made := func(body string) string {
		t.Helper()
		rec := doReq(t, mux, "POST", "/api/shares", alice, body)
		if rec.Code != 200 && rec.Code != 201 {
			t.Fatalf("create %s: %d %s", body, rec.Code, rec.Body)
		}
		var out struct{ ID string }
		unmarshal(t, rec, &out)
		return out.ID
	}
	withBob := func(id string) string {
		t.Helper()
		if added, _, results, err := b.DB.PutGrants(id, []metadb.GrantInput{{Kind: "user", Name: "bob"}}, metadb.GrantOpts{By: "alice"}); err != nil || len(added) != 1 {
			t.Fatalf("add bob: %+v, %v", results, err)
		}
		return id
	}
	open, off := made(`{"name":"open"}`), made(`{"name":"off","linksOff":true}`)
	given, taken := withBob(made(`{"name":"given","linksOff":true}`)), withBob(made(`{"name":"taken","linksOff":true}`))
	if rec := doReq(t, mux, "DELETE", "/api/shares/"+taken+"/people/user/bob", alice, ""); rec.Code != 204 {
		t.Fatalf("remove bob: %d %s", rec.Code, rec.Body)
	}
	locked, expired, inbox := made(`{"name":"locked","password":"s3cret-share"}`), made(`{"name":"expired"}`), made(`{"name":"in","receive":true}`)
	execRaw(t, dir, `UPDATE shares SET expires_at = ? WHERE id = ?`, time.Now().Add(-time.Hour).UnixNano(), expired)
	for _, c := range []struct {
		what, id, token string
		may             bool
	}{
		{"the owner", off, alice, true},
		{"a person it is shared with", given, bob, true},
		{"a person since removed", taken, bob, false},
		{"anyone, its link on", open, bob, true},
		{"anyone, its links off", off, bob, false},
		{"the owner of a locked share", locked, alice, true},
		{"anyone, a password not given", locked, bob, false},
		{"anyone, expired", expired, bob, false},
		{"an inbox's owner", inbox, alice, true},
		{"anyone, an inbox", inbox, bob, false},
		{"a missing share", shareid.NewID(), bob, false},
		{"no share id", "nothing", bob, false},
	} {
		want, code := "not-found", 404
		if c.may {
			want, code = "kept", 200
		}
		if got := savePlace(t, mux, c.token, c.id, slug, 61_000, 0); got != want {
			t.Errorf("%s: save answers %s, want %s", c.what, got, want)
		}
		rec := doReq(t, mux, "GET", placePath(c.id, slug), c.token, "")
		if rec.Code != code {
			t.Errorf("%s: read answers %d %s, want %d", c.what, rec.Code, rec.Body, code)
		}
		if code == 404 {
			missing := doReq(t, mux, "GET", placePath(shareid.NewID(), slug), c.token, "")
			if rec.Body.String() != missing.Body.String() {
				t.Errorf("%s: %s tells it from a missing share's %s", c.what, rec.Body, missing.Body)
			}
		}
	}
	if got := savePlace(t, mux, alice, open, "not a slug", 61_000, 0); got != "not-found" {
		t.Errorf("a malformed slug: %s", got)
	}
}

func TestAWebSessionHoldsAPlaceInAShareUnlockedInItsBrowser(t *testing.T) {
	f := newWebFixture(t, true)
	seedUser(t, f.db, "bob")
	bob := f.signInAs(t, "bob", "bob-pw")
	rec := doReq(t, f.h, "POST", "/api/shares", f.aliceDevice, `{"name":"locked","password":"s3cret-share"}`)
	var made struct{ ID string }
	unmarshal(t, rec, &made)
	slug := shareid.NewSlug()
	if rec := f.req(t, "GET", placePath(made.ID, slug), bob, ""); rec.Code != 404 {
		t.Fatalf("before the password: %d %s", rec.Code, rec.Body)
	}
	unlock := browse(t, f.h, "POST", f.appHost, "/unlock/"+made.ID, "password=s3cret-share")
	access := accessCookieOf(unlock, made.ID)
	if access == nil {
		t.Fatalf("unlock: %d, no access cookie", unlock.Code)
	}
	with := func(r *http.Request) { r.AddCookie(access) }
	if rec := f.req(t, "POST", "/api/me/positions", bob, placeBody(made.ID, slug, 61_000, 0), with); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"kept"`) {
		t.Fatalf("save after the password: %d %s", rec.Code, rec.Body)
	}
	rec = f.req(t, "GET", placePath(made.ID, slug), bob, "", with)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "61000") {
		t.Fatalf("read after the password: %d %s", rec.Code, rec.Body)
	}
}

func TestAPlayerInTheBackgroundKeepsNoWebSessionAlive(t *testing.T) {
	f := newWebFixture(t, true)
	raw := f.signIn(t, false)
	idle := func() time.Time {
		t.Helper()
		_, tok, err := f.db.UserByWebSession(raw, metadb.ClientInfo{}, time.Now(), false)
		if err != nil {
			t.Fatal(err)
		}
		return tok.IdleUntil
	}
	set := idle().Add(-2 * time.Minute)
	setIdle(t, f, raw, set)
	body := placeBody(shareid.NewID(), shareid.NewSlug(), 61_000, 0)
	if rec := f.req(t, "POST", "/api/me/positions", raw, body, header("X-HyperDrop-Background", "1")); rec.Code != 200 {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	if got := idle(); !got.Equal(set) {
		t.Fatalf("a playing video moved the idle limit to %v", got)
	}
}

func TestPlacesAreRefusedWhole(t *testing.T) {
	mux, _ := newTestAPIParts(t)
	id, slugs := shareWithFiles(t, mux, "s", map[string]string{"a.mp4": "data"})
	one := strings.TrimSuffix(strings.TrimPrefix(placeBody(id, slugs["a.mp4"], 1, 1), `{"places":[`), `]}`)
	for what, body := range map[string]string{
		"none":             `{"places":[]}`,
		"101":              `{"places":[` + strings.Repeat(one+",", 100) + one + `]}`,
		"a negative place": placeBody(id, slugs["a.mp4"], -1, 0),
		"a negative ago":   placeBody(id, slugs["a.mp4"], 1, -1),
		"an unknown field": `{"places":[` + one + `],"clock":1}`,
	} {
		if rec := doReq(t, mux, "POST", "/api/me/positions", testToken, body); rec.Code != 400 {
			t.Errorf("%s: %d %s", what, rec.Code, rec.Body)
		}
	}
	if rec := doReq(t, mux, "POST", "/api/me/positions", testToken, `{"places":[`+strings.Repeat(one+",", 99)+one+`]}`); rec.Code != 200 {
		t.Errorf("100 places: %d %s", rec.Code, rec.Body)
	}
	if rec := doReq(t, mux, "GET", "/api/me/positions/"+id+"/"+slugs["a.mp4"], testToken, ""); rec.Code != 400 {
		t.Errorf("a read naming no version: %d %s", rec.Code, rec.Body)
	}
	// An age past every bound neither overflows nor beats a newer stop.
	if got := savePlace(t, mux, testToken, id, slugs["a.mp4"], 9, 1<<62); got != "older" {
		t.Errorf("an age past every bound: %s", got)
	}
}

func TestSavesAreLimitedPerAccount(t *testing.T) {
	mux, h := newTestAPIParts(t)
	bob := seedUser(t, h.db, "bob")
	id, slugs := shareWithFiles(t, mux, "s", map[string]string{"a.mp4": "data"})
	body := placeBody(id, slugs["a.mp4"], 61_000, 0)
	// More than the limit, since a token refills every half second.
	limited := 0
	for range placeSavesPerMinute * 2 {
		rec := doReq(t, mux, "POST", "/api/me/positions", testToken, body)
		if rec.Code == 429 {
			limited++
			if rec.Header().Get("Retry-After") == "" || errCode(t, rec.Body.String()) != "rate-limited" {
				t.Fatalf("429 without its retry: %v %s", rec.Header(), rec.Body)
			}
		} else if rec.Code != 200 {
			t.Fatalf("save: %d %s", rec.Code, rec.Body)
		}
	}
	if limited == 0 {
		t.Fatal("no save was refused")
	}
	if rec := doReq(t, mux, "POST", "/api/me/positions", bob, body); rec.Code != 200 {
		t.Fatalf("another account pays for it: %d %s", rec.Code, rec.Body)
	}
}

// A visitor who is signed in to nothing costs no read: the answer is the
// same with the database closed.
func TestAPlaceAskedWithNoCredentialReadsNothing(t *testing.T) {
	mux, h := newTestAPIParts(t)
	id := shareid.NewID()
	h.db.Close()
	for _, m := range [][2]string{{"POST", "/api/me/positions"}, {"GET", placePath(id, shareid.NewSlug())}} {
		if rec := doReq(t, mux, m[0], m[1], "", ""); rec.Code != 401 {
			t.Errorf("%s %s: %d %s", m[0], m[1], rec.Code, rec.Body)
		}
	}
}

func TestADeletedAccountLeavesNoWaitingPlace(t *testing.T) {
	mux, h := newTestAPIParts(t)
	bob := seedUser(t, h.db, "bob")
	id, slugs := shareWithFiles(t, mux, "s", map[string]string{"a.mp4": "data"})
	savePlace(t, mux, bob, id, slugs["a.mp4"], 61_000, 0)
	if err := h.db.DeleteUser("bob"); err != nil {
		t.Fatal(err)
	}
	h.places.dropUser("bob")
	bob = seedUser(t, h.db, "bob")
	if p := readPlace(t, mux, bob, id, slugs["a.mp4"]); p.AtMS != nil {
		t.Fatalf("a new account under the name reads %+v", p)
	}
}
