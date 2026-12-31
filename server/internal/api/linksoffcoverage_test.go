package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
)

// What a share whose links are OFF owes each public route. The owner turned
// the links off, so nobody holding one may reach the share: every route
// answers the links-off page, a page that names nothing, or a plain 404, and
// the one read left is the owner's own bearer fetch on /download.
//
// The rule lives at the one gate every public route resolves through
// (visibleShareAnyID). Nothing but this file forces a NEW public route to go
// through it, so the walk below is over the MUX, through the same
// routeExposure table the inbox containment walk keeps
// (inboxcoverage_test.go): a route added there is walked here too.
//
// What each classification owes a links-off share:
//
//   - hidden: the links-off page (503) on a page route, a plain 404 on a
//     machine route (linksOffMachineRoutes), for an ordinary share and a
//     linked one. Each probe is first shown to SERVE the same share with its
//     links on, since a 404 from a route with nothing to serve proves nothing.
//   - inboxOwn: /unlock answers the links-off page (the gate decides before the
//     password); the /receive routes serve only an inbox, which has no links
//     to turn off, so a links-off share answers 404 there as any share does.
//   - beforeLookup: /site/{id} redirects on the id's shape alone and resolves
//     no share, so it must answer exactly what an id that never existed gets.
//   - notShareScoped: no share id, nothing to refuse.

// linksOffMachineRoutes are the hidden routes whose answer is a picture or
// JSON, never a page: a links-off share is a plain 404 there.
var linksOffMachineRoutes = map[string]bool{
	"GET /card/{id}/poster.jpg": true,
	"GET /share/{id}/status":    true,
	"GET /thumb/{id}/{slug}":    true,
	"GET /f/{fileKey}/status":   true,
}

const (
	linksOffTitle = "Public link temporarily disabled"
	linksOffBody  = "The owner has temporarily disabled this public link. Nothing has been deleted: " +
		"check back later, or ask the person who sent you the link."
	// linksOffName is the probes' share name: distinctive, so a body that
	// names the share cannot pass by naming something else.
	linksOffName = "ZanzibarLedger7731"
)

func setLinksOff(t *testing.T, h http.Handler, id string, off bool) {
	t.Helper()
	body := `{"linksOff":false}`
	if off {
		body = `{"linksOff":true}`
	}
	if rec := doReq(t, h, "PATCH", "/api/shares/"+id, testToken, body); rec.Code != 200 {
		t.Fatalf("links off=%v = %d %s", off, rec.Code, rec.Body)
	}
}

// wantLinksOffPage asserts rec is the links-off page.
func wantLinksOffPage(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("%s = %d, want 503 (the links-off page): %s", what, rec.Code, rec.Body)
		return
	}
	body := rec.Body.String()
	if !strings.Contains(body, "<title>"+linksOffTitle+"</title>") || !strings.Contains(body, linksOffBody) {
		t.Errorf("%s: not the links-off page: %s", what, body)
	}
	if strings.Contains(body, "og:") {
		t.Errorf("%s: the links-off page carries Open Graph tags", what)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("%s: Cache-Control %q, want no-store", what, got)
	}
	if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("%s: Referrer-Policy %q, want no-referrer", what, got)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Errorf("%s: the links-off page sets a cookie: %v", what, rec.Header().Values("Set-Cookie"))
	}
}

func TestALinksOffShareIsHiddenOnEveryPublicRoute(t *testing.T) {
	vol := seedLinkedVolume(t)
	roots, err := linked.NewRoots(nil, []string{vol}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := testBackendAt(t, t.TempDir())
	b.Roots = roots
	h := New(b, "2.0.0", testDomain(t), nil)

	type probe struct {
		kind, id, slug, key string
	}
	ordinary, ordinarySlug := publicProbeShare(t, h, false)
	linkedID, linkedSlug := publicProbeLinkedShare(t, h)
	probes := []probe{
		{"ordinary", ordinary, ordinarySlug, mintFileKey(t, h, testToken, ordinary, ordinarySlug)},
		{"linked", linkedID, linkedSlug, mintFileKey(t, h, testToken, linkedID, linkedSlug)},
	}
	const stranger = "Qx7mK2pR9v"

	tested := 0
	for _, p := range probes {
		if rec := doReq(t, h, "PATCH", "/api/shares/"+p.id, testToken, `{"name":"`+linksOffName+`"}`); rec.Code != 200 {
			t.Fatalf("rename = %d %s", rec.Code, rec.Body)
		}
		// Everything a links-off answer must never carry.
		words := []string{p.id, linksOffName, probeFileName, p.slug, p.key}

		// Links on: every hidden route serves the share, so the refusal
		// below is the gate's and not a route with nothing to serve.
		for key, exposure := range routeExposure {
			if exposure != hidden {
				continue
			}
			method, pattern, _ := strings.Cut(key, " ")
			path := inboxPath(pattern, p.id, p.slug, p.key)
			if rec := doReq(t, h, method, path, "", ""); rec.Code == 404 {
				t.Errorf("%s %s = 404 for a %s share with links ON: this probe cannot tell "+
					"a links-off refusal from a route with nothing to serve", method, path, p.kind)
			}
		}

		setLinksOff(t, h, p.id, true)
		for key, exposure := range routeExposure {
			method, pattern, _ := strings.Cut(key, " ")
			path := inboxPath(pattern, p.id, p.slug, p.key)
			what := p.kind + " " + method + " " + path
			switch exposure {
			case hidden:
				rec := doReq(t, h, method, path, "", "")
				if linksOffMachineRoutes[key] {
					if rec.Code != 404 {
						t.Errorf("%s = %d, want 404 for a links-off share", what, rec.Code)
					}
				} else {
					wantLinksOffPage(t, what, rec)
				}
				namesNothing(t, what, rec, words...)
				tested++
			case inboxOwn:
				rec := doReq(t, h, method, path, "", "")
				if key == "POST /unlock/{id}" {
					wantLinksOffPage(t, what, rec)
				} else if rec.Code != 404 {
					t.Errorf("%s = %d, want 404: only an inbox answers there", what, rec.Code)
				}
				namesNothing(t, what, rec, words...)
				tested++
			case beforeLookup:
				mine := doReq(t, h, method, path, "", "")
				none := doReq(t, h, method, inboxPath(pattern, stranger, p.slug, p.key), "", "")
				wantLocation := strings.Replace(none.Header().Get("Location"), stranger, p.id, 1)
				if mine.Code != none.Code || mine.Header().Get("Location") != wantLocation {
					t.Errorf("%s answers %d for a links-off share and %d for an id that never "+
						"existed: it is resolving the share, so it owes the links-off rule",
						what, mine.Code, none.Code)
				}
				tested++
			}
		}

		// Links back on: the same links serve again, nothing was lost.
		setLinksOff(t, h, p.id, false)
		for key, exposure := range routeExposure {
			if exposure != hidden {
				continue
			}
			method, pattern, _ := strings.Cut(key, " ")
			path := inboxPath(pattern, p.id, p.slug, p.key)
			if rec := doReq(t, h, method, path, "", ""); rec.Code == 404 || rec.Code == 503 {
				t.Errorf("%s %s = %d with the links back on", method, path, rec.Code)
			}
		}
	}
	if tested == 0 {
		t.Fatal("no routes were exercised: the table has drifted from the mux")
	}
}

// The owner's own bearer fetch on /download is the one read a links-off share
// keeps (Quick Look, `hyperdrop fetch`): authenticated, not public. Another
// account's bearer is a stranger's, and /view carries no bearer exception.
func TestTheOwnerStillDownloadsALinksOffShare(t *testing.T) {
	h := newTestAPI(t)
	id, slugs := shareWithFiles(t, h, linksOffName, map[string]string{"a.txt": "the bytes"})
	setLinksOff(t, h, id, true)

	rec := doReq(t, h, "GET", "/download/"+id+"/"+slugs["a.txt"], testToken, "")
	if rec.Code != 200 || rec.Body.String() != "the bytes" {
		t.Fatalf("the owner's download = %d %q, want 200 and the bytes", rec.Code, rec.Body)
	}
	bob := grantedUser(t, h, "bob")
	wantLinksOffPage(t, "another account's download",
		doReq(t, h, "GET", "/download/"+id+"/"+slugs["a.txt"], bob, ""))
	wantLinksOffPage(t, "an anonymous download", doReq(t, h, "GET", "/download/"+id+"/"+slugs["a.txt"], "", ""))
	wantLinksOffPage(t, "the owner's view", doReq(t, h, "GET", "/view/"+id+"/"+slugs["a.txt"], testToken, ""))
}

// Gone comes before off: an expired share whose links are also off is the
// plain 404 every expired share answers, never the links-off page, which
// would say the share still exists.
func TestAnExpiredLinksOffShareIsNotFound(t *testing.T) {
	dir := t.TempDir()
	h := New(testBackendAt(t, dir), "2.0.0", testDomain(t), nil)
	id, slugs := shareWithFiles(t, h, linksOffName, map[string]string{"a.txt": "the bytes"})
	setLinksOff(t, h, id, true)
	execRaw(t, dir, `UPDATE shares SET expires_at = ? WHERE id = ?`, time.Now().Add(-time.Hour).UnixNano(), id)
	for _, p := range []string{"/share/" + id, "/view/" + id + "/" + slugs["a.txt"], "/download/" + id + "/" + slugs["a.txt"], "/zip/" + id} {
		if rec := doReq(t, h, "GET", p, "", ""); rec.Code != 404 {
			t.Errorf("expired links-off %s = %d, want 404", p, rec.Code)
		}
	}
}

// Off comes before the password: a protected share whose links are off shows
// the links-off page, never the form, and a right password opens nothing and
// mints no cookie, by the form's POST or by ?pw=.
func TestALinksOffShareNeverShowsItsPassword(t *testing.T) {
	const password = "hunter2-share"
	h := newTestAPI(t)
	rec := doReq(t, h, "POST", "/api/shares", testToken,
		`{"name":"`+linksOffName+`","password":"`+password+`","files":[{"path":"a.txt","size":9}]}`)
	if rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var made struct {
		ID string `json:"id"`
	}
	unmarshal(t, rec, &made)
	id := made.ID
	slug := uploadGetSlug(t, h, id, "a.txt", "the bytes")
	setLinksOff(t, h, id, true)

	for _, p := range []string{"/share/" + id, "/view/" + id + "/" + slug, "/zip/" + id,
		"/share/" + id + "?pw=" + password, "/download/" + id + "/" + slug + "?pw=" + password} {
		rec := doReq(t, h, "GET", p, "", "")
		wantLinksOffPage(t, p, rec)
		if strings.Contains(rec.Body.String(), `type="password"`) {
			t.Errorf("%s shows the password form", p)
		}
	}
	form := url.Values{"password": {password}, "next": {"/share/" + id}}.Encode()
	rec = doReqForm(t, h, "POST", "/unlock/"+id, form)
	wantLinksOffPage(t, "a right password", rec)
	if sc := rec.Header().Values("Set-Cookie"); len(sc) != 0 {
		t.Errorf("a right password on a links-off share set %v", sc)
	}
}

// A visit to a links-off share is no visit: the page counts nobody and mints
// no visitor cookie.
func TestALinksOffShareCountsNoVisit(t *testing.T) {
	mux, h := newTestAPIParts(t)
	id, slugs := shareWithFiles(t, mux, linksOffName, map[string]string{"a.txt": "data", "b.txt": "more"})
	setLinksOff(t, mux, id, true)
	for i, addr := range []string{"10.0.0.1:1", "10.0.0.2:1"} {
		rec := get(mux, "/share/"+id, "Mozilla/5.0", addr, nil)
		wantLinksOffPage(t, "visit", rec)
		if visitorCookieOf(t, rec) != nil {
			t.Errorf("visit %d minted a visitor cookie", i)
		}
		get(mux, "/view/"+id+"/"+slugs["a.txt"], "Mozilla/5.0", addr, nil)
		get(mux, "/zip/"+id, "Mozilla/5.0", addr, nil)
	}
	if n := visitorsOf(t, h, mux, id); n != 0 {
		t.Fatalf("a links-off share counted %d visitors, want 0", n)
	}
}

// grantCookieFor is the grant cookie a web session of the account name
// would be handed for share id at its current generations, minted on a
// fresh session of that account.
func grantCookieFor(t *testing.T, hd *handler, id, name string) *http.Cookie {
	t.Helper()
	raw, err := hd.db.MintWebSession(name, "Web browser · test", false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	u, err := hd.db.User(name)
	if err != nil {
		t.Fatal(err)
	}
	var sess metadb.Token
	for _, tok := range u.Tokens {
		if tok.SHA256 == metadb.WebSessionHash(raw) {
			sess = tok
		}
	}
	v, err := hd.viewMeta(id)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: "hd_" + id,
		Value: hd.signGrantAccess(id, sess.ID, v.PasswordGen, v.GrantGen, grantExpiry(sess, time.Now()))}
}

// The one exception a links-off share has on its public routes besides the
// signed-in bearer: a grant cookie of someone the share is shared with. The
// walk is the one above, over the same routeExposure table, so a new public
// route is walked here too. With a viewer's grant cookie every hidden route
// of the share answers the 2xx or 3xx it answers with the links on, except
// the two that must not: the file
// link's routes, whose cookie is never the share's, and the link card's
// poster, a public answer every cache may keep. The same cookie minted for
// an account the share is not shared with is answered exactly as no cookie
// is, and so is the viewer's while sharing with people is paused. The server
// keeps who sees whom's default, nobody, which closes no grant.
func TestAGrantCookieOpensALinksOffShareOnlyForAViewer(t *testing.T) {
	vol := seedLinkedVolume(t)
	roots, err := linked.NewRoots(nil, []string{vol}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := testBackendAt(t, t.TempDir())
	b.Roots = roots
	hd := newHandler(b, "2.0.0", testDomain(t), nil, Deployment{})
	h := hd.routes()
	seedUser(t, b.DB, "alice")
	seedUser(t, b.DB, "bob")

	type probe struct {
		kind, id, slug, key string
	}
	ordinary, ordinarySlug := publicProbeShare(t, h, false)
	linkedID, linkedSlug := publicProbeLinkedShare(t, h)
	probes := []probe{
		{"ordinary", ordinary, ordinarySlug, mintFileKey(t, h, testToken, ordinary, ordinarySlug)},
		{"linked", linkedID, linkedSlug, mintFileKey(t, h, testToken, linkedID, linkedSlug)},
	}
	tested := 0
	for _, p := range probes {
		if _, _, _, err := b.DB.PutGrants(p.id, []metadb.GrantInput{{Kind: metadb.GrantUser, Name: "alice"}},
			metadb.GrantOpts{By: metadb.DefaultAdminName}); err != nil {
			t.Fatal(err)
		}
		if rec := doReq(t, h, "PATCH", "/api/shares/"+p.id, testToken, `{"name":"`+linksOffName+`"}`); rec.Code != 200 {
			t.Fatalf("rename = %d %s", rec.Code, rec.Body)
		}
		// Each hidden route's answer with the links on and no cookie: what a
		// viewer's grant cookie must get back with them off.
		onCode := map[string]int{}
		for key, exposure := range routeExposure {
			if exposure != hidden {
				continue
			}
			method, pattern, _ := strings.Cut(key, " ")
			onCode[key] = doReq(t, h, method, inboxPath(pattern, p.id, p.slug, p.key), "", "").Code
		}
		setLinksOff(t, h, p.id, true)
		viewer := grantCookieFor(t, hd, p.id, "alice")
		stranger := grantCookieFor(t, hd, p.id, "bob")
		words := []string{p.id, linksOffName, probeFileName, p.slug, p.key}
		refused := func(what, key string, rec *httptest.ResponseRecorder) {
			t.Helper()
			if linksOffMachineRoutes[key] {
				if rec.Code != 404 {
					t.Errorf("%s = %d, want 404 for a links-off share", what, rec.Code)
				}
			} else {
				wantLinksOffPage(t, what, rec)
			}
			namesNothing(t, what, rec, words...)
		}
		for key, exposure := range routeExposure {
			if exposure != hidden {
				continue
			}
			method, pattern, _ := strings.Cut(key, " ")
			path := inboxPath(pattern, p.id, p.slug, p.key)
			what := p.kind + " " + method + " " + path
			rec := doReqCookies(t, h, method, path, "", []*http.Cookie{viewer})
			// /site sends a viewer to an address carrying a named site grant,
			// which the page's subresources need, and serves it there.
			if strings.HasPrefix(pattern, "/site/{id}/") && rec.Code == http.StatusFound {
				rec = doReqCookies(t, h, method, rec.Header().Get("Location"), "", []*http.Cookie{viewer})
			}
			switch {
			case strings.HasPrefix(pattern, "/f/"), key == "GET /card/{id}/poster.jpg":
				refused(what+" with a viewer's grant cookie", key, rec)
			case rec.Code < 200 || rec.Code >= 400 || rec.Code != onCode[key]:
				t.Errorf("%s with a viewer's grant cookie = %d, want %d, as with the links on", what, rec.Code, onCode[key])
			}
			refused(what+" with a stranger's grant cookie", key, doReqCookies(t, h, method, path, "", []*http.Cookie{stranger}))
			tested++
		}
		if err := b.DB.PauseSharing(time.Now()); err != nil {
			t.Fatal(err)
		}
		for key, exposure := range routeExposure {
			if exposure != hidden {
				continue
			}
			method, pattern, _ := strings.Cut(key, " ")
			path := inboxPath(pattern, p.id, p.slug, p.key)
			refused(p.kind+" "+method+" "+path+" while sharing is paused", key, doReqCookies(t, h, method, path, "", []*http.Cookie{viewer}))
		}
		if err := b.DB.ResumeSharing(time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if tested == 0 {
		t.Fatal("no routes were exercised: the table has drifted from the mux")
	}
}

// On the server's old address a share whose links are off answers every
// pinned public route exactly as it does with its links on: the redirect is
// decided before the share is looked up. The links-off page is the current
// origin's to show.
func TestALinksOffShareAnswersAlikeOnTheOldAddress(t *testing.T) {
	r := newOldAddressRig(t, testBackendAt(t, t.TempDir()))
	id, slug := publicProbeShare(t, r.h, false)
	key := mintFileKey(t, r.h, testToken, id, slug)
	r.move(t, oldApp, guardApp)

	type answer struct {
		code     int
		location string
		body     string
	}
	walk := func() map[string]answer {
		out := map[string]answer{}
		for k := range routeExposure {
			method, pattern, _ := strings.Cut(k, " ")
			path := inboxPath(pattern, id, slug, key)
			if method != "GET" || !(isPagePath(path) || isPayloadPath(path) || isAccessPath(path)) {
				continue
			}
			for _, host := range []string{oldApp, oldFile} {
				rec := req(t, r.h, method, host, path)
				if len(rec.Header().Values("Set-Cookie")) != 0 {
					t.Errorf("%s %s%s sets a cookie on the old host", method, host, path)
				}
				out[host+" "+path] = answer{rec.Code, rec.Header().Get("Location"), rec.Body.String()}
			}
		}
		return out
	}
	on := walk()
	setLinksOff(t, r.h, id, true)
	off := walk()
	if len(on) == 0 {
		t.Fatal("no routes were exercised: the table has drifted from the mux")
	}
	for what, a := range on {
		if a.code != http.StatusTemporaryRedirect {
			t.Errorf("%s = %d with links on, want the old address's redirect", what, a.code)
		}
		if off[what] != a {
			t.Errorf("%s answers %+v with links off and %+v with links on", what, off[what], a)
		}
	}
}
