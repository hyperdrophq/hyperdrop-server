package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hyperdrop/server/internal/metadb"
)

// previewFix is the web fixture with the admin signed in on the web.
type previewFix struct {
	webFixture
	cookie string
}

func newPreviewFix(t *testing.T) previewFix {
	t.Helper()
	f := newWebFixture(t, true)
	return previewFix{f, f.signInAs(t, "alice", "alice-pw")}
}

// share is a share of alice's holding files, and each file's slug.
func (f previewFix) share(t *testing.T, create string, files map[string]string) (string, map[string]string) {
	t.Helper()
	rec := doReq(t, f.h, "POST", "/api/shares", f.aliceDevice, create)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var out struct{ ID string }
	unmarshal(t, rec, &out)
	slugs := map[string]string{}
	for name, text := range files {
		slugs[name] = uploadGetSlugAs(t, f.h, f.aliceDevice, out.ID, escapePath(name), text)
	}
	return out.ID, slugs
}

func (f previewFix) ask(t *testing.T, cookie, id, slug string, page bool) *httptest.ResponseRecorder {
	t.Helper()
	return f.req(t, "POST", "/api/shares/"+id+"/preview-ticket", cookie, fmt.Sprintf(`{"slug":%q,"page":%v}`, slug, page))
}

// url is a ticket's address, relative to the file origin.
func (f previewFix) url(t *testing.T, id, slug string, page bool) string {
	t.Helper()
	rec := f.ask(t, f.cookie, id, slug, page)
	if rec.Code != 200 {
		t.Fatalf("preview-ticket = %d %s", rec.Code, rec.Body)
	}
	var out struct{ URL string }
	unmarshal(t, rec, &out)
	rel, ok := strings.CutPrefix(out.URL, "https://files."+webAppHost)
	if !ok || !strings.HasPrefix(rel, "/preview/") {
		t.Fatalf("url = %q, want the file origin's /preview/", out.URL)
	}
	return rel
}

// get reads path on the file origin as a browser with no credential does.
func (f previewFix) get(t *testing.T, path string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("GET", path, nil)
	r.Host = "files." + webAppHost
	for _, e := range edit {
		e(r)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, r)
	return rec
}

// grantBob shares id with bob.
func (f previewFix) grantBob(t *testing.T, id string) {
	t.Helper()
	if err := f.db.SetWhoSeesWhom(metadb.WhoEveryone, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := f.db.PutGrants(id, []metadb.GrantInput{{Kind: metadb.GrantUser, Name: "bob"}}, metadb.GrantOpts{By: "alice"}); err != nil {
		t.Fatal(err)
	}
}

func TestAPreviewTicketIsReadManyTimesAndInRanges(t *testing.T) {
	f := newPreviewFix(t)
	id, slugs := f.share(t, `{"name":"S","password":"p4ssw0rd-x","linksOff":true}`, map[string]string{"a b/é#.mp4": "0123456789"})
	u := f.url(t, id, slugs["a b/é#.mp4"], false)
	for range 3 {
		if rec := f.get(t, u); rec.Code != 200 || rec.Body.String() != "0123456789" {
			t.Fatalf("read = %d %q", rec.Code, rec.Body)
		}
	}
	rec := f.get(t, u, func(r *http.Request) { r.Header.Set("Range", "bytes=2-4") })
	if rec.Code != 206 || rec.Body.String() != "234" {
		t.Fatalf("range = %d %q", rec.Code, rec.Body)
	}
	for name, want := range map[string]string{
		"Content-Type": "video/mp4", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
		"Access-Control-Allow-Origin": "https://" + webAppHost, "Access-Control-Allow-Credentials": "",
	} {
		if got := rec.Header().Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("Cache-Control = %q", cc)
	}
}

// A file's ticket opens that file, never another of its share or of any other.
func TestAFilePreviewTicketOpensOneFile(t *testing.T) {
	f := newPreviewFix(t)
	id, slugs := f.share(t, `{"name":"S"}`, map[string]string{"a.txt": "a", "b.txt": "secret"})
	u := f.url(t, id, slugs["a.txt"], false)
	base := strings.TrimSuffix(u, "a.txt")
	for _, p := range []string{"b.txt", "", "a.txt/", "x/a.txt", "%2e%2e/b.txt", "a.txt%00"} {
		if rec := f.get(t, base+p); rec.Code == 200 || strings.Contains(rec.Body.String(), "secret") {
			t.Errorf("%q = %d %q", p, rec.Code, rec.Body)
		}
	}
	if rec := f.get(t, "/preview/"+strings.Repeat("A", 43)+"/a.txt"); rec.Code != 404 {
		t.Errorf("a made-up ticket = %d", rec.Code)
	}
}

// What a file is sent as: markup is text unless a page was asked for, and no
// answer but a page's lets a script run.
func TestAPreviewNeverRunsAFilesMarkup(t *testing.T) {
	f := newPreviewFix(t)
	id, slugs := f.share(t, `{"name":"S"}`, map[string]string{
		"p.html": "<script>1</script>", "x.xml": "<a/>", "v.svg": "<svg xmlns='http://www.w3.org/2000/svg'/>",
		"d.pdf": "%PDF-1.4", "m.md": "# hi", "b.glb": "glTF\x00\x01"})
	for name, want := range map[string]string{
		"p.html": "text/plain; charset=utf-8", "x.xml": "text/plain; charset=utf-8", "m.md": "text/plain; charset=utf-8",
		"b.glb": "text/plain; charset=utf-8", "v.svg": "image/svg+xml", "d.pdf": "application/pdf",
	} {
		rec := f.get(t, f.url(t, id, slugs[name], false))
		csp := rec.Header().Get("Content-Security-Policy")
		if rec.Code != 200 || rec.Header().Get("Content-Type") != want {
			t.Errorf("%s = %d %q, want %q", name, rec.Code, rec.Header().Get("Content-Type"), want)
		}
		if !strings.Contains(csp, "frame-ancestors https://"+webAppHost) || strings.Contains(csp, "allow-") {
			t.Errorf("%s: CSP %q", name, csp)
		}
		if name != "d.pdf" && !strings.HasPrefix(csp, "sandbox; default-src 'none'") {
			t.Errorf("%s: CSP %q is no sandbox", name, csp)
		}
	}
}

func TestAPagePreviewIsBoxedInItsTicket(t *testing.T) {
	f := newPreviewFix(t)
	id, slugs := f.share(t, `{"name":"S"}`, map[string]string{"site/index.html": "<h1>hi</h1>", "site/s.css": "b{}", "n.txt": "n"})
	u := f.url(t, id, slugs["site/index.html"], true)
	rec := f.get(t, u)
	csp := rec.Header().Get("Content-Security-Policy")
	base := "https://files." + webAppHost + strings.TrimSuffix(u, "site/index.html")
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") || rec.Body.String() != "<h1>hi</h1>" {
		t.Fatalf("page = %d %q %q", rec.Code, rec.Header().Get("Content-Type"), rec.Body)
	}
	for _, want := range []string{"sandbox allow-scripts;", "default-src " + base + " ", "connect-src 'none'", "form-action 'none'",
		"frame-src 'none'", "frame-ancestors https://" + webAppHost} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	for _, never := range []string{"allow-same-origin", "allow-popups", "allow-top-navigation"} {
		if strings.Contains(csp, never) {
			t.Errorf("CSP %q grants %s", csp, never)
		}
	}
	if rec := f.get(t, strings.TrimSuffix(u, "index.html")+"s.css"); rec.Code != 200 || rec.Body.String() != "b{}" {
		t.Errorf("stylesheet = %d %q", rec.Code, rec.Body)
	}
	if rec := f.ask(t, f.cookie, id, slugs["n.txt"], true); rec.Code != 400 {
		t.Errorf("a text file as a page = %d", rec.Code)
	}
}

// An inbox's owner previews what strangers sent, and never as a page.
func TestAnInboxPreviewIsItsOwnersAndNeverAPage(t *testing.T) {
	f := newPreviewFix(t)
	id, slugs := f.share(t, `{"name":"Drop","receive":true}`, map[string]string{"p.html": "<b>x</b>"})
	if rec := f.get(t, f.url(t, id, slugs["p.html"], false)); rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Errorf("inbox file = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec := f.ask(t, f.cookie, id, slugs["p.html"], true); rec.Code != 400 {
		t.Errorf("inbox page = %d", rec.Code)
	}
	seedUser(t, f.db, "bob")
	bob := f.signInAs(t, "bob", "bob-pw")
	if rec := f.ask(t, bob, id, slugs["p.html"], false); rec.Code != 404 {
		t.Errorf("another account's ask = %d", rec.Code)
	}
}

// Every way a session or its access ends, ends an open preview.
func TestAPreviewEndsWithWhatAdmittedIt(t *testing.T) {
	for name, end := range map[string]func(t *testing.T, f previewFix, id string){
		"sign-out": func(t *testing.T, f previewFix, _ string) { f.req(t, "DELETE", "/api/web/session", f.cookie, "") },
		"web switch": func(t *testing.T, f previewFix, _ string) {
			if err := f.hd.setWebSwitch(false); err != nil {
				t.Fatal(err)
			}
		},
		"share deleted": func(t *testing.T, f previewFix, id string) {
			doReq(t, f.h, "DELETE", "/api/shares/"+id, f.aliceDevice, "")
		},
		"account suspended": func(t *testing.T, f previewFix, _ string) {
			doReq(t, f.h, "PATCH", "/api/users/alice", testToken, `{"disabled":true}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPreviewFix(t)
			id, slugs := f.share(t, `{"name":"S"}`, map[string]string{"a.txt": "a"})
			u := f.url(t, id, slugs["a.txt"], false)
			if rec := f.get(t, u); rec.Code != 200 {
				t.Fatalf("before = %d", rec.Code)
			}
			end(t, f, id)
			if rec := f.get(t, u); rec.Code != 404 {
				t.Errorf("after = %d, want 404", rec.Code)
			}
		})
	}
}

// A person the share is shared with previews it until the access is taken.
func TestAGranteesPreviewEndsWithTheGrant(t *testing.T) {
	f := newPreviewFix(t)
	id, slugs := f.share(t, `{"name":"S"}`, map[string]string{"a.txt": "a"})
	seedUser(t, f.db, "bob")
	bob := f.signInAs(t, "bob", "bob-pw")
	if rec := f.ask(t, bob, id, slugs["a.txt"], false); rec.Code != 404 {
		t.Fatalf("before the grant = %d", rec.Code)
	}
	f.grantBob(t, id)
	f.cookie = bob
	u := f.url(t, id, slugs["a.txt"], false)
	if rec := f.get(t, u); rec.Code != 200 {
		t.Fatalf("grantee = %d", rec.Code)
	}
	if rec := doReq(t, f.h, "DELETE", "/api/shares/"+id+"/people/user/bob", f.aliceDevice, ""); rec.Code >= 300 {
		t.Fatalf("remove = %d %s", rec.Code, rec.Body)
	}
	if rec := f.get(t, u); rec.Code != 404 {
		t.Errorf("after the grant went = %d, want 404", rec.Code)
	}
}

// Only a web session asks: a device token has /download.
func TestAPreviewTicketIsTheWebSessions(t *testing.T) {
	f := newPreviewFix(t)
	id, slugs := f.share(t, `{"name":"S"}`, map[string]string{"a.txt": "a"})
	if rec := doReq(t, f.h, "POST", "/api/shares/"+id+"/preview-ticket", f.aliceDevice, `{"slug":"`+slugs["a.txt"]+`"}`); rec.Code != 400 || errCode(t, rec.Body.String()) != "web-session-only" {
		t.Errorf("a device token's ask = %d, want 400", rec.Code)
	}
}

func TestPreviewTicketsRunOutAndAreBounded(t *testing.T) {
	var b previewBook
	now := time.Now()
	issue := func(user, file string, page bool, at time.Time) string {
		t.Helper()
		key, err := b.issue(previewTicket{user: user, file: file, page: page}, at)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	reads := func(key, file string, at time.Time) bool {
		_, ok := b.find(key, file, at)
		if ok {
			b.touch(key, at)
		}
		return ok
	}

	film := issue("a", "f", false, now)
	at := now
	for at.Before(now.Add(previewMax - previewIdle)) {
		at = at.Add(previewIdle - time.Second)
		if !reads(film, "f", at) {
			t.Fatalf("a film still read ended after %v", at.Sub(now))
		}
	}
	if reads(film, "f", now.Add(previewMax)) {
		t.Error("a ticket outlived previewMax")
	}
	if idle := issue("a", "f", false, now); reads(idle, "f", now.Add(previewIdle)) {
		t.Error("an unread ticket outlived previewIdle")
	}
	page := issue("a", "p", true, now)
	if !reads(page, "other", now.Add(previewPageFor-time.Second)) || reads(page, "p", now.Add(previewPageFor)) {
		t.Error("a page's ticket does not end at previewPageFor")
	}

	b = previewBook{}
	first, second := issue("a", "f", false, now), issue("a", "f", false, now)
	other := issue("b", "f", false, now)
	reads(first, "f", now.Add(time.Minute))
	for i := range previewsPerUser - 1 {
		issue("a", fmt.Sprint(i), false, now.Add(2*time.Minute))
	}
	if reads(second, "f", now.Add(3*time.Minute)) || !reads(first, "f", now.Add(3*time.Minute)) {
		t.Error("room was not made by the ticket read longest ago")
	}
	if !reads(other, "f", now.Add(3*time.Minute)) || b.perUser["a"] != previewsPerUser {
		t.Errorf("perUser = %v", b.perUser)
	}
}

// An account that comes to owe a second factor loses its open previews with
// everything else.
func TestAPreviewEndsWhenItsAccountOwesASecondFactor(t *testing.T) {
	f := newPreviewFix(t)
	id, slugs := f.share(t, `{"name":"S"}`, map[string]string{"a.txt": "a"})
	u := f.url(t, id, slugs["a.txt"], false)
	if rec := f.get(t, u); rec.Code != 200 {
		t.Fatalf("before = %d", rec.Code)
	}
	admin := metadb.RoleAdmin
	if _, err := f.db.UpdateUser("alice", metadb.Settings{Role: &admin}); err != nil {
		t.Fatal(err)
	}
	if rec := f.ask(t, f.cookie, id, slugs["a.txt"], false); rec.Code != 403 {
		t.Fatalf("the fixture owes no second factor: ask = %d %s", rec.Code, rec.Body)
	}
	if rec := f.get(t, u); rec.Code != 404 {
		t.Errorf("after = %d, want 404", rec.Code)
	}
}

// A ticket is its file's: a new file at a deleted one's path is another.
func TestAPreviewTicketIsNotThePathsNextFile(t *testing.T) {
	f := newPreviewFix(t)
	id, slugs := f.share(t, `{"name":"S"}`, map[string]string{"a.txt": "a"})
	u := f.url(t, id, slugs["a.txt"], false)
	if uploadGetSlugAs(t, f.h, f.aliceDevice, id, "a.txt", "replaced") != slugs["a.txt"] {
		t.Fatal("a replace gave a new slug")
	}
	if rec := f.get(t, u); rec.Body.String() != "replaced" {
		t.Errorf("a replaced file = %d %q", rec.Code, rec.Body)
	}
	if rec := doReq(t, f.h, "DELETE", "/api/shares/"+id+"/files/a.txt", f.aliceDevice, ""); rec.Code >= 300 {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body)
	}
	if uploadGetSlugAs(t, f.h, f.aliceDevice, id, "a.txt", "other") == slugs["a.txt"] {
		t.Fatal("the new file has the old slug")
	}
	if rec := f.get(t, u); rec.Code != 404 {
		t.Errorf("the next file at the path = %d %q, want 404", rec.Code, rec.Body)
	}
}

// A refused read keeps no ticket alive.
func TestARefusedPreviewDoesNotExtendItsTicket(t *testing.T) {
	f := newPreviewFix(t)
	id, slugs := f.share(t, `{"name":"S"}`, map[string]string{"a.txt": "a"})
	seedUser(t, f.db, "bob")
	f.grantBob(t, id)
	f.cookie = f.signInAs(t, "bob", "bob-pw")
	u := f.url(t, id, slugs["a.txt"], false)
	last := func() time.Time {
		f.hd.previews.mu.Lock()
		defer f.hd.previews.mu.Unlock()
		for _, p := range f.hd.previews.m {
			return p.read
		}
		t.Fatal("no ticket")
		return time.Time{}
	}
	issued := last()
	if rec := doReq(t, f.h, "DELETE", "/api/shares/"+id+"/people/user/bob", f.aliceDevice, ""); rec.Code >= 300 {
		t.Fatalf("remove = %d %s", rec.Code, rec.Body)
	}
	if rec := f.get(t, u); rec.Code != 404 || !last().Equal(issued) {
		t.Errorf("a refused read = %d, moved the clock %v", rec.Code, last().Sub(issued))
	}
	f.grantBob(t, id)
	if rec := f.get(t, u); rec.Code != 200 || !last().After(issued) {
		t.Errorf("an admitted read = %d, moved the clock %v", rec.Code, last().Sub(issued))
	}
}

// A page names its assets in either Unicode spelling.
func TestAPagePreviewFindsADecomposedName(t *testing.T) {
	f := newPreviewFix(t)
	id, slugs := f.share(t, `{"name":"S"}`, map[string]string{"index.html": "<h1>", "caf\u00e9.css": "b{}"})
	u := strings.TrimSuffix(f.url(t, id, slugs["index.html"], true), "index.html")
	if rec := f.get(t, u+"cafe%CC%81.css"); rec.Code != 200 || rec.Body.String() != "b{}" {
		t.Errorf("decomposed = %d %q", rec.Code, rec.Body)
	}
}

// A visit is a person's read that got bytes.
func TestAPreviewCountsOnlyAReadThatGotBytes(t *testing.T) {
	f := newPreviewFix(t)
	id, slugs := f.share(t, `{"name":"S"}`, map[string]string{"a.txt": "abc"})
	seedUser(t, f.db, "bob")
	f.grantBob(t, id)
	own := f.url(t, id, slugs["a.txt"], false)
	f.cookie = f.signInAs(t, "bob", "bob-pw")
	u := f.url(t, id, slugs["a.txt"], false)
	noted := func() int {
		f.hd.visits.mu.Lock()
		defer f.hd.visits.mu.Unlock()
		return len(f.hd.visits.pending)
	}
	for name, read := range map[string]func() *httptest.ResponseRecorder{
		"the owner's": func() *httptest.ResponseRecorder { return f.get(t, own) },
		"a HEAD":      func() *httptest.ResponseRecorder { return f.get(t, u, func(r *http.Request) { r.Method = "HEAD" }) },
		"a range past the end": func() *httptest.ResponseRecorder {
			return f.get(t, u, func(r *http.Request) { r.Header.Set("Range", "bytes=9-") })
		},
		"an unfurler's": func() *httptest.ResponseRecorder {
			return f.get(t, u, func(r *http.Request) { r.Header.Set("User-Agent", "Slackbot-LinkExpanding 1.0") })
		},
	} {
		if read(); noted() != 0 {
			t.Errorf("%s read counted as a visit", name)
		}
	}
	if rec := f.get(t, u); rec.Code != 200 || noted() != 1 {
		t.Errorf("a read = %d, %d visits", rec.Code, noted())
	}
}

// With one origin the address is a path, so it opens on whatever address the
// app was opened at, and a page's policy names that address.
func TestAPreviewWithOneOriginIsAPath(t *testing.T) {
	one := newWebFixture(t, false)
	f := previewFix{one, one.signInAs(t, "alice", "alice-pw")}
	id, slugs := f.share(t, `{"name":"S"}`, map[string]string{"p.html": "<h1>"})
	var out struct{ URL string }
	unmarshal(t, f.ask(t, f.cookie, id, slugs["p.html"], true), &out)
	if !strings.HasPrefix(out.URL, "/preview/") {
		t.Fatalf("url = %q", out.URL)
	}
	rec := f.get(t, out.URL, func(r *http.Request) { r.Host = "nas.local:8081" })
	want := "default-src http://nas.local:8081" + strings.TrimSuffix(out.URL, "p.html") + " "
	if csp := rec.Header().Get("Content-Security-Policy"); rec.Code != 200 || !strings.Contains(csp, want) {
		t.Errorf("page = %d, CSP %q lacks %q", rec.Code, csp, want)
	}
}
