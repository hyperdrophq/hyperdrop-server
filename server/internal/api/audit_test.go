package api

import (
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// auditClock is a clock a test moves by hand.
type auditClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *auditClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *auditClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// auditFixture is a handler over a fresh volume whose audit log is settled
// as boot settles it, with the switch as the volume stores it.
type auditFixture struct {
	h     http.Handler
	hd    *handler
	db    *metadb.DB
	dir   string
	log   *auditlog.Log
	clock *auditClock
}

func newAuditFixture(t *testing.T) auditFixture {
	t.Helper()
	return newAuditFixtureWith(t, nil)
}

// newAuditFixtureWith is newAuditFixture with prepare run on the data
// directory before the log starts.
func newAuditFixtureWith(t *testing.T, prepare func(dir string, db *metadb.DB)) auditFixture {
	t.Helper()
	dir := t.TempDir()
	b := testBackendAt(t, dir)
	if prepare != nil {
		prepare(dir, b.DB)
	}
	clock := &auditClock{t: time.Now()}
	l := auditlog.New(auditlog.Options{Dir: dir, Now: clock.now})
	t.Cleanup(l.Close)
	on, err := AuditLogOn(b.DB)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Start(on, auditlog.KindOperator) // a broken file is the test's to judge
	hd := newHandler(b, "2.0.0", testDomain(t), nil, Deployment{DataDir: dir, Audit: l})
	return auditFixture{h: hd.routes(), hd: hd, db: b.DB, dir: dir, log: l, clock: clock}
}

func (f auditFixture) fileExists(t *testing.T) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(f.dir, auditlog.FileName))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// entries answers every entry in the file, oldest first.
func (f auditFixture) entries(t *testing.T) []auditlog.Entry {
	t.Helper()
	s, err := f.log.Reader()
	if err != nil {
		t.Fatal(err)
	}
	if s == nil {
		return nil
	}
	defer s.Close()
	got, _, err := s.Query(auditlog.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	for i, j := 0, len(got)-1; i < j; i, j = i+1, j-1 {
		got[i], got[j] = got[j], got[i]
	}
	return got
}

// waitFor answers the entries once one has action, failing after 10 s: the
// writer flushes its security queue every second.
func (f auditFixture) waitFor(t *testing.T, action string) []auditlog.Entry {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := f.entries(t)
		for _, e := range got {
			if e.Action == action {
				return got
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s entry within 10 s; the file holds %+v", action, got)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// patchAudit sends PATCH /api/server/settings as the seeded admin with the
// step-up, from addr with agent.
func (f auditFixture) patchAudit(t *testing.T, body, addr, agent string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("PATCH", "/api/server/settings", strings.NewReader(withStepUp(t, "PATCH", "/api/server/settings", testToken, body)))
	req.Header.Set("Authorization", "Bearer "+testToken)
	if addr != "" {
		req.RemoteAddr = addr
	}
	if agent != "" {
		req.Header.Set("User-Agent", agent)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

// signedIn is req as an auth-wrapped route sees it: name's account, through
// a token of kind.
func signedIn(req *http.Request, name, kind string) *http.Request {
	ctx := context.WithValue(req.Context(), userKey, metadb.User{Username: name})
	ctx = context.WithValue(ctx, tokenKey, metadb.Token{ID: "t1", Kind: kind})
	return req.WithContext(ctx)
}

func TestAuditFillsTheRequestsFields(t *testing.T) {
	f := newAuditFixture(t)
	share := &shareView{Share: metadb.Share{ID: "AbCdEfGhIjKlMnOp", Name: "Quarterly"}}
	file := &fileView{File: metadb.File{Path: "q1/report.pdf", Slug: "0f8fad5b-d9cb-469f-a165-70867728950e"}}

	// A device token, behind a trusted proxy: the listener has already put
	// the PROXY header's source in RemoteAddr, and a forwarding header is
	// not read.
	req := httptest.NewRequest("GET", "/api/shares", nil)
	req.RemoteAddr = "198.51.100.7:40000"
	req.Header.Set("X-Forwarded-For", "203.0.113.99")
	req.Header.Set("X-Real-IP", "203.0.113.98")
	long := strings.Repeat("a", 300)
	req.Header.Set("User-Agent", "Mozilla/5.0\x00  "+long)
	e := f.hd.auditEntry(signedIn(req, "alice", ""), auditlog.ActShareCreated, auditWhat{Share: share, File: file, Target: "bob"})
	if e.Address != "198.51.100.7" {
		t.Errorf("address %q, want the connection's source 198.51.100.7", e.Address)
	}
	if e.Agent != auditlog.CleanAgent(req.UserAgent()) || len(e.Agent) > auditlog.AgentMax || strings.ContainsAny(e.Agent, "\x00 ") {
		t.Errorf("agent %q, want the user agent cleaned and cut", e.Agent)
	}
	if e.ActorKind != auditlog.KindUser || e.Actor != "alice" || e.Via != auditlog.ViaToken || e.Visitor != "" {
		t.Errorf("signed-in entry %+v, want alice as a user, via token, no visitor", e)
	}
	if e.Action != auditlog.ActShareCreated || e.Result != "ok" || e.Target != "bob" {
		t.Errorf("entry %+v, want share-created, ok, target bob", e)
	}
	if e.ShareID != share.ID || e.ShareName != "Quarterly" || e.FilePath != "q1/report.pdf" || e.FileSlug != file.Slug {
		t.Errorf("entry %+v, want the share's and file's names copied", e)
	}

	// An app names itself.
	req = httptest.NewRequest("GET", "/api/shares", nil)
	req.Header.Set("User-Agent", "Go-http-client/1.1")
	req.Header.Set("X-HyperDrop-Client", "HyperDrop-macOS/1.9.0 (83)")
	if e := f.hd.auditEntry(signedIn(req, "alice", ""), auditlog.ActShareDeleted, auditWhat{}); e.Agent != "HyperDrop-macOS/1.9.0 (83)" {
		t.Errorf("agent %q, want the app's X-HyperDrop-Client", e.Agent)
	}

	// The web client's session.
	if e := f.hd.auditEntry(signedIn(req, "alice", metadb.TokenKindWeb), auditlog.ActShareDeleted, auditWhat{}); e.Via != auditlog.ViaWebSession {
		t.Errorf("via %q, want web-session", e.Via)
	}

	// An actor named in place of the request's account, and a refusal.
	if e := f.hd.auditEntry(signedIn(req, "alice", ""), auditlog.ActUserEdited, auditWhat{Actor: "carol", Result: "no-access"}); e.Actor != "carol" || e.Result != "no-access" {
		t.Errorf("entry %+v, want actor carol and result no-access", e)
	}

	// A public request: a visitor, by the first 16 hex characters of its
	// token.
	pub := httptest.NewRequest("GET", "/share/x", nil)
	pub.RemoteAddr = "192.0.2.44:5555"
	pub.Header.Set("User-Agent", "Safari")
	tok := f.hd.visitorToken(pub)
	e = f.hd.auditEntry(pub, auditlog.ActShareOpened, auditWhat{Share: share})
	if e.ActorKind != auditlog.KindVisitor || e.Actor != "" || e.Address != "192.0.2.44" || e.Agent != "Safari" {
		t.Errorf("public entry %+v, want a visitor from 192.0.2.44", e)
	}
	if want := hex.EncodeToString(tok[:])[:16]; e.Visitor != want {
		t.Errorf("visitor %q, want %q", e.Visitor, want)
	}

	// No request: the server, the directory or the operator.
	if e := f.hd.auditEntryBy(auditlog.KindSystem, auditlog.ActAuditGap, auditWhat{}); e.ActorKind != auditlog.KindSystem || e.Address != "" || e.Via != "" {
		t.Errorf("system entry %+v", e)
	}
	if e := f.hd.auditEntryBy(auditlog.KindOperator, auditlog.ActAuditOn, auditWhat{}); e.ActorKind != auditlog.KindOperator || e.Via != auditlog.ViaCLI {
		t.Errorf("operator entry %+v, want via cli", e)
	}

	// With the log on, h.audit queues the entry.
	if err := f.log.TurnOn(f.hd.auditEntryBy(auditlog.KindOperator, auditlog.ActAuditOn, auditWhat{})); err != nil {
		t.Fatal(err)
	}
	f.hd.audit(signedIn(req, "alice", ""), auditlog.ActShareRenamed, auditWhat{Share: share})
	got := f.waitFor(t, auditlog.ActShareRenamed)
	if last := got[len(got)-1]; last.Actor != "alice" || last.ShareName != "Quarterly" {
		t.Errorf("queued entry %+v", last)
	}
}

func TestAuditIsNothingWhenOff(t *testing.T) {
	f := newAuditFixture(t)
	built := 0
	f.hd.auditBuilt = func() { built++ }
	req := signedIn(httptest.NewRequest("GET", "/api/shares", nil), "alice", "")
	for range 100 {
		f.hd.audit(req, auditlog.ActShareCreated, auditWhat{})
		f.hd.audit(httptest.NewRequest("GET", "/share/x", nil), auditlog.ActShareOpened, auditWhat{})
		f.hd.auditBy(auditlog.KindSystem, auditlog.ActAuditGap, auditWhat{})
	}
	if built != 0 {
		t.Errorf("%d entries built with the log off, want none", built)
	}
	if f.fileExists(t) {
		t.Errorf("%s exists with the log off", auditlog.FileName)
	}
}

// auditOn turns h's audit log on, as the operator's command does.
func auditOn(t *testing.T, h *handler) {
	t.Helper()
	if err := h.auditLog.TurnOn(h.auditEntryBy(auditlog.KindOperator, auditlog.ActAuditOn, auditWhat{})); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.auditLog.Close)
}

// readerAt is who a public request for a.txt of the fixture's share id,
// on host with the bearer token (when set), the query and cookies, reads
// as, after the gate the route asks (visibleShareVia) and with the client
// credential resolved as serveFile resolves it on /download of a share
// whose links are off or that has a password; and the gate's outcome.
func (g grantFix) readerAt(t *testing.T, id, host, token, query string, cookies ...*http.Cookie) (reader, gateOutcome) {
	t.Helper()
	r, v, o := g.gated(t, id, host, token, query, cookies...)
	if o == gateMissing {
		return reader{}, o
	}
	v.client.get()
	return g.hd.readerOf(r, v), o
}

// gated is the request readerAt sends, the view the gate answers it with,
// carrying the client credential unresolved, and the gate's outcome.
func (g grantFix) gated(t *testing.T, id, host, token, query string, cookies ...*http.Cookie) (*http.Request, shareView, gateOutcome) {
	t.Helper()
	r := httptest.NewRequest("GET", "/download/"+id+"/"+g.slug+query, nil)
	r.Host = host
	r.SetPathValue("id", id)
	r.SetPathValue("path", g.slug)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	v, o := g.hd.visibleShareVia(r, g.hd.viewMeta)
	v.client = g.hd.clientFetchOnce(r, v, true)
	return r, v, o
}

// ticketQuery is a download ticket for a.txt of id, issued to token, as the
// query of the address it answers.
func (g grantFix) ticketQuery(t *testing.T, token, id string) string {
	t.Helper()
	path := ticketURL(t, g.h, token, id, g.slug)
	return path[strings.Index(path, "?"):]
}

func wantReader(t *testing.T, what string, got reader, o gateOutcome, want reader) {
	t.Helper()
	if o != gateVisible {
		t.Errorf("%s: the gate answered %v, want visible", what, o)
		return
	}
	if got != want {
		t.Errorf("%s reads as %+v, want %+v", what, got, want)
	}
}

func TestReaderOf(t *testing.T) {
	// A share whose links are off, shared with alice.
	g := newGrantFix(t, "", true)
	auditOn(t, g.hd)
	owner := reader{Owner: true}

	// The gate answers links-off to a bearer or a ticket; serveFile reads
	// past it on /download.
	r, _ := g.readerAt(t, g.id, hopFile, testToken, "")
	if r != owner {
		t.Errorf("the owner's bearer reads as %+v, want the owner", r)
	}
	r, _ = g.readerAt(t, g.id, hopFile, "", g.ticketQuery(t, testToken, g.id))
	if r != owner {
		t.Errorf("the owner's ticket reads as %+v, want the owner", r)
	}
	r, _ = g.readerAt(t, g.id, hopFile, g.aliceDevice, "")
	if want := (reader{Kind: auditlog.KindUser, Name: "alice", Via: auditlog.ViaToken}); r != want {
		t.Errorf("alice's bearer reads as %+v, want %+v", r, want)
	}
	r, _ = g.readerAt(t, g.id, hopFile, "", g.ticketQuery(t, g.aliceDevice, g.id))
	if want := (reader{Kind: auditlog.KindUser, Name: "alice", Via: auditlog.ViaTicket}); r != want {
		t.Errorf("alice's ticket reads as %+v, want %+v", r, want)
	}
	_, file := g.opened(t)
	r, o := g.readerAt(t, g.id, hopFile, "", "", file)
	wantReader(t, "alice's grant cookie", r, o, reader{Kind: auditlog.KindUser, Name: "alice", Via: auditlog.ViaGrant})

	// An account signed in to an /api route is that account, by how it
	// came.
	api := httptest.NewRequest("GET", "/api/shares/"+g.id+"/text", nil)
	v, _ := g.hd.visibleShareID(g.id, g.hd.viewMeta)
	if got, want := g.hd.readerOf(signedIn(api, "alice", metadb.TokenKindWeb), v), (reader{Kind: auditlog.KindUser, Name: "alice", Via: auditlog.ViaWebSession}); got != want {
		t.Errorf("alice's web session reads as %+v, want %+v", got, want)
	}
	if got := g.hd.readerOf(signedIn(api, metadb.DefaultAdminName, ""), v); got != owner {
		t.Errorf("the owner signed in reads as %+v, want the owner", got)
	}

	// The sign-in behind the cookie ends: the gate refuses, so nothing is
	// served and nothing is written.
	if out := g.req(t, "DELETE", "/api/web/session", g.session, ""); out.Code != http.StatusOK {
		t.Fatalf("sign out = %d %s", out.Code, out.Body)
	}
	r, o = g.readerAt(t, g.id, hopFile, "", "", file)
	if o != gateLinksOff {
		t.Errorf("a revoked grant cookie: the gate answered %v, want links-off", o)
	}
	// Nothing else names a reader of a share whose links are off: the
	// reader is none, never a visitor by a link, and writes nothing.
	if r != (reader{}) {
		t.Errorf("a revoked grant cookie on a links-off share reads as %+v, want none", r)
	}
	n := 0
	g.hd.auditBuilt = func() { n++ }
	lv, _ := g.hd.visibleShareID(g.id, g.hd.viewMeta)
	g.hd.auditTransfer(httptest.NewRequest("GET", "/download/x/y", nil), auditlog.ActFileDownloaded, lv, nil, r, nil)
	g.hd.auditBuilt = nil
	if n != 0 {
		t.Errorf("the reader of a revoked grant cookie built %d entries, want none", n)
	}

	// A share with a password and its links on: alice's grant cookie, then
	// the same cookie once her sign-in has ended, beside a share-password
	// cookie.
	p := newGrantFix(t, "s3cret-share", false)
	auditOn(t, p.hd)
	_, pfile := p.opened(t)
	r, o = p.readerAt(t, p.id, hopFile, "", "", pfile)
	wantReader(t, "alice's grant cookie on a password share", r, o, reader{Kind: auditlog.KindUser, Name: "alice", Via: auditlog.ViaGrant})
	unlock := browse(t, p.h, "POST", hopApp, "/unlock/"+p.id, "password=s3cret-share&next=/share/"+p.id)
	hop, _ := hopTarget(t, unlock, p.id)
	password := accessCookieOf(browse(t, p.h, "GET", hopFile, hop, ""), p.id)
	if password == nil {
		t.Fatal("the password hop set no cookie")
	}
	if out := p.req(t, "DELETE", "/api/web/session", p.session, ""); out.Code != http.StatusOK {
		t.Fatalf("sign out = %d %s", out.Code, out.Body)
	}
	visitor := reader{Kind: auditlog.KindVisitor, Via: auditlog.ViaLink}
	r, o = p.readerAt(t, p.id, hopFile, "", "", pfile, password)
	wantReader(t, "a revoked grant cookie beside a password cookie", r, o, visitor)
	r, o = p.readerAt(t, p.id, hopFile, "", "", password)
	wantReader(t, "a password cookie", r, o, visitor)
	r, o = p.readerAt(t, p.id, hopFile, "", "")
	wantReader(t, "nothing", r, o, visitor)

	// A grant cookie is not tried on a Live Share or an inbox: the gate
	// leaves it unproven, and the reader is a visitor by the link.
	q := newGrantFix(t, "s3cret-share", false)
	auditOn(t, q.hd)
	_, qfile := q.opened(t)
	req := httptest.NewRequest("GET", "/download/"+q.id+"/"+q.slug, nil)
	req.Host = hopFile
	req.AddCookie(qfile)
	v, _ = q.hd.visibleShareID(q.id, q.hd.viewMeta)
	if gv, _ := q.hd.withGrant(req, v, gateVisible); q.hd.readerOf(req, gv) != (reader{Kind: auditlog.KindUser, Name: "alice", Via: auditlog.ViaGrant}) {
		t.Fatal("the grant cookie does not name alice on the share itself")
	}
	for _, kind := range []string{"live", "inbox"} {
		w := v
		w.LiveShare, w.Inbox = kind == "live", kind == "inbox"
		gv, _ := q.hd.withGrant(req, w, gateVisible)
		if got := q.hd.readerOf(req, gv); got != visitor {
			t.Errorf("a grant cookie on a %s share reads as %+v, want a visitor by the link", kind, got)
		}
	}

	// A ticket serveFile did not spend (a share with its links on and no
	// password reads without one) is not spent for the log: the reader is
	// a visitor by the link, and the ticket is still live after.
	o2 := newGrantFix(t, "", false)
	auditOn(t, o2.hd)
	path := ticketURL(t, o2.h, o2.aliceDevice, o2.id, o2.slug)
	tr, tv, to := o2.gated(t, o2.id, hopFile, "", path[strings.Index(path, "?"):])
	if got := o2.hd.readerOf(tr, tv); to != gateVisible || got != visitor {
		t.Errorf("an unspent ticket reads as %+v (gate %v), want a visitor by the link", got, to)
	}
	ticket, _ := url.Parse(path)
	if _, live := o2.hd.tickets.peek(ticket.Query().Get("t"), o2.id, o2.slug, time.Now()); !live {
		t.Error("asking the reader spent the ticket")
	}

	// A named site grant on a share whose links are off names the account
	// whose grant cookie it was minted from.
	s := newGrantFix(t, "", false)
	auditOn(t, s.hd)
	sid := s.sitePage(t, "")
	setLinksOff(t, s.h, sid, true)
	addr, _ := s.open(t, sid, s.session)
	sfile, _ := s.hop(t, sid, addr)
	plain := browse(t, s.h, "GET", hopFile, "/site/"+sid+"/index.html", "", sfile)
	named := plain.Header().Get("Location")
	rest, ok := strings.CutPrefix(named, "/site/"+sid+"/")
	if plain.Code != http.StatusFound || !ok {
		t.Fatalf("the page with the grant cookie = %d %q, want 302 to a named grant's address", plain.Code, named)
	}
	ar := httptest.NewRequest("GET", "/site/"+sid+"/"+strings.TrimSuffix(rest, "index.html")+"style.css", nil)
	ar.Host = hopFile
	ar.Header.Set("Sec-Fetch-Dest", "style")
	ar.SetPathValue("id", sid)
	ar.SetPathValue("path", strings.TrimSuffix(rest, "index.html")+"style.css")
	av, ao := s.hd.visibleShareVia(ar, s.hd.viewMeta)
	_, holder, proven := s.hd.siteNamedAsset(httptest.NewRecorder(), ar, av)
	if ao != gateLinksOff || !proven {
		t.Fatalf("the named grant's stylesheet: gate %v, proven %v; want links-off and proven", ao, proven)
	}
	av.namedAsset, av.namedBy = true, holder
	if got, want := s.hd.readerOf(ar, av), (reader{Kind: auditlog.KindUser, Name: "alice", Via: auditlog.ViaGrant}); got != want {
		t.Errorf("a named site grant reads as %+v, want %+v", got, want)
	}

	// With the log off, nothing is asked.
	off := newGrantFix(t, "", false)
	built := httptest.NewRequest("GET", "/download/x/y", nil)
	built.Header.Set("Authorization", "Bearer "+testToken)
	ov, _ := off.hd.visibleShareID(off.id, off.hd.viewMeta)
	if got := off.hd.readerOf(built, ov); got != (reader{}) {
		t.Errorf("with the log off the reader is %+v, want none", got)
	}
}

// transferFix is an audit fixture with the log on, a share and a file the
// transfers name, and built counting the entries built.
type transferFix struct {
	auditFixture
	v     shareView
	f     *fileView
	built *int
}

func newTransferFix(t *testing.T) transferFix {
	t.Helper()
	f := newAuditFixture(t)
	if err := f.log.TurnOn(f.hd.auditEntryBy(auditlog.KindOperator, auditlog.ActAuditOn, auditWhat{})); err != nil {
		t.Fatal(err)
	}
	n := 0
	f.hd.auditBuilt = func() { n++ }
	return transferFix{
		auditFixture: f,
		v:            shareView{Share: metadb.Share{ID: "AbCdEfGhIjKlMnOp", Name: "Quarterly", Owner: "admin"}},
		f:            &fileView{File: metadb.File{Path: "q1/report.pdf", Slug: "0f8fad5b-d9cb-469f-a165-70867728950e", Size: 10_000}},
		built:        &n,
	}
}

// fileETag is the validator transferFix's file is served with.
const fileETag = `"v1"`

// send is one transfer of the fixture's file to a visitor at addr with the
// visitor cookie (when set) and the Range header (when set), answered by
// http.ServeContent through transferWriter, counting the entries it built.
func (x transferFix) send(addr, visitor, rng string, who reader) int {
	return x.serve(addr, visitor, "GET", who, func(r *http.Request) {
		if rng != "" {
			r.Header.Set("Range", rng)
		}
	})
}

// serve is send with the request's method and headers of edit's.
func (x transferFix) serve(addr, visitor, method string, who reader, edit func(*http.Request)) int {
	r := httptest.NewRequest(method, "/download/x/y", nil)
	r.RemoteAddr = addr
	if visitor != "" {
		r.AddCookie(&http.Cookie{Name: visitorCookie, Value: visitor})
	}
	edit(r)
	before := *x.built
	rec := httptest.NewRecorder()
	w := x.hd.transferWriter(rec, r, auditlog.ActFileDownloaded, x.v, x.f, who, nil)
	w.Header().Set("ETag", fileETag)
	body := strings.NewReader(strings.Repeat("x", int(x.f.Size)))
	http.ServeContent(w, r, "report.pdf", time.Unix(1_700_000_000, 0), body)
	return *x.built - before
}

func TestTheTransferRule(t *testing.T) {
	x := newTransferFix(t)
	visitor := reader{Kind: auditlog.KindVisitor, Via: auditlog.ViaLink}
	if n := x.send("192.0.2.1:1", "", "", visitor); n != 1 {
		t.Errorf("a whole transfer built %d entries, want 1", n)
	}
	if n := x.send("192.0.2.2:1", "", "bytes=0-", visitor); n != 1 {
		t.Errorf("bytes=0- built %d entries, want 1", n)
	}
	if n := x.send("192.0.2.3:1", "", "bytes=1000-", visitor); n != 0 {
		t.Errorf("bytes=1000- built %d entries, want none", n)
	}

	// The answer decides: whatever it sends from byte 0 is a transfer.
	for i, c := range []struct {
		what   string
		method string
		edit   func(*http.Request)
		want   int
	}{
		{"an empty range set", "GET", func(r *http.Request) { r.Header.Set("Range", "bytes=") }, 1},
		{"a range set of empty ranges", "GET", func(r *http.Request) { r.Header.Set("Range", "bytes=,") }, 1},
		{"blank ranges", "GET", func(r *http.Request) { r.Header.Set("Range", "bytes= , ") }, 1},
		{"a tail with a stale If-Range", "GET", func(r *http.Request) {
			r.Header.Set("Range", "bytes=1-")
			r.Header.Set("If-Range", `"stale"`)
		}, 1},
		{"a tail with a matching If-Range", "GET", func(r *http.Request) {
			r.Header.Set("Range", "bytes=1-")
			r.Header.Set("If-Range", fileETag)
		}, 0},
		{"two ranges, one from byte 0", "GET", func(r *http.Request) { r.Header.Set("Range", "bytes=0-0,5-9") }, 1},
		{"two ranges past byte 0", "GET", func(r *http.Request) { r.Header.Set("Range", "bytes=5-9,20-29") }, 0},
		{"a suffix reaching byte 0", "GET", func(r *http.Request) { r.Header.Set("Range", "bytes=-20000") }, 1},
		{"a suffix short of byte 0", "GET", func(r *http.Request) { r.Header.Set("Range", "bytes=-500") }, 0},
		{"a malformed range (416)", "GET", func(r *http.Request) { r.Header.Set("Range", "bytes=x-") }, 0},
		{"a range past the end (416)", "GET", func(r *http.Request) { r.Header.Set("Range", "bytes=99999-") }, 0},
		{"a HEAD", "HEAD", func(*http.Request) {}, 0},
		{"a conditional GET answered 304", "GET", func(r *http.Request) { r.Header.Set("If-None-Match", fileETag) }, 0},
	} {
		if n := x.serve("192.0.3."+strconv.Itoa(i)+":1", "", c.method, visitor, c.edit); n != c.want {
			t.Errorf("%s built %d entries, want %d", c.what, n, c.want)
		}
	}

	// The same reader, share, file and action within the window.
	x.clock.add(59 * time.Second)
	if n := x.send("192.0.2.1:2", "", "", visitor); n != 0 {
		t.Errorf("a repeat at 59 s built %d entries, want none", n)
	}
	x.clock.add(2 * time.Second)
	if n := x.send("192.0.2.1:3", "", "", visitor); n != 1 {
		t.Errorf("a repeat at 61 s built %d entries, want 1", n)
	}

	// Two visitors behind one address, each with its own cookie.
	a, b := strings.Repeat("A", 22), strings.Repeat("B", 22)
	if n := x.send("198.51.100.9:1", a, "", visitor) + x.send("198.51.100.9:2", b, "", visitor); n != 2 {
		t.Errorf("two visitors behind one address built %d entries, want 2", n)
	}
	if n := x.send("198.51.100.10:1", a, "", visitor); n != 0 {
		t.Errorf("a visitor moving address built %d entries, want none", n)
	}

	// An account is one reader wherever it reads from.
	alice := reader{Kind: auditlog.KindUser, Name: "alice", Via: auditlog.ViaToken}
	if n := x.send("192.0.2.50:1", "", "", alice) + x.send("192.0.2.51:1", "", "", alice); n != 1 {
		t.Errorf("one account from two addresses built %d entries, want 1", n)
	}

	// The owner writes none.
	if n := x.send("192.0.2.60:1", "", "", reader{Owner: true}); n != 0 {
		t.Errorf("the owner's read built %d entries, want none", n)
	}

	// The table is bounded: past its keys the oldest goes, and writes again.
	x.clock.add(time.Hour)
	if n := x.send("10.0.0.0:1", "", "", visitor); n != 1 {
		t.Fatalf("the first key built %d entries, want 1", n)
	}
	r := httptest.NewRequest("GET", "/download/x/y", nil)
	for i := 1; i < auditTransferKeys; i++ {
		r.RemoteAddr = "10." + strconv.Itoa(i>>16) + "." + strconv.Itoa(i>>8&255) + "." + strconv.Itoa(i&255) + ":1"
		x.hd.auditTransfer(r, auditlog.ActFileDownloaded, x.v, x.f, visitor, nil)
	}
	if n := x.hd.auditTransfers.len(); n != auditTransferKeys {
		t.Fatalf("the table holds %d keys, want %d", n, auditTransferKeys)
	}
	if n := x.send("10.0.0.0:2", "", "", visitor); n != 0 {
		t.Errorf("the first key in a full table built %d entries, want none", n)
	}
	if n := x.send("11.0.0.0:1", "", "", visitor); n != 1 {
		t.Errorf("a new key in a full table built %d entries, want 1", n)
	}
	if n := x.hd.auditTransfers.len(); n > auditTransferKeys {
		t.Errorf("the table holds %d keys, more than %d", n, auditTransferKeys)
	}
	if n := x.send("10.0.0.0:3", "", "", visitor); n != 1 {
		t.Errorf("the oldest key after it left the table built %d entries, want 1", n)
	}

	// The entry names the reader, and a visitor by its cookie.
	x.clock.add(time.Hour)
	req := httptest.NewRequest("GET", "/download/x/y", nil)
	req.RemoteAddr = "203.0.113.5:9"
	req.AddCookie(&http.Cookie{Name: visitorCookie, Value: a})
	e := x.hd.transferEntry(req, auditlog.ActFileDownloaded, x.v, x.f, visitor, nil)
	if e.ActorKind != auditlog.KindVisitor || e.Actor != "" || e.Via != auditlog.ViaLink || e.Address != "203.0.113.5" || len(e.Visitor) != auditVisitorLen {
		t.Errorf("a visitor's entry %+v", e)
	}
	if e.ShareID != x.v.ID || e.FileSlug != x.f.Slug || e.Action != auditlog.ActFileDownloaded {
		t.Errorf("a visitor's entry %+v, want the share, file and action", e)
	}
	e = x.hd.transferEntry(req, auditlog.ActFileViewed, x.v, x.f, reader{Kind: auditlog.KindUser, Name: "alice", Via: auditlog.ViaGrant}, nil)
	if e.ActorKind != auditlog.KindUser || e.Actor != "alice" || e.Via != auditlog.ViaGrant || e.Visitor != "" {
		t.Errorf("alice's entry %+v", e)
	}

	// Off, the table is emptied and nothing touches it.
	if err := x.hd.moveAuditLog(false, x.hd.auditEntryBy(auditlog.KindOperator, auditlog.ActAuditOff, auditWhat{})); err != nil {
		t.Fatal(err)
	}
	if n := x.hd.auditTransfers.len(); n != 0 {
		t.Errorf("the table holds %d keys with the log off, want none", n)
	}
	if n := x.send("192.0.2.99:1", "", "", visitor); n != 0 || x.hd.auditTransfers.len() != 0 {
		t.Errorf("with the log off a transfer built %d entries and left %d keys", n, x.hd.auditTransfers.len())
	}
}

// visitorCookieN is the nth visitor cookie in the minted shape.
func visitorCookieN(n int) string {
	s := strconv.Itoa(n)
	return strings.Repeat("v", 22-len(s)) + s
}

func TestTheTransferRuleBoundsTheVisitorsOfOneAddress(t *testing.T) {
	x := newTransferFix(t)
	visitor := reader{Kind: auditlog.KindVisitor, Via: auditlog.ViaLink}

	// One address with a fresh cookie on every request is told apart by its
	// first auditVisitorsPerAddress cookies; the rest are one reader.
	n := 0
	for i := range 100 {
		n += x.send("198.51.100.20:1", visitorCookieN(i), "", visitor)
	}
	if n != auditVisitorsPerAddress+1 {
		t.Errorf("one address with 100 cookies built %d entries, want %d", n, auditVisitorsPerAddress+1)
	}
	// An IPv6 address is its /64.
	n = 0
	for i := range 100 {
		n += x.send("[2001:db8:1:2::"+strconv.FormatInt(int64(i+1), 16)+"]:1", visitorCookieN(1000+i), "", visitor)
	}
	if n != auditVisitorsPerAddress+1 {
		t.Errorf("one /64 with 100 cookies built %d entries, want %d", n, auditVisitorsPerAddress+1)
	}
	// A cookie told apart is still its own reader, and another address has
	// its own count.
	if n := x.send("198.51.100.20:2", visitorCookieN(0), "", visitor); n != 0 {
		t.Errorf("the first cookie again built %d entries, want none", n)
	}
	if n := x.send("198.51.100.21:1", visitorCookieN(500), "", visitor); n != 1 {
		t.Errorf("another address's cookie built %d entries, want 1", n)
	}
	// Past the window the address counts afresh.
	x.clock.add(auditTransferWindow + time.Second)
	n = 0
	for i := range 100 {
		n += x.send("198.51.100.20:1", visitorCookieN(2000+i), "", visitor)
	}
	if n != auditVisitorsPerAddress+1 {
		t.Errorf("after the window, 100 cookies built %d entries, want %d", n, auditVisitorsPerAddress+1)
	}

	// The count is bounded at auditVisitorGroups addresses. Full of live
	// ones, a new address's cookies are one reader at once, so cycling
	// through more addresses than it holds tells no cookie apart.
	x.clock.add(time.Hour)
	addr := func(i int) string {
		return "10." + strconv.Itoa(i>>16) + "." + strconv.Itoa(i>>8&255) + "." + strconv.Itoa(i&255) + ":1"
	}
	for i := range auditVisitorGroups {
		r := httptest.NewRequest("GET", "/download/x/y", nil)
		r.RemoteAddr = addr(i)
		r.AddCookie(&http.Cookie{Name: visitorCookie, Value: visitorCookieN(10_000 + i)})
		x.hd.auditTransfer(r, auditlog.ActFileDownloaded, x.v, x.f, visitor, nil)
	}
	if n := x.hd.auditVisitors.len(); n != auditVisitorGroups {
		t.Fatalf("the visitor count holds %d addresses, want %d", n, auditVisitorGroups)
	}
	if n := x.send("11.0.0.1:1", visitorCookieN(90_000), "", visitor) + x.send("11.0.0.1:1", visitorCookieN(90_001), "", visitor); n != 1 {
		t.Errorf("two fresh cookies from a new address in a full count built %d entries, want 1", n)
	}
	if n := x.hd.auditVisitors.len(); n > auditVisitorGroups {
		t.Errorf("the visitor count holds %d addresses, more than %d", n, auditVisitorGroups)
	}
	// Once its addresses' windows pass, the count takes new ones again.
	x.clock.add(auditTransferWindow + time.Second)
	if n := x.send("11.0.0.2:1", visitorCookieN(90_002), "", visitor) + x.send("11.0.0.2:1", visitorCookieN(90_003), "", visitor); n != 2 {
		t.Errorf("two fresh cookies after the window built %d entries, want 2", n)
	}

	// Off, it is emptied.
	if err := x.hd.moveAuditLog(false, x.hd.auditEntryBy(auditlog.KindOperator, auditlog.ActAuditOff, auditWhat{})); err != nil {
		t.Fatal(err)
	}
	if n := x.hd.auditVisitors.len(); n != 0 {
		t.Errorf("the visitor count holds %d addresses with the log off, want none", n)
	}
}

func TestFirstByte(t *testing.T) {
	for _, c := range []struct {
		rng  string
		want bool
	}{
		{"", true},
		{"bytes=0-", true},
		{"bytes=0-99", true},
		{"bytes=5-", false},
		{"bytes=-500", false},
		{"bytes=0-0,5-9", true},
		{"bytes=5-9,0-0", true},
		{"garbage", false},
		{"bytes=x-", false},
		{"bytes=9-3", false},
		{"bytes=0-x", false},
		// http.ServeContent ignores a set with no range in it.
		{"bytes=", true},
		{"bytes=,", true},
		{"bytes= , ", true},
	} {
		r := httptest.NewRequest("GET", "/download/x/y", nil)
		if c.rng != "" {
			r.Header.Set("Range", c.rng)
		}
		if got := firstByte(r); got != c.want {
			t.Errorf("firstByte(Range %q) = %v, want %v", c.rng, got, c.want)
		}
	}
	// Any If-Range may send the whole body.
	r := httptest.NewRequest("GET", "/download/x/y", nil)
	r.Header.Set("Range", "bytes=5-")
	r.Header.Set("If-Range", `"v1"`)
	if !firstByte(r) {
		t.Error("firstByte with an If-Range = false, want true")
	}

	// With the length known, as http.ServeContent answers it.
	for _, c := range []struct {
		rng  string
		size int64
		want bool
	}{
		{"bytes=-500", 300, true},   // the whole file
		{"bytes=-500", 500, true},   // the whole file
		{"bytes=-500", 1000, false}, // its last 500 bytes
		{"bytes=5-", 0, true},       // an empty file ignores the header
		{"bytes=5000-", 1000, false},
		{"bytes=0-99,200-299", 1000, true},
		{"bytes=400-999,400-999", 1000, true},                   // more than the file: ignored
		{"bytes=1-1" + strings.Repeat(",1-1", 200), 1000, true}, // too many ranges: ignored
		{"garbage", 1000, false},
	} {
		r := httptest.NewRequest("GET", "/download/x/y", nil)
		r.Header.Set("Range", c.rng)
		if got := firstByteOf(r, c.size); got != c.want {
			t.Errorf("firstByteOf(Range %.40q, %d) = %v, want %v", c.rng, c.size, got, c.want)
		}
	}
}

// The zip parses Range and If-Range its own way; its answer decides.
func TestAZipAnswerDecidesTheFirstByte(t *testing.T) {
	g := newGrantFix(t, "", false)
	auditOn(t, g.hd)
	n := 0
	g.hd.auditBuilt = func() { n++ }
	v, _ := g.hd.visibleShareID(g.id, g.hd.viewMeta)
	visitor := reader{Kind: auditlog.KindVisitor, Via: auditlog.ViaLink}
	zip := func(i int, method string, edit func(*http.Request)) (*httptest.ResponseRecorder, int) {
		r := httptest.NewRequest(method, "/zip/"+g.id, nil)
		r.Host = hopFile
		r.RemoteAddr = "192.0.2." + strconv.Itoa(i) + ":1"
		edit(r)
		rec := httptest.NewRecorder()
		before := n
		g.h.ServeHTTP(g.hd.transferWriter(rec, r, auditlog.ActZipDownloaded, v, nil, visitor, nil), r)
		return rec, n - before
	}
	whole, c := zip(1, "GET", func(*http.Request) {})
	if whole.Code != http.StatusOK || c != 1 {
		t.Fatalf("the whole zip = %d and built %d entries, want 200 and 1", whole.Code, c)
	}
	etag := whole.Header().Get("ETag")
	for i, k := range []struct {
		what   string
		method string
		edit   func(*http.Request)
		status int
		want   int
	}{
		{"a tail", "GET", func(r *http.Request) { r.Header.Set("Range", "bytes=1-") }, http.StatusPartialContent, 0},
		{"a tail with its ETag", "GET", func(r *http.Request) {
			r.Header.Set("Range", "bytes=1-")
			r.Header.Set("If-Range", etag)
		}, http.StatusPartialContent, 0},
		{"a tail with a stale If-Range", "GET", func(r *http.Request) {
			r.Header.Set("Range", "bytes=1-")
			r.Header.Set("If-Range", `"stale"`)
		}, http.StatusOK, 1},
		{"a head from byte 0", "GET", func(r *http.Request) { r.Header.Set("Range", "bytes=0-10") }, http.StatusPartialContent, 1},
		{"a HEAD", "HEAD", func(*http.Request) {}, http.StatusOK, 0},
	} {
		rec, c := zip(10+i, k.method, k.edit)
		if rec.Code != k.status || c != k.want {
			t.Errorf("%s = %d and built %d entries, want %d and %d", k.what, rec.Code, c, k.status, k.want)
		}
	}
}
