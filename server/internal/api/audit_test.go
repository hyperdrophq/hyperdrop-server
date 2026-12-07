package api

import (
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
