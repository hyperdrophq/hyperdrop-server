package api

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

// auditFields are the settings document's audit log fields.
var auditFields = []string{"auditLog", "auditRetentionDays", "auditEntries", "auditBytes", "auditState",
	"auditRetentionEraseFrom", "auditRetentionChangedBy", "auditRetentionInEffectDays"}

func auditSettingsDoc(t *testing.T, h http.Handler) map[string]any {
	t.Helper()
	rec := doReq(t, h, "GET", "/api/server/settings", testToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/server/settings = %d %s", rec.Code, rec.Body)
	}
	doc := map[string]any{}
	unmarshal(t, rec, &doc)
	return doc
}

func TestAuditLogIsOffByDefault(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	createShare(t, f.h, "x")
	doc := auditSettingsDoc(t, f.h)
	for _, k := range auditFields {
		if v, ok := doc[k]; ok {
			t.Errorf("a fresh server's settings carry %s = %v", k, v)
		}
	}
	if f.fileExists(t) {
		t.Errorf("a fresh server has %s", auditlog.FileName)
	}
	if on, err := AuditLogOn(f.db); err != nil || on {
		t.Errorf("the switch reads %v, %v; want off", on, err)
	}
}

func TestTurningTheAuditLogOn(t *testing.T) {
	t.Parallel()
	// Without the step-up nothing moves and nothing is created.
	f := newAuditFixture(t)
	rec := doReqBare(t, f.h, "PATCH", "/api/server/settings", testToken, `{"auditLog":true}`)
	if rec.Code != http.StatusForbidden || errCode(t, rec.Body.String()) != "step-up-required" {
		t.Fatalf("without the step-up: %d %s, want 403 step-up-required", rec.Code, rec.Body)
	}
	if f.fileExists(t) || f.log.On() {
		t.Fatal("a refused request turned the log on")
	}
	if on, _ := AuditLogOn(f.db); on {
		t.Fatal("a refused request stored the switch")
	}

	rec = f.patchAudit(t, `{"auditLog":true}`, "198.51.100.20:1234", "Mozilla/5.0 (Macintosh)")
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH auditLog true = %d %s", rec.Code, rec.Body)
	}
	var out serverSettingsOut
	unmarshal(t, rec, &out)
	if !out.AuditLog || out.AuditRetentionDays != auditlog.RetentionDefault {
		t.Errorf("answer auditLog %v, auditRetentionDays %d; want true, %d", out.AuditLog, out.AuditRetentionDays, auditlog.RetentionDefault)
	}
	if !f.fileExists(t) {
		t.Fatalf("no %s after turning the log on", auditlog.FileName)
	}
	if on, err := AuditLogOn(f.db); err != nil || !on {
		t.Errorf("the stored switch reads %v, %v; want on", on, err)
	}
	got := f.entries(t)
	if len(got) == 0 {
		t.Fatal("the file holds no entry")
	}
	first := got[0]
	if first.Action != auditlog.ActAuditOn || first.ActorKind != auditlog.KindUser || first.Actor != metadb.DefaultAdminName ||
		first.Address != "198.51.100.20" || first.Agent != "Mozilla/5.0 (Macintosh)" || first.Via != auditlog.ViaToken {
		t.Errorf("first entry %+v, want audit-on by the admin from 198.51.100.20 with their agent", first)
	}

	// On again: no second audit-on.
	if rec := f.patchAudit(t, `{"auditLog":true}`, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("PATCH auditLog true again = %d %s", rec.Code, rec.Body)
	}
	n := 0
	for _, e := range f.entries(t) {
		if e.Action == auditlog.ActAuditOn {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d audit-on entries after turning it on twice, want 1", n)
	}
}

func TestTurningItOff(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	if rec := f.patchAudit(t, `{"auditLog":true}`, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("on: %d %s", rec.Code, rec.Body)
	}
	req := signedIn(httptest.NewRequest("GET", "/api/shares", nil), "alice", "")
	f.hd.audit(req, auditlog.ActShareCreated, auditWhat{})
	rec := f.patchAudit(t, `{"auditLog":false}`, "198.51.100.21:1", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("off: %d %s", rec.Code, rec.Body)
	}
	var out serverSettingsOut
	unmarshal(t, rec, &out)
	if out.AuditLog || out.AuditState != "" {
		t.Errorf("answer auditLog %v, auditState %q after off", out.AuditLog, out.AuditState)
	}
	if _, ok, err := f.db.Setting(auditLogKey); err != nil || ok {
		t.Errorf("the switch's row after off: present %v, %v", ok, err)
	}
	got := f.entries(t)
	last := got[len(got)-1]
	if last.Action != auditlog.ActAuditOff || last.Actor != metadb.DefaultAdminName || last.Address != "198.51.100.21" {
		t.Errorf("last entry %+v, want audit-off by the admin", last)
	}
	// The entry accepted while on is written before audit-off.
	seen := map[string]bool{}
	for _, e := range got {
		seen[e.Action] = true
	}
	if !seen[auditlog.ActAuditOn] || !seen[auditlog.ActShareCreated] {
		t.Errorf("entries %+v, want audit-on and share-created kept", got)
	}
	// Nothing after the answer is written.
	for range 10 {
		f.hd.audit(req, auditlog.ActShareDeleted, auditWhat{})
	}
	f.hd.auditBy(auditlog.KindSystem, auditlog.ActAuditGap, auditWhat{})
	f.log.FlushNow()
	if after := f.entries(t); len(after) != len(got) {
		t.Errorf("%d entries after off, want %d: %+v", len(after), len(got), after[len(got):])
	}
	if !f.fileExists(t) {
		t.Error("turning the log off removed its file")
	}
}

func TestRetention(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	for _, d := range []int{29, 3651} {
		rec := doReq(t, f.h, "PATCH", "/api/server/settings", testToken, `{"auditRetentionDays":`+strconv.Itoa(d)+`}`)
		if rec.Code != http.StatusBadRequest || errCode(t, rec.Body.String()) != "invalid" {
			t.Errorf("retention %d: %d %s, want 400 invalid", d, rec.Code, rec.Body)
		}
	}
	// Off with no file: refused, and no file made.
	rec := doReq(t, f.h, "PATCH", "/api/server/settings", testToken, `{"auditRetentionDays":90}`)
	if rec.Code != http.StatusConflict || errCode(t, rec.Body.String()) != "audit-log-off" {
		t.Fatalf("retention while off with no entries: %d %s, want 409 audit-log-off", rec.Code, rec.Body)
	}
	if f.fileExists(t) {
		t.Fatal("a refused retention created the file")
	}
	if _, ok, _ := f.db.Setting(auditRetentionKey); ok {
		t.Fatal("a refused retention was stored")
	}

	if rec := f.patchAudit(t, `{"auditLog":true}`, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("on: %d %s", rec.Code, rec.Body)
	}
	rec = doReq(t, f.h, "PATCH", "/api/server/settings", testToken, `{"auditRetentionDays":90}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("retention 90: %d %s", rec.Code, rec.Body)
	}
	var out serverSettingsOut
	unmarshal(t, rec, &out)
	// 90 lowers the default: it waits, and the default stays in effect.
	if out.AuditRetentionDays != 90 || out.AuditRetentionEraseFrom == nil || out.AuditRetentionChangedBy != metadb.DefaultAdminName {
		t.Errorf("answer auditRetentionDays %d, eraseFrom %v, changedBy %q; want 90 pending by the admin",
			out.AuditRetentionDays, out.AuditRetentionEraseFrom, out.AuditRetentionChangedBy)
	}
	if got := retentionInEffect(t, f.db, time.Now()); got != auditlog.RetentionDefault {
		t.Errorf("retention in effect %d, want %d", got, auditlog.RetentionDefault)
	}
	got := f.waitFor(t, auditlog.ActAuditRetention)
	for _, e := range got {
		if e.Action != auditlog.ActAuditRetention {
			continue
		}
		b, _ := json.Marshal(e.Detail)
		want, _ := json.Marshal(map[string]any{"days": 90, "eraseFrom": out.AuditRetentionEraseFrom})
		if string(b) != string(want) || e.Actor != metadb.DefaultAdminName {
			t.Errorf("audit-retention entry %+v detail %s, want %s by the admin", e, b, want)
		}
	}

	// Off with old entries: stored.
	if rec := f.patchAudit(t, `{"auditLog":false}`, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("off: %d %s", rec.Code, rec.Body)
	}
	rec = doReq(t, f.h, "PATCH", "/api/server/settings", testToken, `{"auditRetentionDays":120}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("retention while off with entries: %d %s", rec.Code, rec.Body)
	}
	if got := retentionInEffect(t, f.db, time.Now()); got != auditlog.RetentionDefault {
		t.Errorf("retention in effect %d, want %d", got, auditlog.RetentionDefault)
	}
	doc := auditSettingsDoc(t, f.h)
	if doc["auditRetentionDays"] != float64(120) || doc["auditRetentionEraseFrom"] == nil || doc["auditEntries"] == nil || doc["auditBytes"] == nil {
		t.Errorf("settings while off with a file: %v", doc)
	}
	if _, ok := doc["auditLog"]; ok {
		t.Errorf("settings while off carry auditLog: %v", doc)
	}
}

// A switch that cannot be moved in time answers an error rather than
// holding the request.
func TestTheSwitchDoesNotHoldARequest(t *testing.T) {
	f := newAuditFixture(t)
	was := auditSwitchWait
	auditSwitchWait = 100 * time.Millisecond
	t.Cleanup(func() { auditSwitchWait = was })
	f.hd.auditSwitch <- struct{}{} // a switch still being moved
	start := time.Now()
	rec := f.patchAudit(t, `{"auditLog":true}`, "", "")
	if rec.Code != http.StatusServiceUnavailable || errCode(t, rec.Body.String()) != "audit-log-unavailable" {
		t.Fatalf("PATCH while the switch is held: %d %s, want 503 audit-log-unavailable", rec.Code, rec.Body)
	}
	if msg := errMessage(t, rec.Body.String()); msg != errAuditSwitchWaiting.Error() || !strings.Contains(msg, "nothing was changed") {
		t.Fatalf("a change that never started says %q, want that nothing was changed", msg)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the request waited %s", took)
	}
	<-f.hd.auditSwitch
}

func TestABrokenAuditFileStopsNothing(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		break_ func(t *testing.T, path string)
	}{
		{"random bytes", func(t *testing.T, path string) {
			b := make([]byte, 4096)
			if _, err := rand.Read(b); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"unreadable", func(t *testing.T, path string) {
			if os.Geteuid() == 0 {
				t.Skip("running as root, where a mode stops nothing")
			}
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newAuditFixtureWith(t, func(dir string, db *metadb.DB) {
				if err := SetAuditLogSwitch(db, true, time.Now()); err != nil {
					t.Fatal(err)
				}
				c.break_(t, filepath.Join(dir, auditlog.FileName))
			})
			if !f.log.On() {
				t.Fatal("a broken file left the log off; it is on and failing")
			}
			if rec := doReq(t, f.h, "GET", "/api/health", "", ""); rec.Code != http.StatusOK {
				t.Fatalf("health = %d", rec.Code)
			}
			id := createShare(t, f.h, "broken")
			uploadFile(t, f.h, testToken, id, "a.txt", "hello")
			sh := doReq(t, f.h, "GET", "/share/"+id, "", "")
			view := doReq(t, f.h, "GET", sh.Header().Get("Location"), "", "")
			if view.Code != http.StatusOK || view.Body.String() != "hello" {
				t.Fatalf("view = %d %q", view.Code, view.Body)
			}
			req := signedIn(httptest.NewRequest("GET", "/api/shares", nil), "alice", "")
			for range 50 {
				f.hd.audit(req, auditlog.ActShareCreated, auditWhat{})
			}
			if doc := auditSettingsDoc(t, f.h); doc["auditLog"] != true {
				t.Errorf("settings %v, want auditLog true", doc)
			}
			f.clock.add(auditlog.FailingAfter + time.Minute)
			doc := auditSettingsDoc(t, f.h)
			if doc["auditState"] != auditlog.StateFailing {
				t.Errorf("settings past FailingAfter: %v, want auditState failing", doc)
			}
			if !strings.Contains(doReq(t, f.h, "GET", "/api/health", "", "").Body.String(), "version") {
				t.Error("health stopped answering")
			}
		})
	}
}

// lockAuditFile holds dir's audit.db write lock, as a stalled writer would,
// until release; every write the log tries waits on it. Taking the lock
// waits for a write of the log's own that is under way: its writer settles
// a new file's order record on its first cycle.
func lockAuditFile(t *testing.T, dir string) (release func()) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, auditlog.FileName)+"?_pragma=busy_timeout(15000)")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release = func() {
		once.Do(func() {
			_, _ = conn.ExecContext(ctx, "ROLLBACK") // the lock is gone with the connection either way
			conn.Close()
			db.Close()
		})
	}
	t.Cleanup(release)
	return release
}

// withSwitchWait sets auditSwitchWait to d until restore is called or t ends.
func withSwitchWait(t *testing.T, d time.Duration) (restore func()) {
	was := auditSwitchWait
	auditSwitchWait = d
	restore = func() { auditSwitchWait = was }
	t.Cleanup(restore)
	return restore
}

// countActions answers how many of entries have action.
func countActions(entries []auditlog.Entry, action string) int {
	n := 0
	for _, e := range entries {
		if e.Action == action {
			n++
		}
	}
	return n
}

// waitUntil fails t unless cond holds within 15 s.
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within 15 s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// The settings document never opens the audit file: an administrator's
// status read answers while the file's writer is stalled.
func TestTheSettingsReadNeverWaitsOnTheAuditFile(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	if rec := f.patchAudit(t, `{"auditLog":true}`, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("on: %d %s", rec.Code, rec.Body)
	}
	release := lockAuditFile(t, f.dir)
	start := time.Now()
	doc := auditSettingsDoc(t, f.h)
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("GET /api/server/settings took %s with the audit file stalled", took)
	}
	if doc["auditLog"] != true || doc["auditEntries"] != float64(1) || doc["auditBytes"] == nil {
		t.Errorf("settings with the file stalled: %v, want the log on with 1 entry and its size", doc)
	}
	release()
}

// Turning off deletes the stored switch before the log writes audit-off, so
// a server stopped between the two comes back off.
func TestTurningOffStoresTheSwitchFirst(t *testing.T) {
	f := newAuditFixture(t)
	if rec := f.patchAudit(t, `{"auditLog":true}`, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("on: %d %s", rec.Code, rec.Body)
	}
	usualWait := withSwitchWait(t, 200*time.Millisecond)
	release := lockAuditFile(t, f.dir)
	rec := f.patchAudit(t, `{"auditLog":false}`, "", "")
	usualWait()
	if rec.Code != http.StatusServiceUnavailable || errCode(t, rec.Body.String()) != "audit-log-unavailable" {
		t.Fatalf("off with the file stalled: %d %s, want 503 audit-log-unavailable", rec.Code, rec.Body)
	}
	if msg := errMessage(t, rec.Body.String()); msg != errAuditBusy.Error() || !strings.Contains(msg, "goes on") {
		t.Fatalf("a change under way says %q, want that it goes on", msg)
	}
	if on, err := AuditLogOn(f.db); err != nil || on {
		t.Fatalf("the stored switch while audit-off waits: %v, %v; want off", on, err)
	}
	release()
	waitUntil(t, "audit-off is written", func() bool { return countActions(f.entries(t), auditlog.ActAuditOff) == 1 })
	if f.log.On() {
		t.Fatal("the log is on after audit-off")
	}
	got := f.entries(t)
	if got[len(got)-1].Action != auditlog.ActAuditOff {
		t.Fatalf("last entry %+v, want audit-off", got[len(got)-1])
	}

	// A server that stops between the two comes back off, and its file
	// ends with audit-off.
	g := newAuditFixture(t)
	if rec := g.patchAudit(t, `{"auditLog":true}`, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("on: %d %s", rec.Code, rec.Body)
	}
	if err := SetAuditLogSwitch(g.db, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	g.log.Close() // the process ends before TurnOff
	l := auditlog.New(auditlog.Options{Dir: g.dir})
	t.Cleanup(l.Close)
	on, err := AuditLogOn(g.db)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Start(on, auditlog.KindOperator)
	if l.On() {
		t.Fatal("the restarted log is on")
	}
	got = g.entries(t)
	if last := got[len(got)-1]; last.Action != auditlog.ActAuditOff {
		t.Fatalf("after the restart the file ends with %+v, want audit-off", last)
	}
}

// A turn on that outlives its request's 503 completes, and a retry answers
// 200 without a second audit-on.
func TestAMoveOutlivesItsAnswer(t *testing.T) {
	f := newAuditFixtureWith(t, func(dir string, _ *metadb.DB) {
		s, err := auditlog.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	})
	usualWait := withSwitchWait(t, 200*time.Millisecond)
	release := lockAuditFile(t, f.dir)
	rec := f.patchAudit(t, `{"auditLog":true}`, "", "")
	usualWait()
	if rec.Code != http.StatusServiceUnavailable || errCode(t, rec.Body.String()) != "audit-log-unavailable" {
		t.Fatalf("on with the file stalled: %d %s, want 503 audit-log-unavailable", rec.Code, rec.Body)
	}
	if on, err := AuditLogOn(f.db); err != nil || !on {
		t.Fatalf("the stored switch while audit-on waits: %v, %v; want on", on, err)
	}
	if f.log.On() {
		t.Fatal("the log records before audit-on is written")
	}
	release()
	waitUntil(t, "the settings show the log on", func() bool { return auditSettingsDoc(t, f.h)["auditLog"] == true })
	if n := countActions(f.entries(t), auditlog.ActAuditOn); n != 1 {
		t.Fatalf("%d audit-on entries, want 1", n)
	}
	if rec := f.patchAudit(t, `{"auditLog":true}`, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("retry: %d %s, want 200", rec.Code, rec.Body)
	}
	if n := countActions(f.entries(t), auditlog.ActAuditOn); n != 1 {
		t.Fatalf("%d audit-on entries after the retry, want 1", n)
	}
}
