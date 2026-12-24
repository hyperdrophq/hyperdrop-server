package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"hyperdrop/core/auditnotice"
	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

func retentionDB(t *testing.T) *metadb.DB {
	t.Helper()
	db, err := metadb.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func mustSetRetention(t *testing.T, db *metadb.DB, days int, by string, now time.Time) (*auditRetentionPending, bool) {
	t.Helper()
	p, changed, err := setAuditRetentionAt(db, days, by, now)
	if err != nil {
		t.Fatal(err)
	}
	return p, changed
}

func storedRetentionRow(t *testing.T, db *metadb.DB, key string) (string, bool) {
	t.Helper()
	v, ok, err := db.Setting(key)
	if err != nil {
		t.Fatal(err)
	}
	return v, ok
}

// retentionAt is auditRetentionAt, failing t on a read error.
func retentionAt(t *testing.T, db *metadb.DB, now time.Time) (int, *auditRetentionPending) {
	t.Helper()
	d, p, err := auditRetentionAt(db, now)
	if err != nil {
		t.Fatal(err)
	}
	return d, p
}

// retentionInEffect is AuditRetentionAt, failing t on a read error.
func retentionInEffect(t *testing.T, db *metadb.DB, now time.Time) int {
	t.Helper()
	d, err := AuditRetentionAt(db, now)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

var retentionT0 = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

func TestALoweredRetentionWaitsSevenDaysBeforeItTakesEffect(t *testing.T) {
	t.Parallel()
	db := retentionDB(t)
	p, changed := mustSetRetention(t, db, 30, "boss", retentionT0)
	if !changed || p == nil || p.Days != 30 || p.By != "boss" || !p.EraseFrom.Equal(retentionT0.Add(auditlog.RetentionDelay)) {
		t.Fatalf("pending %+v, changed %v", p, changed)
	}
	if v, ok := storedRetentionRow(t, db, auditRetentionKey); ok {
		t.Fatalf("a lowering wrote the retention in effect: %q", v)
	}
	before := p.EraseFrom.Add(-time.Second)
	if d, pending := retentionAt(t, db, before); d != auditlog.RetentionDefault || pending == nil || pending.Days != 30 {
		t.Fatalf("a second before: %d, %+v", d, pending)
	}
	if d := retentionInEffect(t, db, p.EraseFrom); d != 30 {
		t.Fatalf("at the erase-from time: %d, want 30", d)
	}
	if v, ok := storedRetentionRow(t, db, auditRetentionKey); !ok || v != "30" {
		t.Fatalf("the retention in effect reads %q, %v once applied", v, ok)
	}
	if _, ok := storedRetentionRow(t, db, auditRetentionPendingKey); ok {
		t.Fatal("the pending row outlived its application")
	}
	if d, pending := retentionAt(t, db, before); d != 30 || pending != nil {
		t.Fatalf("applied is applied: %d, %+v", d, pending)
	}
}

func TestRaisingOrKeepingTheRetentionTakesEffectAtOnceAndClearsALowering(t *testing.T) {
	t.Parallel()
	db := retentionDB(t)
	if p, changed := mustSetRetention(t, db, 400, "boss", retentionT0); p != nil || !changed {
		t.Fatalf("raising: %+v, %v", p, changed)
	}
	if d := retentionInEffect(t, db, retentionT0); d != 400 {
		t.Fatalf("raised to %d, want 400", d)
	}
	mustSetRetention(t, db, 60, "boss", retentionT0)
	if p, changed := mustSetRetention(t, db, 500, "root2", retentionT0.Add(time.Hour)); p != nil || !changed {
		t.Fatalf("raising over a lowering: %+v, %v", p, changed)
	}
	if d, pending := retentionAt(t, db, retentionT0.Add(30*24*time.Hour)); d != 500 || pending != nil {
		t.Fatalf("after the raise: %d, %+v", d, pending)
	}
	mustSetRetention(t, db, 60, "boss", retentionT0)
	if p, changed := mustSetRetention(t, db, 500, "root2", retentionT0.Add(time.Hour)); p != nil || !changed {
		t.Fatalf("the value in effect over a lowering: %+v, %v", p, changed)
	}
	if d, pending := retentionAt(t, db, retentionT0.Add(30*24*time.Hour)); d != 500 || pending != nil {
		t.Fatalf("after keeping it: %d, %+v", d, pending)
	}
	if _, changed := mustSetRetention(t, db, 500, "boss", retentionT0); changed {
		t.Fatal("choosing the retention in effect again changed it")
	}
}

func TestAnotherLowerValueRestartsTheWait(t *testing.T) {
	t.Parallel()
	db := retentionDB(t)
	first, _ := mustSetRetention(t, db, 90, "boss", retentionT0)
	later := retentionT0.Add(3 * 24 * time.Hour)
	same, changed := mustSetRetention(t, db, 90, "root2", later)
	if changed || same == nil || !same.EraseFrom.Equal(first.EraseFrom) || same.By != "boss" {
		t.Fatalf("the pending value again: %+v, %v", same, changed)
	}
	second, changed := mustSetRetention(t, db, 30, "root2", later)
	if !changed || second.Days != 30 || second.By != "root2" || !second.EraseFrom.Equal(later.Add(auditlog.RetentionDelay)) {
		t.Fatalf("replaced: %+v, %v", second, changed)
	}
	if d := retentionInEffect(t, db, first.EraseFrom); d != auditlog.RetentionDefault {
		t.Fatalf("at the first erase-from time: %d, want the default kept", d)
	}
	if d := retentionInEffect(t, db, second.EraseFrom); d != 30 {
		t.Fatalf("at the second: %d, want 30", d)
	}
}

// A pending row is bound to the retention in effect it lowered: once the
// retention in effect is no longer its From, the row is dropped, and so is one
// that cannot be read.
func TestALoweringOvertakenByAnotherWriteIsDropped(t *testing.T) {
	t.Parallel()
	db := retentionDB(t)
	mustSetRetention(t, db, 30, "boss", retentionT0)
	if err := db.SetSetting(auditRetentionKey, "200"); err != nil {
		t.Fatal(err)
	}
	if d, pending := retentionAt(t, db, retentionT0.Add(30*24*time.Hour)); d != 200 || pending != nil {
		t.Fatalf("overtaken: %d, %+v", d, pending)
	}
	if _, ok := storedRetentionRow(t, db, auditRetentionPendingKey); ok {
		t.Fatal("the overtaken row was kept")
	}
	if err := db.SetSetting(auditRetentionPendingKey, "{not json"); err != nil {
		t.Fatal(err)
	}
	if d, pending := retentionAt(t, db, retentionT0); d != 200 || pending != nil {
		t.Fatalf("unreadable: %d, %+v", d, pending)
	}
}

// The prune reads the retention in effect at its own clock: entries older than
// the lowered retention stay until its erase-from time, and go after it.
func TestThePruneKeepsEntriesUntilALoweredRetentionTakesEffect(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	db, err := metadb.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	clock := &auditClock{t: retentionT0}
	s, err := auditlog.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append([]auditlog.Entry{{At: retentionT0.Add(-100 * 24 * time.Hour), ActorKind: auditlog.KindSystem,
		Action: auditlog.ActSignIn, Target: "old"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	mustSetRetention(t, db, 60, "boss", retentionT0)
	l := auditlog.New(auditlog.Options{Dir: dir, Now: clock.now,
		Retention: func(now time.Time) (int, error) { return AuditRetentionAt(db, now) }})
	t.Cleanup(l.Close)
	if err := l.Start(true, auditlog.KindOperator); err != nil {
		t.Fatal(err)
	}
	holdsOld := func() bool {
		l.FlushNow()
		l.FlushNow()
		r, err := l.Reader()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		got, _, err := r.Query(auditlog.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range got {
			if e.Target == "old" {
				return true
			}
		}
		return false
	}
	if !holdsOld() {
		t.Fatal("the prune erased by the pending retention at once")
	}
	clock.add(auditlog.RetentionDelay - time.Hour)
	if !holdsOld() {
		t.Fatal("the prune erased by the pending retention an hour early")
	}
	clock.add(time.Hour)
	if holdsOld() {
		t.Fatal("the prune kept the entry once the lowered retention took effect")
	}
}

func TestSettingsAnswerALoweringWhileItWaits(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	if rec := f.patchAudit(t, `{"auditLog":true,"auditRetentionDays":30}`, "", ""); rec.Code != 200 {
		t.Fatalf("lowering: %d %s", rec.Code, rec.Body)
	}
	doc := auditSettingsDoc(t, f.h)
	at, err := time.Parse(time.RFC3339, doc["auditRetentionEraseFrom"].(string))
	if err != nil || doc["auditRetentionDays"] != float64(30) || doc["auditRetentionChangedBy"] != metadb.DefaultAdminName ||
		doc["auditRetentionInEffectDays"] != float64(auditlog.RetentionDefault) {
		t.Fatalf("pending: %v (%v)", doc, err)
	}
	if d := time.Until(at); d < auditlog.RetentionDelay-time.Minute || d > auditlog.RetentionDelay {
		t.Fatalf("erase-from %v is %v away", at, d)
	}
	if rec := f.patchAudit(t, `{"auditRetentionDays":365}`, "", ""); rec.Code != 200 {
		t.Fatalf("keeping: %d %s", rec.Code, rec.Body)
	}
	doc = auditSettingsDoc(t, f.h)
	_, erase := doc["auditRetentionEraseFrom"]
	_, by := doc["auditRetentionChangedBy"]
	_, inEffect := doc["auditRetentionInEffectDays"]
	if doc["auditRetentionDays"] != float64(365) || erase || by || inEffect {
		t.Fatalf("after keeping the retention in effect: %v", doc)
	}
}

// retentionRig is auditRig's admins and user, with a lowering by the seeded
// admin pending.
func retentionRig(t *testing.T) *pushRig {
	t.Helper()
	r := domainChangeRig(t)
	if _, _, err := setAuditRetentionAt(r.hd.db, 30, metadb.DefaultAdminName, time.Now()); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestPushALoweredRetentionIsToldToTheOtherAdminsOnce(t *testing.T) {
	r := retentionRig(t)
	sent := r.pass()
	if len(sent) != 1 {
		t.Fatalf("sent %d, want the other admin's one device", len(sent))
	}
	if tags := tagsOf(r, sent); !tags["entry-b"] || tags["entry-a"] || tags["entry-1"] {
		t.Fatalf("sent to %v, want only the other admin", tags)
	}
	p, err := r.hd.pendingAuditRetention()
	if err != nil {
		t.Fatal(err)
	}
	want := auditnotice.RetentionLowered(metadb.DefaultAdminName, 30, p.EraseFrom.In(time.Local))
	if m := r.open(sent[0]); m.Kind != "auditRetention" || m.Title != want.Title || m.Body != want.Body {
		t.Fatalf("message %+v", m)
	}
	if again := r.pass(); len(again) != 0 {
		t.Fatalf("a lowering was pushed twice (%d)", len(again))
	}
	if again := r.passOf(r.restart()); len(again) != 0 {
		t.Fatalf("a restart pushed the lowering again (%d)", len(again))
	}
	// root2 lowers it further: a new change, told to the seeded admin.
	if _, _, err := setAuditRetentionAt(r.hd.db, 60, "root2", time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if tags := tagsOf(r, r.pass()); len(tags) != 1 || !tags["entry-a"] {
		t.Fatalf("the replacing lowering went to %v", tags)
	}
	// Kept as it is: nothing waits and nothing is sent.
	if _, _, err := setAuditRetentionAt(r.hd.db, auditlog.RetentionDefault, "root2", time.Now()); err != nil {
		t.Fatal(err)
	}
	if sent := r.pass(); len(sent) != 0 {
		t.Fatalf("a cleared lowering pushed %d", len(sent))
	}
}

func TestPushALoweredRetentionIsRecordedBeforeItIsSent(t *testing.T) {
	r := retentionRig(t)
	r.hd.push.setState = func(owner, kind, value string) error {
		if kind == pushStateAuditRetain {
			return errors.New("disk full")
		}
		return r.hd.db.SetPushState(owner, kind, value)
	}
	if sent := r.pass(); len(sent) != 0 {
		t.Fatalf("pushed %d though the memory could not be written", len(sent))
	}
	r.hd.push.setState = r.hd.db.SetPushState
	if sent := r.pass(); len(sent) != 1 {
		t.Fatalf("once recorded, sent %d", len(sent))
	}
}

// Two lowerings within one second are two changes: the second is told too.
func TestPushTwoLoweringsInOneSecondAreBothTold(t *testing.T) {
	r := domainChangeRig(t)
	at := time.Now().Truncate(time.Second)
	if _, _, err := setAuditRetentionAt(r.hd.db, 60, metadb.DefaultAdminName, at); err != nil {
		t.Fatal(err)
	}
	if tags := tagsOf(r, r.pass()); len(tags) != 1 || !tags["entry-b"] {
		t.Fatalf("the first lowering went to %v", tags)
	}
	if _, _, err := setAuditRetentionAt(r.hd.db, 30, "root2", at.Add(500*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if tags := tagsOf(r, r.pass()); len(tags) != 1 || !tags["entry-a"] {
		t.Fatalf("the second lowering, in the same second, went to %v", tags)
	}
}

// A settings read that fails is an error, never the default retention: the
// default would erase entries a longer retention keeps and hide a lowering
// that waits.
func TestAnUnreadableRetentionIsAnError(t *testing.T) {
	t.Parallel()
	db := retentionDB(t)
	mustSetRetention(t, db, auditlog.RetentionMax, "boss", retentionT0)
	mustSetRetention(t, db, 30, "boss", retentionT0)
	db.Close()
	if d, p, err := auditRetentionAt(db, retentionT0); err == nil {
		t.Fatalf("auditRetentionAt answered %d, %+v and no error", d, p)
	}
	if d, err := AuditRetentionAt(db, retentionT0); err == nil {
		t.Fatalf("AuditRetentionAt answered %d and no error", d)
	}
	if _, _, err := setAuditRetentionAt(db, 60, "boss", retentionT0); err == nil {
		t.Fatal("a change was made over a retention that could not be read")
	}
}

// The settings document is not answered with a retention it could not read.
func TestTheSettingsAnswerAnUnreadableRetentionAsAnError(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	if rec := f.patchAudit(t, `{"auditLog":true}`, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("on: %d %s", rec.Code, rec.Body)
	}
	f.db.Close()
	rec := httptest.NewRecorder()
	f.hd.writeSettings(rec)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("settings over an unreadable retention = %d %s, want 500", rec.Code, rec.Body)
	}
}

// A retention the pass cannot read leaves the pass incomplete and sends
// nothing.
func TestPushAuditRetentionThatCannotBeReadIsNotComplete(t *testing.T) {
	r := domainChangeRig(t)
	r.hd.push.auditRetention = func() (*auditRetentionPending, error) {
		return nil, errors.New("the settings cannot be read")
	}
	if r.hd.push.auditRetentionPass(context.Background()) {
		t.Fatal("a pass that could not read the retention answered complete")
	}
	if sent := r.relay.take(); len(sent) != 0 {
		t.Fatalf("sent %d", len(sent))
	}
}
