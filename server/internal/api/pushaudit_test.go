package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"hyperdrop/core/auditnotice"
	"hyperdrop/server/internal/auditlog"
)

// auditRig is the seeded admin and a second one, each with a device, beside
// alice (a user with a device), whose log answers *state.
func auditRig(t *testing.T) (r *pushRig, state *string) {
	t.Helper()
	r = domainChangeRig(t)
	state = new(string)
	r.hd.push.auditState = func() string { return *state }
	return r, state
}

func TestPushAuditIsToldToEveryAdminOncePerStretch(t *testing.T) {
	r, state := auditRig(t)
	if sent := r.pass(); len(sent) != 0 {
		t.Fatalf("a recording log pushed %d", len(sent))
	}
	*state = auditnotice.Paused
	sent := r.pass()
	if len(sent) != 2 {
		t.Fatalf("sent %d, want one per admin device", len(sent))
	}
	if tags := tagsOf(r, sent); !tags["entry-a"] || !tags["entry-b"] || tags["entry-1"] {
		t.Fatalf("sent to %v, want both admins and not the user", tags)
	}
	want, _ := auditnotice.For(auditnotice.Paused)
	m := r.open(sent[0])
	if m.Kind != "auditFailing" || m.Title != want.Title || m.Body != want.Body {
		t.Fatalf("message %+v", m)
	}
	if again := r.pass(); len(again) != 0 {
		t.Fatal("a stretch was pushed twice")
	}
	*state = auditnotice.Failing
	if again := r.pass(); len(again) != 0 {
		t.Fatal("paused turning to failing was pushed as a new stretch")
	}
}

func TestPushAuditIsToldAgainWhenTheStateClearsAndReturns(t *testing.T) {
	r, state := auditRig(t)
	*state = auditnotice.Failing
	if sent := r.pass(); len(sent) != 2 {
		t.Fatalf("first stretch sent %d", len(sent))
	}
	*state = ""
	if sent := r.pass(); len(sent) != 0 {
		t.Fatalf("clearing pushed %d", len(sent))
	}
	*state = auditnotice.Failing
	sent := r.pass()
	if len(sent) != 2 {
		t.Fatalf("second stretch sent %d", len(sent))
	}
	want, _ := auditnotice.For(auditnotice.Failing)
	if m := r.open(sent[0]); m.Body != want.Body {
		t.Fatalf("body %q", m.Body)
	}
}

func TestPushAuditIsRecordedBeforeItIsSent(t *testing.T) {
	r, state := auditRig(t)
	*state = auditnotice.Paused
	r.hd.push.setState = func(owner, kind, value string) error {
		if kind == pushStateAudit {
			return errors.New("disk full")
		}
		return r.hd.db.SetPushState(owner, kind, value)
	}
	if sent := r.pass(); len(sent) != 0 {
		t.Fatalf("pushed %d though the memory could not be written", len(sent))
	}
}

func TestPushAuditSaysNothingWhileTheLogIsOff(t *testing.T) {
	r := domainChangeRig(t)
	r.hd.push.auditState = r.hd.auditLog.State
	if r.hd.auditLog.On() {
		t.Fatal("the rig's log is on")
	}
	if sent := r.pass(); len(sent) != 0 {
		t.Fatalf("a log that is off pushed %d", len(sent))
	}
}

func TestPushAuditIsNotToldAgainWhenARestartHidesTheStretch(t *testing.T) {
	r, state := auditRig(t)
	settled := false
	r.hd.push.auditSettled = func() bool { return settled }
	*state = auditnotice.Failing
	if sent := r.pass(); len(sent) != 2 {
		t.Fatalf("first stretch sent %d", len(sent))
	}
	// The server restarts: the log's own state is empty until it has been
	// failing for FailingAfter again, and it has not recorded yet.
	*state = ""
	if got := r.hd.push.auditStateNow(); got != auditnotice.Failing {
		t.Fatalf("state after the restart %q, want the told stretch", got)
	}
	if sent := r.pass(); len(sent) != 0 {
		t.Fatalf("the restart pushed %d", len(sent))
	}
	*state = auditnotice.Failing
	if sent := r.pass(); len(sent) != 0 {
		t.Fatalf("the same stretch, failing again, pushed %d", len(sent))
	}
	// The log records, then fails again: a new stretch.
	*state = ""
	settled = true
	if got := r.hd.push.auditStateNow(); got != "" {
		t.Fatalf("state once settled %q", got)
	}
	if sent := r.pass(); len(sent) != 0 {
		t.Fatalf("recovery pushed %d", len(sent))
	}
	*state = auditnotice.Failing
	if sent := r.pass(); len(sent) != 2 {
		t.Fatalf("a new stretch sent %d", len(sent))
	}
}

// The settings route reads the told stretch while the pusher runs passes
// from an absence, which write the pass's own view of its memory: every read
// answers the stretch, and under -race none of them touches what the passes
// write.
func TestTheSettingsReadTheToldStretchWhileThePusherRuns(t *testing.T) {
	dir := t.TempDir()
	b := testBackendAt(t, dir)
	l := auditlog.New(auditlog.Options{Dir: dir})
	t.Cleanup(l.Close)
	if err := l.Start(true, auditlog.KindOperator); err != nil {
		t.Fatal(err)
	}
	hd := newHandler(b, "2.0.0", testDomain(t), nil, Deployment{DataDir: dir, Audit: l, PushRelay: testRelay})
	r := &pushRig{t: t, hd: hd, relay: &fakeRelay{}}
	r.adopt(hd.push)
	r.phone, _ = phoneKey(t)
	r.register(testToken, "entry-a")
	// A restart inside an outage: the log has not written since this
	// process started, and the admins were told it is failing.
	hd.push.auditState = func() string { return "" }
	hd.push.auditSettled = func() bool { return false }
	raw, err := json.Marshal(auditMemory{Told: true, State: auditnotice.Failing})
	if err != nil {
		t.Fatal(err)
	}
	if err := hd.db.SetPushState(pushStateServer, pushStateAudit, string(raw)); err != nil {
		t.Fatal(err)
	}
	h := hd.routes()

	const rounds = 30
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range rounds {
			hd.push.resume()
			hd.push.pass(context.Background())
		}
	}()
	states := make(chan string, rounds)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(states)
		for range rounds {
			req := httptest.NewRequest("GET", "/api/server/settings", nil)
			req.Header.Set("Authorization", "Bearer "+testToken)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			var out struct {
				AuditState string `json:"auditState"`
			}
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
				states <- "status " + http.StatusText(rec.Code)
				continue
			}
			states <- out.AuditState
		}
	}()
	wg.Wait()
	for got := range states {
		if got != auditnotice.Failing {
			t.Fatalf("the settings answered auditState %q while the pusher ran, want %q", got, auditnotice.Failing)
		}
	}
	if sent := r.relay.take(); len(sent) != 0 {
		t.Fatalf("passes from an absence inside a told stretch pushed %d", len(sent))
	}
}
