package api

import (
	"errors"
	"testing"

	"hyperdrop/core/auditnotice"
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
