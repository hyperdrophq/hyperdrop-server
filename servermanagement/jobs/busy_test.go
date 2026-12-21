package jobs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/servers"
)

// An update is refused busy while an agent's install waits for its SSH
// password, and the refusal names the install; once the job ends the
// update takes the lock.
func TestLockUpdateRefusesWhileAJobWaitsAndNamesIt(t *testing.T) {
	m, _, dir := newManager(t)
	m.SetRunners(map[Kind]RunFunc{KindInstall: func(ctx context.Context, j *Job) error {
		_, _, err := j.WaitPassword(false)
		return err
	}})
	j, err := m.Start(KindInstall, flow.ConnectForm{Host: "203.0.113.7", Port: 22}, Params{Domain: "hd.example.com"}, "agent")
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, j, "the password", waiting(WaitPassword))
	_, err = LockUpdate(dir)
	var ce *flow.CodedError
	if !errors.As(err, &ce) || ce.Code != "busy" || !strings.Contains(ce.Message, "an install on 203.0.113.7 is running") {
		t.Fatalf("LockUpdate beside a waiting install = %v, want busy naming it", err)
	}
	j.Cancel()
	ended(t, j)
	unlock, err := LockUpdate(dir)
	if err != nil {
		t.Fatalf("LockUpdate once the job ended: %v", err)
	}
	unlock()
}

// Each kind of job names itself, and two holders are both named.
func TestLockUpdateNamesEveryHolder(t *testing.T) {
	dir := t.TempDir()
	a, err := LockTarget(dir, flow.ConnectForm{Host: "203.0.113.7"}, Doing(KindResetTwoFactor, "203.0.113.7"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := HoldBusy(dir, Doing(KindRemove, "box.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = LockUpdate(dir)
	var ce *flow.CodedError
	if !errors.As(err, &ce) || ce.Code != "busy" ||
		!strings.Contains(ce.Message, "a two-factor reset on 203.0.113.7 is running") ||
		!strings.Contains(ce.Message, "a removal from box.example.com is running") {
		t.Fatalf("LockUpdate = %v", err)
	}
	a()
	if _, err := LockUpdate(dir); !errors.As(err, &ce) || strings.Contains(ce.Message, "203.0.113.7") {
		t.Fatalf("LockUpdate after one holder let go = %v", err)
	}
	b()
	unlock, err := LockUpdate(dir)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
}

// While an update holds the lock, a job is refused updating before it
// starts, and a holder that left no record is named generically.
func TestHoldBusyRefusesWhileAnUpdateRuns(t *testing.T) {
	m, _, dir := newManager(t)
	m.SetRunners(map[Kind]RunFunc{KindRemove: func(context.Context, *Job) error { return nil }})
	unlock, err := LockUpdate(dir)
	if err != nil {
		t.Fatal(err)
	}
	var ce *flow.CodedError
	if _, err := m.Start(KindRemove, target, Params{}, ""); !errors.As(err, &ce) || ce.Code != "updating" {
		t.Fatalf("Start during an update = %v, want updating", err)
	}
	if _, err := HoldBusy(dir, "a check of h is running"); !errors.As(err, &ce) || ce.Code != "updating" {
		t.Fatalf("HoldBusy during an update = %v, want updating", err)
	}
	unlock()

	// A record left behind by a holder that died is cleared by the next
	// update that takes the lock, so it names nothing later.
	if err := os.MkdirAll(filepath.Join(dir, "busy"), 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, "busy", "dead.txt")
	os.WriteFile(stale, []byte("an install on 198.51.100.1 is running"), 0o600)
	unlock, err = LockUpdate(dir)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("a stale record survived an update: %v", err)
	}
	held, err := HoldBusy(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer held()
	if _, err := LockUpdate(dir); !errors.As(err, &ce) || ce.Code != "busy" || !strings.Contains(ce.Message, "a setup job is running") {
		t.Fatalf("LockUpdate beside an unnamed holder = %v", err)
	}
}

// The wizard's connection check holds the busy lock while it dials.
func TestTargetLockedCheckHoldsTheBusyLock(t *testing.T) {
	dir := t.TempDir()
	inner := &flowActions{}
	inner.held = func() bool {
		u, err := LockUpdate(dir)
		if err == nil {
			u()
			return false
		}
		return true
	}
	a := TargetLocked{Actions: inner, ConfigDir: dir}
	if _, err := a.Check(context.Background(), flow.ConnectForm{Host: "203.0.113.9"}); err != nil {
		t.Fatal(err)
	}
	if len(inner.sawHeld) != 1 || !inner.sawHeld[0] {
		t.Fatalf("Check ran without the busy lock: %v", inner.sawHeld)
	}
}

// UpdateFree answers whether a self-update could take the busy lock now:
// false while a job or a check holds it shared, true once they let go. The
// probe leaves the holders' records alone.
func TestUpdateFreeProbesTheBusyLock(t *testing.T) {
	dir := t.TempDir()
	if !UpdateFree(dir) {
		t.Fatal("an unheld lock is not free")
	}
	release, err := HoldBusy(dir, Doing(KindInstall, "203.0.113.7"))
	if err != nil {
		t.Fatal(err)
	}
	if UpdateFree(dir) {
		t.Fatal("a held lock is free")
	}
	if got := busyRecords(dir); len(got) != 1 {
		t.Fatalf("the probe touched the records: %v", got)
	}
	release()
	if !UpdateFree(dir) {
		t.Fatal("a released lock is not free")
	}
	unlock, err := LockUpdate(dir)
	if err != nil {
		t.Fatalf("LockUpdate after probes: %v", err)
	}
	unlock()
}

// A job or an update starting while another window's probe holds the lock
// for its instant waits it out instead of being refused.
func TestHoldBusyAndLockUpdateRideOutAProbe(t *testing.T) {
	dir := t.TempDir()
	for name, take := range map[string]func() (func(), error){
		"HoldBusy":   func() (func(), error) { return HoldBusy(dir, "a check of 203.0.113.7 is running") },
		"LockUpdate": func() (func(), error) { return LockUpdate(dir) },
	} {
		probe, err := servers.LockFile(filepath.Join(dir, busyLock), 0)
		if err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(30*time.Millisecond, probe)
		unlock, err := take()
		if err != nil {
			t.Fatalf("%s beside a probe: %v", name, err)
		}
		unlock()
	}
}
