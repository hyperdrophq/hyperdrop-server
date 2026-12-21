package jobs

import (
	"context"
	"errors"
	"sync"
	"testing"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/servers"
)

// flowActions is a flow.Actions that records the SSH work it is asked to
// do and answers nothing else.
type flowActions struct {
	flow.Actions
	mu    sync.Mutex
	calls []string
	// held, when set, is called during each SSH action to report whether
	// the target's lock is held meanwhile.
	held    func() bool
	sawHeld []bool
}

func (f *flowActions) record(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, name)
	if f.held != nil {
		f.sawHeld = append(f.sawHeld, f.held())
	}
}

func (f *flowActions) Provision(context.Context, flow.InstallForm, func(flow.Event), func(flow.Question) flow.Answer) (flow.Installed, error) {
	f.record("Provision")
	return flow.Installed{Password: "pw"}, nil
}

func (f *flowActions) ResetSecondFactor(_ context.Context, _ flow.ConnectForm, account string, _ func(flow.Event)) (flow.ResetResult, error) {
	f.record("ResetSecondFactor")
	return flow.ResetResult{Account: account}, nil
}

func (f *flowActions) ListAccounts(_ context.Context, _ flow.ConnectForm, _ func(flow.Event)) (flow.AccountList, error) {
	f.record("ListAccounts")
	return flow.AccountList{}, nil
}

func (f *flowActions) RescueAccount(_ context.Context, _ flow.ConnectForm, _ flow.RescueRequest, _ func(flow.Event)) (flow.RescueResult, error) {
	f.record("RescueAccount")
	return flow.RescueResult{}, nil
}

func (f *flowActions) Uninstall(context.Context, flow.ConnectForm, bool, func(flow.Event)) error {
	f.record("Uninstall")
	return nil
}

func (f *flowActions) AutoUpdateOverSSH(context.Context, flow.ConnectForm, *bool, func(flow.Event)) (flow.AutoUpdateState, error) {
	f.record("AutoUpdateOverSSH")
	return flow.AutoUpdateState{On: true}, nil
}

func (f *flowActions) AddExisting(_ context.Context, c flow.ConnectForm) (servers.Row, error) {
	f.record("AddExisting")
	return servers.Row{Host: c.Host}, nil
}

// A target LockTarget holds refuses a second hold job-running, in this
// process as in another, until it is released.
func TestLockTargetRefusesAHeldTarget(t *testing.T) {
	dir := t.TempDir()
	target := flow.ConnectForm{Host: "203.0.113.9"}
	unlock, err := LockTarget(dir, target, "")
	if err != nil {
		t.Fatal(err)
	}
	var ce *flow.CodedError
	if _, err := LockTarget(dir, flow.ConnectForm{Host: "203.0.113.9", Port: 22}, ""); !errors.As(err, &ce) || ce.Code != "job-running" {
		t.Fatalf("second hold = %v, want job-running", err)
	}
	unlock()
	again, err := LockTarget(dir, target, "")
	if err != nil {
		t.Fatalf("hold after release: %v", err)
	}
	again()
}

// The wizard's actions refuse job-running before any SSH work while
// another job holds the target, and hold the target's lock while their
// own SSH work runs.
func TestTargetLockedHoldsTheTargetForItsSSHWork(t *testing.T) {
	dir := t.TempDir()
	target := flow.ConnectForm{Host: "203.0.113.9"}
	inner := &flowActions{}
	a := TargetLocked{Actions: inner, ConfigDir: dir}
	ctx := context.Background()
	run := map[string]func() error{
		"Provision": func() error {
			_, err := a.Provision(ctx, flow.InstallForm{ConnectForm: target}, nil, nil)
			return err
		},
		"ResetSecondFactor": func() error {
			_, err := a.ResetSecondFactor(ctx, target, "carol", nil)
			return err
		},
		"ListAccounts": func() error {
			_, err := a.ListAccounts(ctx, target, nil)
			return err
		},
		"RescueAccount": func() error {
			_, err := a.RescueAccount(ctx, target, flow.RescueRequest{Account: "carol", ClearTwoFactor: true}, nil)
			return err
		},
		"Uninstall": func() error { return a.Uninstall(ctx, target, false, nil) },
		"AutoUpdateOverSSH": func() error {
			_, err := a.AutoUpdateOverSSH(ctx, target, nil, nil)
			return err
		},
		"AddExisting": func() error {
			_, err := a.AddExisting(ctx, target)
			return err
		},
	}

	unlock, err := LockTarget(dir, target, "")
	if err != nil {
		t.Fatal(err)
	}
	for name, call := range run {
		var ce *flow.CodedError
		if err := call(); !errors.As(err, &ce) || ce.Code != "job-running" {
			t.Fatalf("%s with the target held = %v, want job-running", name, err)
		}
	}
	if len(inner.calls) != 0 {
		t.Fatalf("SSH work ran with the target held: %v", inner.calls)
	}
	unlock()

	inner.held = func() bool {
		u, err := LockTarget(dir, target, "")
		if err == nil {
			u()
			return false
		}
		return true
	}
	for name, call := range run {
		if err := call(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if len(inner.calls) != len(run) || len(inner.sawHeld) != len(run) {
		t.Fatalf("calls %v", inner.calls)
	}
	for i, held := range inner.sawHeld {
		if !held {
			t.Fatalf("%s ran without the target's lock", inner.calls[i])
		}
	}
	free, err := LockTarget(dir, target, "")
	if err != nil {
		t.Fatalf("the lock outlived the SSH work: %v", err)
	}
	free()
}

// A TargetLocked's Guard runs for a second-factor reset, an account list
// and rescue, a removal and a change of automatic updates, after the target's lock is taken and before
// any SSH work: its refusal is the action's error and nothing dials. An install and an adding of an
// existing server never consult it, and a nil Guard lets every action
// through.
func TestTargetLockedGuardsResetAndRemove(t *testing.T) {
	dir := t.TempDir()
	target := flow.ConnectForm{Host: "203.0.113.9", Port: 22}
	refusal := &flow.CodedError{Code: "server-changed", Message: "changed"}
	inner := &flowActions{}
	var guarded []flow.ConnectForm
	var heldInGuard []bool
	a := TargetLocked{Actions: inner, ConfigDir: dir, Guard: func(_ context.Context, f flow.ConnectForm) error {
		guarded = append(guarded, f)
		u, err := LockTarget(dir, f, "")
		if err == nil {
			u()
		}
		heldInGuard = append(heldInGuard, err != nil)
		return refusal
	}}
	ctx := context.Background()
	if _, err := a.ResetSecondFactor(ctx, target, "carol", nil); err != refusal {
		t.Fatalf("reset = %v, want the guard's refusal", err)
	}
	if err := a.Uninstall(ctx, target, false, nil); err != refusal {
		t.Fatalf("remove = %v, want the guard's refusal", err)
	}
	if _, err := a.AutoUpdateOverSSH(ctx, target, nil, nil); err != refusal {
		t.Fatalf("automatic updates = %v, want the guard's refusal", err)
	}
	if _, err := a.ListAccounts(ctx, target, nil); err != refusal {
		t.Fatalf("account list = %v, want the guard's refusal", err)
	}
	if _, err := a.RescueAccount(ctx, target, flow.RescueRequest{Account: "carol", ClearTwoFactor: true}, nil); err != refusal {
		t.Fatalf("account rescue = %v, want the guard's refusal", err)
	}
	if len(inner.calls) != 0 {
		t.Fatalf("SSH work ran past the guard: %v", inner.calls)
	}
	if len(guarded) != 5 {
		t.Fatalf("guarded %v", guarded)
	}
	for _, g := range guarded {
		if g != target {
			t.Fatalf("guarded %v", guarded)
		}
	}
	for i, held := range heldInGuard {
		if !held {
			t.Fatalf("guard %d ran without the target's lock", i)
		}
	}
	if _, err := a.Provision(ctx, flow.InstallForm{ConnectForm: target}, nil, nil); err != nil {
		t.Fatalf("install: %v", err)
	}
	if _, err := a.AddExisting(ctx, target); err != nil {
		t.Fatalf("add: %v", err)
	}
	if len(guarded) != 5 {
		t.Fatalf("an install or an add consulted the guard: %v", guarded)
	}
	a.Guard = func(context.Context, flow.ConnectForm) error { return nil }
	if _, err := a.ResetSecondFactor(ctx, target, "carol", nil); err != nil {
		t.Fatalf("reset past a passing guard: %v", err)
	}
	if err := a.Uninstall(ctx, target, false, nil); err != nil {
		t.Fatalf("remove past a passing guard: %v", err)
	}
	if got := inner.calls[len(inner.calls)-2:]; got[0] != "ResetSecondFactor" || got[1] != "Uninstall" {
		t.Fatalf("calls %v", inner.calls)
	}
}

func (f *flowActions) Check(context.Context, flow.ConnectForm) (flow.CheckResult, error) {
	f.record("Check")
	return flow.CheckResult{}, nil
}
