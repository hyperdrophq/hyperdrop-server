package jobs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/servers"
)

// defaultSSHPort is the port a target with none names.
const defaultSSHPort = 22

// targetKey is a target's identity for locking: its lowercased host and
// port, with any character outside [a-z0-9.-] (an IPv6 colon, a slash) as
// "_" so the key is one file name on every platform.
func targetKey(t flow.ConnectForm) string {
	port := t.Port
	if port == 0 {
		port = defaultSSHPort
	}
	host := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-':
			return r
		}
		return '_'
	}, strings.ToLower(strings.TrimSpace(t.Host)))
	return host + "_" + strconv.Itoa(port)
}

// LockTarget takes <configDir>/jobs/<host>_<port>.lock, creating the 0700
// jobs directory, so one provisioning job runs per target across every
// entry point: a Manager's job, the command line's own install, reset-2fa
// and remove, and the wizard's (TargetLocked). The kernel releases it
// however the process exits. A lock another holder has, in this process
// (through another open of the file) or another, is job-running, so one
// job must take it once. It also holds the busy lock (HoldBusy) with what
// recorded, so no self-update runs beside it; during one it refuses
// updating.
func LockTarget(configDir string, t flow.ConnectForm, what string) (unlock func(), err error) {
	dir := filepath.Join(configDir, "jobs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	busy, err := HoldBusy(configDir, what)
	if err != nil {
		return nil, err
	}
	release, err := servers.LockFile(filepath.Join(dir, targetKey(t)+".lock"), 0)
	if err != nil {
		busy()
		if errors.Is(err, servers.ErrLockHeld) {
			return nil, jobRunning(t.Host, "")
		}
		return nil, err
	}
	return func() {
		release()
		busy()
	}, nil
}

// TargetLocked is a flow.Actions (the wizard's) whose SSH work holds its
// target's lock (LockTarget) while it runs: Provision, ResetSecondFactor,
// ListAccounts, RescueAccount, Uninstall, AutoUpdateOverSSH and
// AddExisting each refuse job-running,
// before any dial, while another job holds the target. Check holds the busy
// lock alone (HoldBusy). Every other action is Actions' own.
type TargetLocked struct {
	flow.Actions
	ConfigDir string
	// Guard, when set, runs for ResetSecondFactor, ListAccounts,
	// RescueAccount, Uninstall and AutoUpdateOverSSH once the
	// target's lock is held and before any SSH work; its error is the
	// action's (the wizard's refuses a listed server whose identity changed).
	Guard func(ctx context.Context, f flow.ConnectForm) error
}

// guard is the Guard's verdict on f, nil when there is none.
func (a TargetLocked) guard(ctx context.Context, f flow.ConnectForm) error {
	if a.Guard == nil {
		return nil
	}
	return a.Guard(ctx, f)
}

func (a TargetLocked) Check(ctx context.Context, f flow.ConnectForm) (flow.CheckResult, error) {
	unlock, err := HoldBusy(a.ConfigDir, Checking(f.Host))
	if err != nil {
		return flow.CheckResult{}, err
	}
	defer unlock()
	return a.Actions.Check(ctx, f)
}

func (a TargetLocked) Provision(ctx context.Context, f flow.InstallForm, onEvent func(flow.Event), ask func(flow.Question) flow.Answer) (flow.Installed, error) {
	unlock, err := LockTarget(a.ConfigDir, f.ConnectForm, Doing(KindInstall, f.Host))
	if err != nil {
		return flow.Installed{}, err
	}
	defer unlock()
	return a.Actions.Provision(ctx, f, onEvent, ask)
}

func (a TargetLocked) ResetSecondFactor(ctx context.Context, f flow.ConnectForm, account string, onEvent func(flow.Event)) (flow.ResetResult, error) {
	unlock, err := LockTarget(a.ConfigDir, f, Doing(KindResetTwoFactor, f.Host))
	if err != nil {
		return flow.ResetResult{}, err
	}
	defer unlock()
	if err := a.guard(ctx, f); err != nil {
		return flow.ResetResult{}, err
	}
	return a.Actions.ResetSecondFactor(ctx, f, account, onEvent)
}

// ListAccounts holds the target's lock while it reads the box, as the
// rescue that follows does: the guard runs first.
func (a TargetLocked) ListAccounts(ctx context.Context, f flow.ConnectForm, onEvent func(flow.Event)) (flow.AccountList, error) {
	unlock, err := LockTarget(a.ConfigDir, f, Doing(KindRescueAccount, f.Host))
	if err != nil {
		return flow.AccountList{}, err
	}
	defer unlock()
	if err := a.guard(ctx, f); err != nil {
		return flow.AccountList{}, err
	}
	return a.Actions.ListAccounts(ctx, f, onEvent)
}

func (a TargetLocked) RescueAccount(ctx context.Context, f flow.ConnectForm, r flow.RescueRequest, onEvent func(flow.Event)) (flow.RescueResult, error) {
	unlock, err := LockTarget(a.ConfigDir, f, Doing(KindRescueAccount, f.Host))
	if err != nil {
		return flow.RescueResult{}, err
	}
	defer unlock()
	if err := a.guard(ctx, f); err != nil {
		return flow.RescueResult{}, err
	}
	return a.Actions.RescueAccount(ctx, f, r, onEvent)
}

func (a TargetLocked) Uninstall(ctx context.Context, f flow.ConnectForm, purge bool, onEvent func(flow.Event)) error {
	unlock, err := LockTarget(a.ConfigDir, f, Doing(KindRemove, f.Host))
	if err != nil {
		return err
	}
	defer unlock()
	if err := a.guard(ctx, f); err != nil {
		return err
	}
	return a.Actions.Uninstall(ctx, f, purge, onEvent)
}

func (a TargetLocked) AutoUpdateOverSSH(ctx context.Context, f flow.ConnectForm, set *bool, onEvent func(flow.Event)) (flow.AutoUpdateState, error) {
	unlock, err := LockTarget(a.ConfigDir, f, SwitchingAutoUpdate(f.Host))
	if err != nil {
		return flow.AutoUpdateState{}, err
	}
	defer unlock()
	if err := a.guard(ctx, f); err != nil {
		return flow.AutoUpdateState{}, err
	}
	return a.Actions.AutoUpdateOverSSH(ctx, f, set, onEvent)
}

func (a TargetLocked) AddExisting(ctx context.Context, f flow.ConnectForm) (servers.Row, error) {
	unlock, err := LockTarget(a.ConfigDir, f, Checking(f.Host))
	if err != nil {
		return servers.Row{}, err
	}
	defer unlock()
	return a.Actions.AddExisting(ctx, f)
}
