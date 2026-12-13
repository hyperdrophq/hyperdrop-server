package main

import (
	"context"
	"errors"
	"testing"

	"hyperdrop/servermanagement/cli"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/update"
)

// The window's Update now is refused busy, before anything is downloaded,
// while a job holds the busy lock; once free it installs, relaunches the
// executable captured before the swap and ends the wizard.
func TestTheWindowsInstallerHoldsTheLockThenRelaunches(t *testing.T) {
	dir := t.TempDir()
	var applied int
	su := &cli.SelfUpdate{Executable: "/Applications/HyperDrop Server Management.app/Contents/MacOS/hyperdrop-server-management",
		Apply: func(_ context.Context, p update.Plan, exe string, progress func(string)) error {
			applied++
			progress("Installing")
			return nil
		}}
	var relaunched []string
	ended := 0
	install := windowInstaller(dir, su, update.Plan{Version: "9.1.0", Build: 101},
		func(exe string) error { relaunched = append(relaunched, exe); return nil }, func() { ended++ })

	held, err := jobs.HoldBusy(dir, jobs.Doing(jobs.KindInstall, "203.0.113.7"))
	if err != nil {
		t.Fatal(err)
	}
	var ce *flow.CodedError
	if err := install(context.Background(), func(string) {}); !errors.As(err, &ce) || ce.Code != "busy" {
		t.Fatalf("install beside a job = %v, want busy", err)
	}
	if applied != 0 || len(relaunched) != 0 || ended != 0 {
		t.Fatal("the refused update did something")
	}
	held()

	if err := install(context.Background(), func(string) {}); err != nil {
		t.Fatal(err)
	}
	if applied != 1 || len(relaunched) != 1 || relaunched[0] != su.Executable || ended != 1 {
		t.Fatalf("applied %d relaunched %v ended %d", applied, relaunched, ended)
	}

	// A relaunch that fails leaves the wizard up and says so.
	install = windowInstaller(dir, su, update.Plan{Version: "9.1.0", Build: 101},
		func(string) error { return errors.New("no open") }, func() { ended++ })
	if err := install(context.Background(), func(string) {}); !errors.As(err, &ce) || ce.Code != flow.CodeRelaunchFailed || ended != 1 {
		t.Fatalf("a failed relaunch = %v, ended %d", err, ended)
	}
}

// The window's relaunch starts the new version the way this one started:
// in the browser when --browser asked for it.
func TestTheRelaunchKeepsBrowserMode(t *testing.T) {
	if got := relaunchArgs(true); len(got) != 1 || got[0] != "--browser" {
		t.Fatalf("relaunchArgs(true) = %q", got)
	}
	if got := relaunchArgs(false); len(got) != 0 {
		t.Fatalf("relaunchArgs(false) = %q", got)
	}
}
