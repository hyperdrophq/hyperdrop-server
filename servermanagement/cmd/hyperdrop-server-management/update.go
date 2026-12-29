package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"hyperdrop/servermanagement/cli"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/update"
)

// windowInstaller is the banner's Update now for the wizard over
// configDir: it installs p through su under the exclusive busy lock
// (cli.InstallUpdate), then starts the new version from su.Executable (the
// path captured before the swap) with relaunch and ends the wizard with
// done. A relaunch that fails leaves the wizard up with relaunch-failed,
// asking for a restart.
func windowInstaller(configDir string, su *cli.SelfUpdate, p update.Plan, relaunch func(exe string) error, done func()) flow.Installer {
	return func(ctx context.Context, progress func(string)) error {
		if err := cli.InstallUpdate(ctx, configDir, su, p, progress); err != nil {
			return err
		}
		progress("Starting Server Management " + p.Version)
		if err := relaunch(su.Executable); err != nil {
			return &flow.CodedError{Code: flow.CodeRelaunchFailed,
				Message: fmt.Sprintf("Server Management %s is installed but did not start (%v): restart Server Management to use it", p.Version, err)}
		}
		done()
		return nil
	}
}

// relaunchArgs are the arguments the window's relaunch starts the new
// version with: --browser when this wizard was started with it.
func relaunchArgs(preferBrowser bool) []string {
	if preferBrowser {
		return []string{"--browser"}
	}
	return nil
}

// executable is the running program's path with symlinks resolved, read
// once at start before an update can replace the file; "" when the system
// cannot say.
func executable() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return exe
}
