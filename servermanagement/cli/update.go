package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"runtime"
	"time"

	"hyperdrop/servermanagement"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/servers"
	"hyperdrop/servermanagement/update"
)

// SelfUpdate is how this Server Management replaces itself; NewSelfUpdate is
// the real one and tests fill it with fakes.
type SelfUpdate struct {
	// Executable is the running program's path, resolved before anything
	// is replaced: once the swap has run, the running program's own path
	// may no longer name it.
	Executable string
	// ManifestURL is the release manifest Fetch reads, named in its
	// failure; servermanagement.ManifestURL when empty.
	ManifestURL string
	// Fetch reads the release manifest.
	Fetch func(ctx context.Context) (update.Manifest, bool)
	// Offer is the manifest's newest release for this computer
	// (update.OfferFor); false when it is no newer than this one.
	Offer func(m update.Manifest) (update.Offer, bool)
	// Apply downloads, verifies and swaps in p over exe (update.Apply).
	Apply func(ctx context.Context, p update.Plan, exe string, progress func(string)) error
	// Package is the package format that installed this copy
	// (servermanagement.Package), empty when the copy may replace itself. A
	// packaged copy's file belongs to the package manager, so a newer
	// release is reported with the download page and never applied.
	Package string
}

// manifestTimeout bounds the manifest request of NewSelfUpdate's Fetch.
const manifestTimeout = 15 * time.Second

// NewSelfUpdate is the SelfUpdate of the program at exe, which the caller
// resolves before anything can replace it: the release manifest
// update.ManifestURL names, its newest release for this platform
// (update.OfferFor), and update.Apply.
func NewSelfUpdate(exe string) *SelfUpdate {
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	manifest := update.ManifestURL()
	return &SelfUpdate{
		Executable:  exe,
		ManifestURL: manifest,
		Fetch: func(ctx context.Context) (update.Manifest, bool) {
			ctx, cancel := context.WithTimeout(ctx, manifestTimeout)
			defer cancel()
			return update.Fetch(ctx, http.DefaultClient, manifest)
		},
		Offer: func(m update.Manifest) (update.Offer, bool) {
			return update.OfferFor(m, runtime.GOOS, runtime.GOARCH, servermanagement.Version, servermanagement.Build)
		},
		Apply: func(ctx context.Context, p update.Plan, exe string, progress func(string)) error {
			return update.Apply(ctx, http.DefaultClient, p, exe, progress)
		},
		Package: servermanagement.Package,
	}
}

// PackagedReason is what update answers on a copy a package manager
// installed when version is out: the system's own update installs it from
// the HyperDrop package repository, which the repository page adds.
func PackagedReason(format, version string) string {
	if format == "flatpak" {
		return fmt.Sprintf("Server Management %s is available. Check for a Flatpak update with %s", version, servermanagement.UpgradeCommand(format))
	}
	return fmt.Sprintf("Server Management %s is available; this copy was installed from a .%s package, so the system's updates install it from the HyperDrop package repository (%s), or now: %s",
		version, format, servermanagement.RepositoryPage, servermanagement.UpgradeCommand(format))
}

// InstallUpdate installs p through su while holding the busy lock
// exclusive (jobs.LockUpdate): with a job or a dialing step running, in
// this process or another, it is refused busy naming what runs, before
// anything is downloaded. A refusal of Apply keeps its code as a
// flow.CodedError. It does not relaunch anything.
func InstallUpdate(ctx context.Context, configDir string, su *SelfUpdate, p update.Plan, progress func(string)) error {
	unlock, err := jobs.LockUpdate(configDir)
	if err != nil {
		return err
	}
	defer unlock()
	if err := su.Apply(ctx, p, su.Executable, progress); err != nil {
		var ce *update.CodedError
		if errors.As(err, &ce) {
			return &flow.CodedError{Code: ce.Code, Message: ce.Message}
		}
		return err
	}
	return nil
}

// updateAnswer is update's --json answer: whether it installed a build,
// and the version and build now installed. Reason says why nothing was:
// "already current", or that the newest release has no signed build for
// this computer.
type updateAnswer struct {
	Updated bool   `json:"updated"`
	Version string `json:"version"`
	Build   int    `json:"build"`
	Reason  string `json:"reason,omitempty"`
}

// runUpdate is `update [--json] [--progress=json]`: it reads the release
// manifest and, when its newest release is newer and carries a signed
// build for this computer, installs it over this Server Management
// (InstallUpdate). A newest release without one is not installed, nor an
// older build in its place: the answer names the download page. Progress
// lines go to stderr with --json, else to stdout with the result. It
// relaunches nothing: the next start runs the new version.
func runUpdate(ctx context.Context, _ Jobs, _ servers.Store, env Env, args []string) int {
	jsonMode := wantsJSON(args)
	fs := newFlags("update")
	out := addOutputFlags(fs)
	if err := parse(env, fs, out, args); err != nil {
		return fail(env, jsonMode, "usage", err)
	}
	jsonMode = out.json
	su := env.Update
	if su == nil {
		return fail(env, jsonMode, "update-unavailable", errors.New("this build of Server Management cannot update itself"))
	}
	if env.ConfigDir == "" {
		return fail(env, jsonMode, "update-unavailable", errors.New("no config directory to hold the busy lock in"))
	}
	m, ok := su.Fetch(ctx)
	if !ok {
		manifest := su.ManifestURL
		if manifest == "" {
			manifest = servermanagement.ManifestURL
		}
		return fail(env, jsonMode, "manifest-failed",
			fmt.Errorf("the release manifest could not be read from %s", manifest))
	}
	o, ok := su.Offer(m)
	if !ok {
		return answer(env, jsonMode, updateAnswer{Version: servermanagement.Version, Build: servermanagement.Build, Reason: "already current"},
			fmt.Sprintf("already current: Server Management %s (%d)", servermanagement.Version, servermanagement.Build))
	}
	if su.Package != "" {
		reason := PackagedReason(su.Package, o.Release.Version)
		return answer(env, jsonMode, updateAnswer{Version: servermanagement.Version, Build: servermanagement.Build, Reason: reason}, reason)
	}
	if !o.Installable {
		reason := fmt.Sprintf("no signed build of %s for this computer: download it from %s", o.Release.Version, servermanagement.DownloadPage)
		return answer(env, jsonMode, updateAnswer{Version: servermanagement.Version, Build: servermanagement.Build, Reason: reason}, reason)
	}
	p := o.Plan
	if err := InstallUpdate(ctx, env.ConfigDir, su, p, updateProgress(env, jsonMode, out.progress)); err != nil {
		return fail(env, jsonMode, "update-failed", err)
	}
	return answer(env, jsonMode, updateAnswer{Updated: true, Version: p.Version, Build: p.Build},
		fmt.Sprintf("Server Management updated to %s (%d); open it again to use the new version", p.Version, p.Build))
}

// updateProgress writes each progress line of an update: a JSON line on
// stderr with --progress=json, a plain line on stderr with --json, else a
// plain line on stdout.
func updateProgress(env Env, jsonMode bool, mode string) func(string) {
	var w io.Writer = env.Stdout
	if jsonMode || mode == "json" {
		w = env.Stderr
	}
	return func(line string) {
		if mode == "json" {
			writeJSON(w, eventJSON{Event: "update", Label: line})
			return
		}
		fmt.Fprintln(w, line)
	}
}
