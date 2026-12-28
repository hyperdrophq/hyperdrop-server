package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	servermanagement "hyperdrop/servermanagement"
	"hyperdrop/servermanagement/cli"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/native"
	"hyperdrop/servermanagement/page"
	"hyperdrop/servermanagement/serve"
	"hyperdrop/servermanagement/update"
	"hyperdrop/servermanagement/window"
)

// windowTitle names the wizard's window; the page's <title> says the same,
// while its heading names the step.
const windowTitle = "HyperDrop Server Management"

type wizardOptions struct {
	configDir, home string
	// door is the flow the app or the website asked for; nil when the app
	// was opened on its own.
	door          *servermanagement.Door
	preferBrowser bool
	// selfUpdate replaces this Server Management for the banner's Update now;
	// nil offers only the download link.
	selfUpdate *cli.SelfUpdate
}

// updateCheckWait bounds the wizard's read of the release manifest.
const updateCheckWait = 5 * time.Second

// startKind is the flow the wizard opens on: a door's own flow, else the
// list of servers when it holds any (or cannot be read, which the list
// then says), else the welcome.
func startKind(door *servermanagement.Door, list flow.ServerList) (kind flow.Kind, launch map[string]string) {
	if door == nil && flow.Listed(list) {
		return flow.Servers, nil
	}
	return doorKind(door)
}

// doorKind is the flow a door opens, and launch the values it prefills; no
// door opens the welcome.
func doorKind(door *servermanagement.Door) (kind flow.Kind, launch map[string]string) {
	if door == nil {
		return flow.Choose, nil
	}
	switch door.Flow {
	case "synology":
		return flow.Synology, door.Launch
	case "recover":
		return flow.Recover, door.Launch
	case "remove":
		return flow.Remove, door.Launch
	}
	return flow.Fresh, door.Launch
}

// urlRouter is the handler for URLs LaunchServices delivers to a running
// wizard: a door opens its flow through open, which starts it only while
// the list or the welcome is up (a flow already begun keeps its screen), and
// the window comes forward either way. Anything but a door is ignored, and so is a job
// door: a job's window is its own process (jobs.Launch), never a flow this
// wizard's window could open.
func urlRouter(open func(kind flow.Kind, launch map[string]string) bool) func(string) {
	return func(raw string) {
		d, err := servermanagement.ParseDoor(raw)
		if err != nil || d.Flow == "job" {
			return
		}
		kind, launch := doorKind(&d)
		open(kind, launch)
		window.Activate()
	}
}

// exitWait bounds how long the exit waits for the flow's background work
// once its context is cancelled, and signOutWait the sign-out after it.
const (
	exitWait    = 15 * time.Second
	signOutWait = 10 * time.Second
)

// waitAtMost runs wait and answers true when it returned within d, false
// when d elapsed first; a wait still running then is left behind.
func waitAtMost(wait func(), d time.Duration) bool {
	done := make(chan struct{})
	go func() { wait(); close(done) }()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}

// exitingFlow is what the exit needs of a flow.
type exitingFlow interface {
	Wait()
	Close(context.Context) error
}

// exitFlow ends a flow whose context is already cancelled: it waits at most
// wait for the flow's background work, then signs the flow's sign-in out
// with its own context bounded by signOut, either way. A job left running
// and a failed sign-out are written to stderr, the one place left to
// report them once the window is gone.
func exitFlow(f exitingFlow, stderr io.Writer, wait, signOut time.Duration) {
	if !waitAtMost(f.Wait, wait) {
		fmt.Fprintf(stderr, "wizard: a job was still running %s after the window closed; exiting without it\n", wait)
	}
	ctx, cancel := context.WithTimeout(context.Background(), signOut)
	defer cancel()
	if err := f.Close(ctx); err != nil {
		fmt.Fprintf(stderr, "wizard: signing Server Management out of the server failed: %v\n", err)
	}
}

// wizardActions are the wizard's actions over configDir and home: the
// native ones, whose install, second-factor reset, removal and adding of an
// existing server each hold their target's lock while they run
// (jobs.TargetLocked), so they refuse job-running, shown as the screen's
// notice, while a job holds the box. A second-factor reset and a removal
// also refuse server-changed on a listed server that now answers as a
// different HyperDrop server, until Check on its row confirms it.
func wizardActions(configDir, home string) flow.Actions {
	actions, _ := wizardSides(configDir, home)
	return actions
}

// wizardSides are the wizard's actions (wizardActions) and its list of
// servers, both over one native.Actions.
func wizardSides(configDir, home string) (flow.Actions, flow.ServerList) {
	return wizardSidesOver(native.New(configDir, home, servermanagement.Build), configDir)
}

// wizardSidesOver are wizardSides over n. The changed-server guard
// (native.GuardChanged) probes a listed target's identity; a list that
// cannot be read refuses the reset or removal (server-changed-unknown).
func wizardSidesOver(n *native.Actions, configDir string) (flow.Actions, flow.ServerList) {
	guard := func(ctx context.Context, f flow.ConnectForm) error {
		return native.GuardChanged(ctx, n, n.Servers, f.Host, f.Port, "press Check on its row in the list")
	}
	return jobs.TargetLocked{Actions: n, ConfigDir: configDir, Guard: guard}, native.NewList(n)
}

// runWizard is one wizard: the flow over the native actions, the loopback
// server, the window, until the window closes, the flow finishes or ctx
// ends. On every exit it cancels the flow's context, waits at most exitWait
// for whatever background work the flow started, then signs the flow's
// sign-in out with its own short-lived context either way, so neither a
// stuck job nor a dead server can keep a windowless process alive.
func runWizard(ctx context.Context, opts wizardOptions) error {
	ctx, cancel := context.WithCancel(ctx)
	var srv *serve.Server
	actions, list := wizardSides(opts.configDir, opts.home)
	kind, launch := startKind(opts.door, list)
	f := flow.New(kind, actions, func(s flow.Screen) {
		if srv != nil {
			srv.Push(s)
		}
		if s.Finished {
			cancel()
		}
	}, launch)
	defer func() {
		cancel()
		exitFlow(f, os.Stderr, exitWait, signOutWait)
	}()
	f.OpenLink = window.OpenInBrowser
	f.AppInstalled = window.CanOpenScheme("hyperdrop")
	f.List = list
	f.Version = servermanagement.Version
	f.UpdateFree = func() bool { return jobs.UpdateFree(opts.configDir) }
	if c, err := native.NewConnectors(opts.configDir); err == nil {
		f.Connectors = c
	}
	srv = serve.New(page.Assets, f.Current, func(in flow.Input) { f.Act(ctx, in) },
		serve.Options{IdleTimeout: 60 * time.Second, OnIdle: cancel, Busy: f.Busy})
	u, err := srv.Start()
	if err != nil {
		return err
	}
	defer srv.Close()
	f.Start(ctx)
	go func() {
		ctx2, cancel2 := context.WithTimeout(ctx, updateCheckWait)
		defer cancel2()
		m, ok := update.Fetch(ctx2, http.DefaultClient, update.ManifestURL())
		if !ok {
			return
		}
		o, ok := update.OfferFor(m, runtime.GOOS, runtime.GOARCH, servermanagement.Version, servermanagement.Build)
		if !ok {
			return
		}
		var install flow.Installer
		if o.Installable && opts.selfUpdate != nil && opts.selfUpdate.Executable != "" && opts.selfUpdate.Package == "" {
			install = windowInstaller(opts.configDir, opts.selfUpdate, o.Plan,
				func(exe string) error { return update.Relaunch(exe, relaunchArgs(opts.preferBrowser)...) }, cancel)
		}
		notice := flow.UpdateNotice{Version: o.Release.Version, Notes: o.Release.Notes, URL: servermanagement.DownloadPage}
		if cmd := servermanagement.UpgradeCommand(servermanagement.Package); cmd != "" {
			notice.Command, notice.URL = cmd, servermanagement.RepositoryPage
			if servermanagement.Package == "flatpak" {
				notice.URL = "" // Flatpak already knows the installed app's update remote.
			}
		}
		f.SetUpdate(notice, install)
	}()
	window.OnURL(urlRouter(func(k flow.Kind, launch map[string]string) bool { return f.Open(ctx, k, launch) }))
	mode := window.Choose(opts.preferBrowser, window.WebviewAvailable())
	if mode == window.Webview {
		fmt.Fprintf(os.Stderr, "wizard: %s\n", printedURL(u, mode))
		err := window.Open(ctx, u, windowTitle, servermanagement.Icon, openExternal)
		if !errors.Is(err, window.ErrNoWebview) {
			return err
		}
		mode = window.Browser
	}
	fmt.Fprintf(os.Stderr, "wizard: %s\n", printedURL(u, mode))
	if err := window.OpenInBrowser(u); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

// openExternal hands a link the window will not follow to the default
// browser: an https page and nothing else, since a link in the window can
// carry a server's answer.
func openExternal(target string) { window.OpenWebPage(target) }

// printedURL is the wizard URL as written to stderr: whole in browser mode
// (asked for with --browser or chosen because no webview can start), where a
// person may need to open it by hand, and without the fragment holding the
// session token in webview mode.
func printedURL(u string, mode window.Mode) string {
	if mode == window.Browser {
		return u
	}
	base, _, _ := strings.Cut(u, "#")
	return base
}
