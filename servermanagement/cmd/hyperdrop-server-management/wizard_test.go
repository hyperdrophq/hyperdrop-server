package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"hyperdrop/core/apibase"
	"hyperdrop/core/provision"
	servermanagement "hyperdrop/servermanagement"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/native"
	"hyperdrop/servermanagement/servers"
)

// The wizard's install, second-factor reset and removal refuse
// job-running, before they dial, while a job holds the target.
func TestTheWizardRefusesATargetAJobHolds(t *testing.T) {
	dir := t.TempDir()
	target := flow.ConnectForm{Host: "203.0.113.9", Port: 22, User: "root", Auth: "agent"}
	unlock, err := jobs.LockTarget(dir, target, "")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	a := wizardActions(dir, t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, errInstall := a.Provision(ctx, flow.InstallForm{ConnectForm: target, Domain: "hd.example.com"}, func(flow.Event) {}, nil)
	_, errReset := a.ResetSecondFactor(ctx, target, "carol", func(flow.Event) {})
	errRemove := a.Uninstall(ctx, target, false, func(flow.Event) {})
	for name, err := range map[string]error{"install": errInstall, "reset": errReset, "remove": errRemove} {
		var ce *flow.CodedError
		if !errors.As(err, &ce) || ce.Code != "job-running" {
			t.Fatalf("%s = %v, want job-running", name, err)
		}
	}
}

// The wizard opens on the list once it holds a server, on the welcome
// before that, and on a door's own flow whatever the list holds.
func TestTheWizardOpensOnTheListOnceItHoldsAServer(t *testing.T) {
	dir := t.TempDir()
	_, list := wizardSides(dir, t.TempDir())
	if kind, _ := startKind(nil, list); kind != flow.Choose {
		t.Fatalf("an empty list opens %q", kind)
	}
	store := servers.Store{Path: filepath.Join(dir, "servers.json")}
	if err := store.Update(func(rows []servers.Row) ([]servers.Row, error) {
		return servers.Upsert(rows, servers.Row{Host: "203.0.113.9", Port: 22, State: "added"}), nil
	}); err != nil {
		t.Fatal(err)
	}
	if kind, _ := startKind(nil, list); kind != flow.Servers {
		t.Fatalf("a list with a server opens %q", kind)
	}
	kind, launch := startKind(&servermanagement.Door{Flow: "recover", Launch: map[string]string{"host": "h"}}, list)
	if kind != flow.Recover || launch["host"] != "h" {
		t.Fatalf("a door opens %q %v", kind, launch)
	}
}

// refusingDialer records each host it is asked to reach and reaches none.
type refusingDialer struct {
	mu    sync.Mutex
	hosts []string
}

func (d *refusingDialer) Connect(host string, _ int, _ string, _ provision.Auth) (provision.Session, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.hosts = append(d.hosts, host)
	return nil, errors.New("not dialed in tests")
}

// The wizard's second-factor reset and removal refuse a listed server that
// now answers as a different HyperDrop server, before they dial, pointing
// at Check on its row; an unchanged listed server and an unlisted host go
// on to dial.
func TestTheWizardRefusesAChangedServerUntilCheck(t *testing.T) {
	dir := t.TempDir()
	n := native.New(dir, t.TempDir(), servermanagement.Build)
	dialer := &refusingDialer{}
	n.Dial = func(*provision.HostKeys) provision.Dialer { return dialer }
	n.Health = func(_ context.Context, baseURL string) (apibase.HealthInfo, error) {
		return apibase.HealthInfo{Version: "4.2.0", ServerID: map[string]string{
			"https://203.0.113.9": "new", "https://198.51.100.4": "same"}[baseURL]}, nil
	}
	if err := n.Servers.Update(func(rows []servers.Row) ([]servers.Row, error) {
		rows = servers.Upsert(rows, servers.Row{Host: "203.0.113.9", Port: 22, ServerID: "old", State: "installed"})
		return servers.Upsert(rows, servers.Row{Host: "198.51.100.4", Port: 22, ServerID: "same", State: "installed"}), nil
	}); err != nil {
		t.Fatal(err)
	}
	a, _ := wizardSidesOver(n, dir)
	ctx := context.Background()
	form := func(host string) flow.ConnectForm {
		return flow.ConnectForm{Host: host, Port: 22, User: "root", Auth: "password", Password: "pw"}
	}

	changed := form("203.0.113.9")
	_, errReset := a.ResetSecondFactor(ctx, changed, "carol", func(flow.Event) {})
	errRemove := a.Uninstall(ctx, changed, false, func(flow.Event) {})
	for name, err := range map[string]error{"reset": errReset, "remove": errRemove} {
		var ce *flow.CodedError
		if !errors.As(err, &ce) || ce.Code != "server-changed" || !strings.Contains(ce.Message, "press Check on its row in the list") {
			t.Fatalf("%s of a changed server = %v, want server-changed pointing at Check", name, err)
		}
	}
	if len(dialer.hosts) != 0 {
		t.Fatalf("a changed server was dialed: %v", dialer.hosts)
	}

	for _, host := range []string{"198.51.100.4", "192.0.2.7"} {
		_, errReset := a.ResetSecondFactor(ctx, form(host), "carol", func(flow.Event) {})
		errRemove := a.Uninstall(ctx, form(host), false, func(flow.Event) {})
		for name, err := range map[string]error{"reset": errReset, "remove": errRemove} {
			var ce *flow.CodedError
			if errors.As(err, &ce) && ce.Code == "server-changed" {
				t.Fatalf("%s of %s refused: %v", name, host, err)
			}
		}
	}
	if want := []string{"198.51.100.4", "198.51.100.4", "192.0.2.7", "192.0.2.7"}; strings.Join(dialer.hosts, " ") != strings.Join(want, " ") {
		t.Fatalf("dialed %v, want %v", dialer.hosts, want)
	}
}

// The wizard's second-factor reset and removal refuse, before they dial,
// while the server list cannot be read.
func TestTheWizardRefusesAResetOrRemovalWhenTheListCannotBeRead(t *testing.T) {
	dir := t.TempDir()
	n := native.New(dir, t.TempDir(), servermanagement.Build)
	dialer := &refusingDialer{}
	n.Dial = func(*provision.HostKeys) provision.Dialer { return dialer }
	if err := os.WriteFile(n.Servers.Path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, _ := wizardSidesOver(n, dir)
	form := flow.ConnectForm{Host: "203.0.113.9", Port: 22, User: "root", Auth: "password", Password: "pw"}
	_, errReset := a.ResetSecondFactor(context.Background(), form, "carol", func(flow.Event) {})
	errRemove := a.Uninstall(context.Background(), form, false, func(flow.Event) {})
	for name, err := range map[string]error{"reset": errReset, "remove": errRemove} {
		var ce *flow.CodedError
		if !errors.As(err, &ce) || ce.Code != "server-changed-unknown" {
			t.Fatalf("%s with an unreadable list = %v, want server-changed-unknown", name, err)
		}
	}
	if len(dialer.hosts) != 0 {
		t.Fatalf("dialed %v", dialer.hosts)
	}
}
