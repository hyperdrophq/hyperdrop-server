package native

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/servers"
)

// prober answers Identity with status and records the rows it probed.
type prober struct {
	status Status
	probed []servers.Row
}

func (p *prober) Identity(_ context.Context, r servers.Row) Status {
	p.probed = append(p.probed, r)
	return p.status
}

func guardList(t *testing.T, rows ...servers.Row) servers.Store {
	t.Helper()
	list := servers.Store{Path: filepath.Join(t.TempDir(), "servers.json")}
	if err := list.Update(func(existing []servers.Row) ([]servers.Row, error) {
		for _, r := range rows {
			existing = servers.Upsert(existing, r)
		}
		return existing, nil
	}); err != nil {
		t.Fatal(err)
	}
	return list
}

func TestGuardChangedRefusesAListedServerWhoseIdentityChanged(t *testing.T) {
	list := guardList(t, servers.Row{Host: "203.0.113.9", Port: 22, ServerID: "old", State: "installed"})
	p := &prober{status: Status{State: "changed", ServerID: "new"}}
	err := GuardChanged(context.Background(), p, list, "203.0.113.9", 22, "check it")
	var ce *flow.CodedError
	if !errors.As(err, &ce) || ce.Code != "server-changed" ||
		ce.Message != "this address now answers as a different HyperDrop server; check it, then try again" {
		t.Fatalf("err %#v", err)
	}
	if len(p.probed) != 1 || p.probed[0].ServerID != "old" {
		t.Fatalf("probed %+v", p.probed)
	}
}

// A target with no port is the SSH default, so it finds the row on 22.
func TestGuardChangedTakesNoPortAs22(t *testing.T) {
	list := guardList(t, servers.Row{Host: "203.0.113.9", Port: 22, ServerID: "old", State: "installed"})
	p := &prober{status: Status{State: "changed", ServerID: "new"}}
	if err := GuardChanged(context.Background(), p, list, "203.0.113.9", 0, "check it"); err == nil {
		t.Fatal("port 0 did not find the row on 22")
	}
}

func TestGuardChangedPassesAnOnlineOrUnreachableServer(t *testing.T) {
	list := guardList(t, servers.Row{Host: "203.0.113.9", Port: 22, ServerID: "old", State: "installed"})
	for _, state := range []string{"online", "unreachable"} {
		p := &prober{status: Status{State: state}}
		if err := GuardChanged(context.Background(), p, list, "203.0.113.9", 22, "check it"); err != nil {
			t.Fatalf("%s: %v", state, err)
		}
	}
}

func TestGuardChangedDoesNotProbeAnUnlistedHost(t *testing.T) {
	list := guardList(t, servers.Row{Host: "203.0.113.9", Port: 22, ServerID: "old", State: "installed"})
	p := &prober{status: Status{State: "changed"}}
	if err := GuardChanged(context.Background(), p, list, "198.51.100.4", 22, "check it"); err != nil {
		t.Fatal(err)
	}
	if err := GuardChanged(context.Background(), p, list, "203.0.113.9", 2222, "check it"); err != nil {
		t.Fatal(err)
	}
	if len(p.probed) != 0 {
		t.Fatalf("probed %+v", p.probed)
	}
}

// A list that cannot be read refuses server-changed-unknown, probing
// nothing: whether the address still answers as the server it lists is
// unknown, so a reset or a removal does not go ahead as if it were unlisted.
func TestGuardChangedRefusesWhenTheListCannotBeRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "servers.json")
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &prober{status: Status{State: "online"}}
	err := GuardChanged(context.Background(), p, servers.Store{Path: path}, "203.0.113.9", 22, "check it")
	var ce *flow.CodedError
	if !errors.As(err, &ce) || ce.Code != "server-changed-unknown" || !strings.Contains(ce.Message, "servers.json") {
		t.Fatalf("err = %v, want server-changed-unknown naming the list", err)
	}
	if len(p.probed) != 0 {
		t.Fatalf("probed %+v", p.probed)
	}
}

// Repin records the identity and version a listed server reports, which is
// what clears a changed status; an unlisted host or a silent server writes
// nothing.
func TestRepinRecordsWhatAListedServerReports(t *testing.T) {
	list := guardList(t, servers.Row{Host: "203.0.113.9", Port: 22, ServerID: "old", Version: "4.1.0", State: "installed"})
	p := &prober{status: Status{State: "changed", ServerID: "new", Version: "4.2.0"}}
	row, ok, err := Repin(context.Background(), p, list, "203.0.113.9", 22)
	if err != nil || !ok || row.ServerID != "new" || row.Version != "4.2.0" {
		t.Fatalf("repin %+v %v %v", row, ok, err)
	}
	rows, _ := list.Load()
	if rows[0].ServerID != "new" || rows[0].Version != "4.2.0" {
		t.Fatalf("stored %+v", rows[0])
	}
	if _, ok, err := Repin(context.Background(), p, list, "198.51.100.1", 22); ok || err != nil {
		t.Fatalf("an unlisted host was repinned: %v %v", ok, err)
	}
	p.status = Status{State: "unreachable"}
	if _, ok, err := Repin(context.Background(), p, list, "203.0.113.9", 0); ok || err != nil {
		t.Fatalf("a silent server was repinned: %v %v", ok, err)
	}
}

// latestProber answers every row with status and names latest as the
// newest release; it records nothing, since ProbeAll asks in parallel.
type latestProber struct {
	status Status
	latest string
}

func (p *latestProber) Identity(context.Context, servers.Row) Status { return p.status }
func (p *latestProber) LatestRelease(context.Context) string         { return p.latest }

// ProbeAll answers one status per row, in order, each naming the newest
// release when it is newer than the row's server.
func TestProbeAllNamesTheNewestReleasePerRow(t *testing.T) {
	p := &latestProber{status: Status{State: "online", Version: "4.1.0"}, latest: "4.2.0"}
	got := ProbeAll(context.Background(), p, []servers.Row{{Host: "a"}, {Host: "b"}})
	if len(got) != 2 || got[0].Latest != "4.2.0" || got[1].State != "online" {
		t.Fatalf("statuses %+v", got)
	}
	if got := ProbeAll(context.Background(), p, nil); len(got) != 0 {
		t.Fatalf("no rows: %+v", got)
	}
}
