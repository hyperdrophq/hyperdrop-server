package native

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/servers"
)

var _ flow.ServerList = (*List)(nil)

// lister answers Identity per host and LatestRelease with latest.
type lister struct {
	status map[string]Status
	latest string
}

func (l *lister) Identity(_ context.Context, r servers.Row) Status { return l.status[r.Host] }
func (l *lister) LatestRelease(context.Context) string             { return l.latest }

// The list reads servers.json, probes every row through ProbeAll (naming a
// newer release), forgets a row without touching the rest, and re-pins a
// listed row.
func TestTheListOverServersJSON(t *testing.T) {
	list := guardList(t,
		servers.Row{Host: "203.0.113.9", Port: 22, ServerID: "s1", Version: "4.1.0", State: "installed"},
		servers.Row{Host: "192.0.2.4", Port: 22, State: "added"})
	p := &lister{latest: "4.2.0", status: map[string]Status{
		"203.0.113.9": {State: "online", Version: "4.1.0", ServerID: "s1"},
		"192.0.2.4":   {State: "unreachable"},
	}}
	l := &List{Store: list, Probes: p}
	rows, err := l.Load()
	if err != nil || len(rows) != 2 {
		t.Fatalf("%v %v", rows, err)
	}
	got := l.Probe(context.Background(), rows)
	want := []flow.ServerStatus{{State: "online", Version: "4.1.0", ServerID: "s1", Latest: "4.2.0"}, {State: "unreachable"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("probe\n got %+v\nwant %+v", got, want)
	}

	p.status["203.0.113.9"] = Status{State: "changed", Version: "4.2.0", ServerID: "s9"}
	row, ok, err := l.Repin(context.Background(), "203.0.113.9", 22)
	if err != nil || !ok || row.ServerID != "s9" || row.Version != "4.2.0" {
		t.Fatalf("repin %+v %v %v", row, ok, err)
	}

	if err := l.Forget("192.0.2.4", 22); err != nil {
		t.Fatal(err)
	}
	rows, _ = l.Load()
	if len(rows) != 1 || rows[0].Host != "203.0.113.9" || rows[0].ServerID != "s9" {
		t.Fatalf("rows %+v", rows)
	}
}

// NewList reads the Actions' own servers.json and probes through them.
func TestNewListUsesTheActionsList(t *testing.T) {
	dir := t.TempDir()
	a := New(dir, t.TempDir(), 1)
	l := NewList(a)
	if l.Store.Path != filepath.Join(dir, "servers.json") || l.Probes != a {
		t.Fatalf("%+v", l)
	}
}
