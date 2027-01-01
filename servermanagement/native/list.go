package native

import (
	"context"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/servers"
)

// List is the flow's ServerList over servers.json: the rows, their live
// status through ProbeAll, forgetting a row, and re-pinning one after a
// check (Repin).
type List struct {
	Store  servers.Store
	Probes Lister
}

// NewList is the list a's servers.json holds, probed through a.
func NewList(a *Actions) *List { return &List{Store: a.Servers, Probes: a} }

func (l *List) Load() ([]servers.Row, error) { return l.Store.Load() }

// Probe is ProbeAll's answer for rows, bounded by its 30 seconds.
func (l *List) Probe(ctx context.Context, rows []servers.Row) []flow.ServerStatus {
	statuses := ProbeAll(ctx, l.Probes, rows)
	out := make([]flow.ServerStatus, len(statuses))
	for i, st := range statuses {
		out[i] = flow.ServerStatus{State: st.State, Version: st.Version, ServerID: st.ServerID, Latest: st.Latest}
	}
	return out
}

// Forget removes the row for host and port; the server is not contacted.
func (l *List) Forget(host string, port int) error {
	return l.Store.Update(func(rows []servers.Row) ([]servers.Row, error) {
		return servers.Remove(rows, host, port), nil
	})
}

func (l *List) Repin(ctx context.Context, host string, port int) (servers.Row, bool, error) {
	return Repin(ctx, l.Probes, l.Store, host, port)
}
