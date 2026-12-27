package native

import (
	"context"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/servers"
)

// Prober probes a listed server's identity; *Actions is one.
type Prober interface {
	Identity(ctx context.Context, r servers.Row) Status
}

// GuardChanged is the changed-server guard a second-factor reset and a
// removal run before reading any credential or dialing: a host and port
// that name a listed row have the row's identity probed (bounded, as every
// Identity probe is, and never looking up a release), and a "changed"
// answer is refused with code server-changed. Its message says the address
// answers as a different HyperDrop server, then confirm (how the caller's
// user confirms it), then "then try again". A port of 0 is 22. A host that
// is not listed is not probed. A list that cannot be read is refused with
// code server-changed-unknown and nothing is probed: whether the address
// still answers as the server it lists cannot be told.
func GuardChanged(ctx context.Context, p Prober, list servers.Store, host string, port int, confirm string) error {
	rows, err := list.Load()
	if err != nil {
		return &flow.CodedError{Code: "server-changed-unknown",
			Message: "the server list cannot be read, so whether this address still answers as the server it lists is unknown (" +
				err.Error() + "); repair or move that file aside, then try again"}
	}
	if port == 0 {
		port = 22
	}
	row, ok := servers.Find(rows, targetKey(host, port))
	if !ok {
		return nil
	}
	if st := p.Identity(ctx, row); st.State == "changed" {
		return &flow.CodedError{Code: "server-changed",
			Message: "this address now answers as a different HyperDrop server; " + confirm + ", then try again"}
	}
	return nil
}

// Repin runs after a successful check of host and port: when they name a
// listed row, it probes the row's identity and, when the server answers
// with an identity or a version, records both on the row. It is the one
// place a first-seen or changed server identity is written, which is what
// clears a "changed" status. It answers the row as recorded and true when
// it wrote; an unlisted target or a server that does not answer writes
// nothing. A port of 0 is 22.
func Repin(ctx context.Context, p Prober, list servers.Store, host string, port int) (servers.Row, bool, error) {
	rows, err := list.Load()
	if err != nil {
		return servers.Row{}, false, err
	}
	if port == 0 {
		port = 22
	}
	row, ok := servers.Find(rows, targetKey(host, port))
	if !ok {
		return servers.Row{}, false, nil
	}
	st := p.Identity(ctx, row)
	if (st.State != "online" && st.State != "changed") || (st.ServerID == "" && st.Version == "") {
		return servers.Row{}, false, nil
	}
	var pinned servers.Row
	if err := list.Update(func(rows []servers.Row) ([]servers.Row, error) {
		for i := range rows {
			if rows[i].ID != row.ID {
				continue
			}
			if st.ServerID != "" {
				rows[i].ServerID = st.ServerID
			}
			if st.Version != "" {
				rows[i].Version = st.Version
			}
			pinned = rows[i]
		}
		return rows, nil
	}); err != nil {
		return servers.Row{}, false, err
	}
	return pinned, pinned.ID != "", nil
}
