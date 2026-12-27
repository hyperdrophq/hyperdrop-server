package native

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/serverdl"
	"hyperdrop/servermanagement/servers"
)

// Status is a row's live state from its public health answer.
type Status struct {
	State    string // "online", "unreachable" or "changed"
	Version  string // what the server reports, when it answers
	ServerID string // the identity the server reports, when it answers
	Latest   string // the newest released server, when known and newer than Version (WithLatest)
}

// WithLatest is s naming latest as an available update when latest is a
// newer release than the version s reports; otherwise s is unchanged.
func (s Status) WithLatest(latest string) Status {
	if versionNewer(latest, s.Version) {
		s.Latest = latest
	}
	return s
}

// Identity probes r's server's health alone: its host when that is an IPv4
// address, else its domain. State is "unreachable" when nothing answers
// within ProbeWait, "changed" when the answer names a non-empty server
// identity different from a non-empty one already on the row, and "online"
// otherwise. A row with no recorded identity yet (an AddExisting probed
// while the box was unreachable) reports "online" on first sighting rather
// than "changed": Identity is read-only and never records the identity it
// just saw, which is `check`'s job. It never looks up the newest release;
// LatestRelease does, once for any number of rows.
func (a *Actions) Identity(ctx context.Context, r servers.Row) Status {
	target := r.Host
	if ip, err := netip.ParseAddr(r.Host); err != nil || !ip.Is4() {
		target = r.Domain
	}
	h, ok := a.probe(ctx, "https://"+target)
	if !ok {
		return Status{State: "unreachable"}
	}
	st := Status{State: "online", Version: h.Version, ServerID: h.ServerID}
	if h.ServerID != "" && r.ServerID != "" && h.ServerID != r.ServerID {
		st.State = "changed"
	}
	return st
}

// LatestRelease is the newest released server's version, from
// Downloads.Latest bounded by ProbeWait: empty on an error or a timeout,
// never the error itself.
func (a *Actions) LatestRelease(ctx context.Context) string {
	pctx, cancel := context.WithTimeout(ctx, a.ProbeWait)
	defer cancel()
	type result struct {
		r   serverdl.Release
		err error
	}
	ch := make(chan result, 1)
	go func() {
		r, err := a.Downloads.Latest(pctx)
		ch <- result{r, err}
	}()
	select {
	case res := <-ch:
		if res.err != nil {
			return ""
		}
		return res.r.Version
	case <-pctx.Done():
		return ""
	}
}

// Lister is what ProbeAll asks; *Actions is one.
type Lister interface {
	Prober
	LatestRelease(ctx context.Context) string
}

// probeAllWait is the deadline of the context ProbeAll hands every probe
// and the release lookup, on top of each probe's own timeout.
const probeAllWait = 30 * time.Second

// ProbeAll probes every row's identity in parallel, alongside one lookup
// of the newest release for all of them, and answers one Status per row in
// the same order, each naming that release when it is newer than the row's
// server. It waits for every probe and the lookup to return: each is
// bounded by its own timeout and by the probeAllWait context, so the call
// ends as soon as the slowest of them honours its context.
func ProbeAll(ctx context.Context, p Lister, rows []servers.Row) []Status {
	pctx, cancel := context.WithTimeout(ctx, probeAllWait)
	defer cancel()
	out := make([]Status, len(rows))
	var latest string
	var wg sync.WaitGroup
	if len(rows) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			latest = p.LatestRelease(pctx)
		}()
	}
	for i, r := range rows {
		wg.Add(1)
		go func(i int, r servers.Row) {
			defer wg.Done()
			out[i] = p.Identity(pctx, r)
		}(i, r)
	}
	wg.Wait()
	for i := range out {
		out[i] = out[i].WithLatest(latest)
	}
	return out
}

// AddExisting adds a server this Server Management did not install: it checks the
// SSH connection, then probes the box's health for its version, identity and
// domain. An unreachable health answer still adds the row, with an empty
// ServerID. The row stores the host key the check verified, so it pins
// that key even if known_hosts later loses the host's line. A host already
// listed keeps its row's identity (servers.Merge: its ID, admin account,
// pinned host key unless the check adopted a new one, and whatever the
// probe did not learn), its recorded server identity (Repin, run by a
// check, is the one place that re-pins it), an installed row its state and
// date, and an added row its date; the login is the one just checked.
func (a *Actions) AddExisting(ctx context.Context, f flow.ConnectForm) (servers.Row, error) {
	_, hostKey, err := a.check(ctx, f)
	if err != nil {
		return servers.Row{}, err
	}
	if hostKey == "" {
		hostKey = f.HostKey
	}
	h, _ := a.probe(ctx, "https://"+f.Host)
	row := servers.Row{
		Host: f.Host, Port: f.Port, User: f.User, Auth: f.Auth, KeyPath: f.KeyPath, HostKey: hostKey,
		Domain: h.Domain, ServerID: h.ServerID, Version: h.Version, State: "added", Since: time.Now(),
	}
	// Merge assigns the row's ID on its own copy, so the stored row (with
	// its ID) is read back out of the list it just wrote.
	var stored servers.Row
	if err := a.Servers.Update(func(rows []servers.Row) ([]servers.Row, error) {
		for _, r := range rows {
			if r.Host != row.Host || r.Port != row.Port {
				continue
			}
			if r.ServerID != "" {
				row.ServerID = r.ServerID
			}
			if r.HostKey != "" && !f.AdoptHostKey {
				row.HostKey = r.HostKey
			}
			switch r.State {
			case "installed":
				row.State, row.Since = r.State, r.Since
			case "added":
				row.Since = r.Since
			}
		}
		out := servers.Merge(rows, row)
		for _, r := range out {
			if r.Host == row.Host && r.Port == row.Port {
				stored = r
			}
		}
		return out, nil
	}); err != nil {
		return servers.Row{}, err
	}
	return stored, nil
}
