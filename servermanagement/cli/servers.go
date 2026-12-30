package cli

import (
	"context"
	"fmt"
	"strings"
	"text/tabwriter"

	"hyperdrop/core/accountrule"
	"hyperdrop/servermanagement/native"
	"hyperdrop/servermanagement/servers"
)

// serverSubcommands names servers' own subcommands.
var serverSubcommands = []string{"list", "add", "forget"}

// runServers dispatches `servers <subcommand> ...`.
func runServers(ctx context.Context, jobs Jobs, list servers.Store, env Env, args []string) int {
	if len(args) == 0 {
		return fail(env, false, "usage", usagef("name a servers subcommand: %s", strings.Join(serverSubcommands, ", ")))
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		return runServersList(ctx, jobs, list, env, rest)
	case "add":
		return runServersAdd(ctx, jobs, list, env, rest)
	case "forget":
		return runServersForget(ctx, jobs, list, env, rest)
	default:
		return fail(env, wantsJSON(rest), "usage",
			usagef("unknown servers subcommand %q: the subcommands are %s", sub, strings.Join(serverSubcommands, ", ")))
	}
}

// serverEntry is one row of `servers list --json`: the row's own fields plus
// its live probe.
type serverEntry struct {
	servers.Row
	Status      string `json:"status"`
	LiveVersion string `json:"liveVersion"`
	Latest      string `json:"latest,omitempty"`
}

// serversListAnswer is `servers list --json`'s answer.
type serversListAnswer struct {
	Servers []serverEntry `json:"servers"`
}

// runServersList is `servers list [--json]`: every listed row with its
// status, probed in parallel. The table notes a row's recorded state beside
// its live status when that state is neither installed nor added.
func runServersList(ctx context.Context, jobs Jobs, list servers.Store, env Env, args []string) int {
	jsonMode := wantsJSON(args)
	fs := newFlags("servers list")
	out := addOutputFlags(fs)
	if err := parse(env, fs, out, args); err != nil {
		return fail(env, jsonMode, "usage", err)
	}
	jsonMode = out.json

	rows, err := list.Load()
	if err != nil {
		return fail(env, jsonMode, "list-failed", err)
	}
	statuses := native.ProbeAll(ctx, jobs, rows)

	if jsonMode {
		entries := make([]serverEntry, len(rows))
		for i, r := range rows {
			entries[i] = serverEntry{Row: r, Status: statuses[i].State, LiveVersion: statuses[i].Version, Latest: statuses[i].Latest}
		}
		writeJSON(env.Stdout, serversListAnswer{Servers: entries})
		return 0
	}

	w := tabwriter.NewWriter(env.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tHOST\tDOMAIN\tSTATE\tVERSION")
	for i, r := range rows {
		st := statuses[i]
		domain := accountrule.OneLine(r.Domain)
		if domain == "" {
			domain = "-"
		}
		version := st.Version
		if version == "" {
			version = accountrule.OneLine(r.Version)
		}
		var notes []string
		switch r.State {
		case "installed", "added":
		case "unknown":
			notes = append(notes, "unknown: install did not finish")
		default:
			notes = append(notes, r.State)
		}
		if st.State == "changed" {
			notes = append(notes, "CHANGED: run check")
		}
		if st.Latest != "" {
			notes = append(notes, "update available: "+st.Latest)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s", r.ID, r.Host, domain, st.State, version)
		if len(notes) > 0 {
			fmt.Fprintf(w, "\t%s", strings.Join(notes, "; "))
		}
		fmt.Fprintln(w)
	}
	w.Flush()
	return 0
}

// runServersAdd is `servers add [ssh flags] [--json]`: it adds a server this
// Server Management did not install.
func runServersAdd(ctx context.Context, jobs Jobs, list servers.Store, env Env, args []string) int {
	jsonMode := wantsJSON(args)
	fs := newFlags("servers add")
	out := addOutputFlags(fs)
	sshf := addSSHFlags(fs)
	if err := parse(env, fs, out, args); err != nil {
		return fail(env, jsonMode, "usage", err)
	}
	jsonMode = out.json
	form, err := sshf.form(env)
	if err != nil {
		return formFailure(env, jsonMode, err)
	}
	unlock, err := holdBusy(env, form.Host)
	if err != nil {
		return fail(env, jsonMode, "add-failed", err)
	}
	defer unlock()
	row, err := jobs.AddExisting(ctx, form)
	if err != nil {
		return fail(env, jsonMode, "add-failed", err)
	}
	return answer(env, jsonMode, row, fmt.Sprintf("added %s as %s", row.Host, row.ID))
}

// forgetAnswer is `servers forget`'s --json answer.
type forgetAnswer struct {
	Forgotten string `json:"forgotten"`
}

// runServersForget is `servers forget <id|host> [--json]`: it removes the
// row only, and never dials the server.
func runServersForget(_ context.Context, _ Jobs, list servers.Store, env Env, args []string) int {
	if len(args) == 0 {
		return fail(env, wantsJSON(args), "usage", usagef("servers forget: name a server id or host"))
	}
	key, rest := args[0], args[1:]
	jsonMode := wantsJSON(rest)
	fs := newFlags("servers forget")
	out := addOutputFlags(fs)
	if err := parse(env, fs, out, rest); err != nil {
		return fail(env, jsonMode, "usage", err)
	}
	jsonMode = out.json

	var forgotten bool
	if err := list.Update(func(rows []servers.Row) ([]servers.Row, error) {
		row, ok := servers.Find(rows, key)
		if !ok {
			return rows, nil
		}
		forgotten = true
		return servers.Remove(rows, row.Host, row.Port), nil
	}); err != nil {
		return fail(env, jsonMode, "forget-failed", err)
	}
	if !forgotten {
		return fail(env, jsonMode, "no-such-server", fmt.Errorf("no server matches %q", key))
	}
	return answer(env, jsonMode, forgetAnswer{Forgotten: key}, fmt.Sprintf("forgot %s", key))
}
