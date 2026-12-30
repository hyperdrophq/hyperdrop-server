package cli

import (
	"context"
	"fmt"
	"strings"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/native"
	"hyperdrop/servermanagement/servers"
)

// checkAnswer is check's --json answer. Repinned is true when the check
// recorded a listed server's identity and version on its row.
type checkAnswer struct {
	OK       bool   `json:"ok"`
	Uname    string `json:"uname"`
	Sudo     string `json:"sudo"`
	Repinned bool   `json:"repinned"`
	Log      string `json:"log,omitempty"`
}

// runCheck is `check [ssh flags] [--json]`: it dials the box, reads its
// kernel and the sudo verdict and, for a listed server, re-pins the row and
// says so.
func runCheck(ctx context.Context, jobs Jobs, list servers.Store, env Env, args []string) int {
	jsonMode := wantsJSON(args)
	fs := newFlags("check")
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
		return fail(env, jsonMode, "check-failed", err)
	}
	defer unlock()
	res, err := jobs.Check(ctx, form)
	if err != nil {
		return fail(env, jsonMode, "check-failed", err)
	}
	pinned, repinned := repin(ctx, jobs, list, env, form)
	human := fmt.Sprintf("ok: %s (sudo: %s)", res.Uname, res.Sudo)
	if repinned {
		human += fmt.Sprintf("\nrecorded server identity %s version %s", pinned.ServerID, pinned.Version)
	}
	if res.Log != "" {
		human += "\n\nServer log:\n" + strings.TrimRight(res.Log, "\n")
	}
	return answer(env, jsonMode, checkAnswer{OK: true, Uname: res.Uname, Sudo: res.Sudo, Repinned: repinned, Log: res.Log}, human)
}

// repin re-pins a listed server after a successful check (native.Repin)
// and answers the row as recorded and whether it wrote. A list that cannot
// be read or written is a warning, not a failed check.
func repin(ctx context.Context, jobs Jobs, list servers.Store, env Env, form flow.ConnectForm) (servers.Row, bool) {
	row, ok, err := native.Repin(ctx, jobs, list, form.Host, form.Port)
	if err != nil {
		warn(env, "could not update the server list: %v", err)
		return servers.Row{}, false
	}
	return row, ok
}
