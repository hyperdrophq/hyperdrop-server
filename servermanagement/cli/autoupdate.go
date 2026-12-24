package cli

import (
	"context"
	"errors"
	"fmt"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/servers"
)

// autoUpdateAnswer is auto-update's --json answer: the switch as the box
// holds it after the command, and the server's version.
type autoUpdateAnswer struct {
	AutoUpdate  bool   `json:"autoUpdate"`
	Version     string `json:"version"`
	Unavailable string `json:"unavailable,omitempty"`
}

// runAutoUpdate is `auto-update [on|off] [ssh flags] [--json]
// [--progress=json]`: over SSH it prints whether the box's server installs
// updates on its own, or turns that on or off with the server's own
// auto-update subcommand, refusing first when the box is a listed row whose
// identity has changed, and while another job holds the box (job-running).
// The SSH secret comes from a stdin flag or a terminal prompt; without
// either the command is refused password-needed. A change signed in as an
// administrator is the Server Management window's (Automatic updates… on
// the server's row).
func runAutoUpdate(ctx context.Context, jobs Jobs, list servers.Store, env Env, args []string) int {
	jsonMode := wantsJSON(args)
	var set *bool
	if len(args) > 0 && (args[0] == "on" || args[0] == "off") {
		on := args[0] == "on"
		set, args = &on, args[1:]
	}
	fs := newFlags("auto-update")
	out := addOutputFlags(fs)
	sshf := addSSHFlags(fs)
	if err := parse(env, fs, out, args); err != nil {
		return fail(env, jsonMode, "usage", err)
	}
	jsonMode = out.json

	form, err := gatedForm(ctx, jobs, list, env, sshf, nil)
	if err != nil {
		return formFailure(env, jsonMode, err)
	}
	unlock, err := lockAutoUpdate(env, form)
	if err != nil {
		return fail(env, jsonMode, "job-running", err)
	}
	defer unlock()

	st, err := jobs.AutoUpdateOverSSH(ctx, form, set, progress(env, out.progress))
	if err != nil {
		return fail(env, jsonMode, "auto-update-failed", err)
	}
	if st.Unavailable != "" && set != nil {
		return fail(env, jsonMode, "self-update-unavailable", errors.New(st.Unavailable))
	}
	return answer(env, jsonMode, autoUpdateAnswer{AutoUpdate: st.On, Version: st.Version, Unavailable: st.Unavailable}, autoUpdateText(st))
}

// autoUpdateText is auto-update's answer on a terminal.
func autoUpdateText(st flow.AutoUpdateState) string {
	if st.Unavailable != "" {
		return st.Unavailable
	}
	if st.On {
		return fmt.Sprintf("Automatic updates are on: the server (%s) installs each new signed HyperDrop release on its own.", st.Version)
	}
	return fmt.Sprintf("Automatic updates are off: an administrator installs each update of the server (%s) from HyperDrop.", st.Version)
}

// lockAutoUpdate takes target's lock as lockTarget does, recording a change
// of its automatic updates.
func lockAutoUpdate(env Env, target flow.ConnectForm) (unlock func(), err error) {
	if env.ConfigDir == "" {
		return nil, fmt.Errorf("no config directory to lock the target in")
	}
	return jobs.LockTarget(env.ConfigDir, target, jobs.SwitchingAutoUpdate(target.Host))
}
