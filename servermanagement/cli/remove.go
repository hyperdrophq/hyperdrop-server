package cli

import (
	"context"
	"fmt"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/servers"
)

// removeAnswer is remove's --json answer.
type removeAnswer struct {
	Removed bool `json:"removed"`
	Purged  bool `json:"purged"`
}

// runRemove is `remove [ssh flags] [--purge] --confirm HOST [--json]
// [--progress=json]`: it uninstalls HyperDrop over SSH once --confirm
// repeats --host exactly, refusing first when the box is a listed row whose
// identity has changed, and reading no credential until both checks pass;
// while another job holds the box it refuses job-running before dialing.
// An SSH secret nothing on this command line can supply is asked for in
// the Server Management window, the removal then running as a job (removeJob).
func runRemove(ctx context.Context, jobs Jobs, list servers.Store, env Env, args []string) int {
	jsonMode := wantsJSON(args)
	fs := newFlags("remove")
	out := addOutputFlags(fs)
	sshf := addSSHFlags(fs)
	var purge bool
	var confirm string
	fs.BoolVar(&purge, "purge", false, "also delete the data directory and the service user")
	fs.StringVar(&confirm, "confirm", "", "the box's --host, typed again to confirm removal")
	if err := parse(env, fs, out, args); err != nil {
		return fail(env, jsonMode, "usage", err)
	}
	jsonMode = out.json

	form, err := gatedForm(ctx, jobs, list, env, sshf, func(target flow.ConnectForm) error {
		if confirm != target.Host {
			return &usageError{code: "confirm-mismatch",
				message: fmt.Sprintf("--confirm %q must equal --host %q exactly", confirm, target.Host)}
		}
		return nil
	})
	if windowAvailable(env, err) {
		return removeJob(ctx, env, jsonMode, out.progress, sshf.target(), purge)
	}
	if err != nil {
		return formFailure(env, jsonMode, err)
	}
	unlock, err := lockTarget(env, form, jobKindRemove)
	if err != nil {
		return fail(env, jsonMode, "job-running", err)
	}
	defer unlock()

	onEvent := progress(env, out.progress)
	if err := jobs.Uninstall(ctx, form, purge, onEvent); err != nil {
		return fail(env, jsonMode, "remove-failed", err)
	}
	return removeDone(env, jsonMode, form.Host, purge)
}

// removeDone answers a finished removal from host.
func removeDone(env Env, jsonMode bool, host string, purge bool) int {
	human := fmt.Sprintf("HyperDrop is removed from %s. Its data directory is kept for a later install.", host)
	if purge {
		human = fmt.Sprintf("HyperDrop is removed from %s. Its data directory and service user are deleted.", host)
	}
	return answer(env, jsonMode, removeAnswer{Removed: true, Purged: purge}, human)
}

// removeJob runs the removal as a job whose window asks for the SSH secret
// the command line could not read. The window also asks the person to
// confirm by typing the host, as every removal job does, --confirm
// notwithstanding.
func removeJob(ctx context.Context, env Env, jsonMode bool, mode string, target flow.ConnectForm, purge bool) int {
	s, interrupted, err := runJob(ctx, env, mode, JobRequest{Kind: jobs.KindRemove, Target: target,
		Params: jobs.Params{Purge: purge}, Agent: agentFor("remove")})
	if err != nil {
		return fail(env, jsonMode, "remove-failed", err)
	}
	if s.Status != jobs.StatusDone {
		return fail(env, jsonMode, "remove-failed", jobFailure(s, interrupted, "remove-failed"))
	}
	purged, _ := s.Result["purged"].(bool)
	return removeDone(env, jsonMode, target.Host, purged)
}
