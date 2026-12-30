package cli

import (
	"context"
	"fmt"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/native"
	"hyperdrop/servermanagement/servers"
)

// resetAnswer is reset-2fa's --json answer.
type resetAnswer struct {
	Account    string `json:"account"`
	AlreadyOff bool   `json:"alreadyOff"`
}

// runReset is `reset-2fa [ssh flags] --account A [--json] [--progress=json]`:
// it turns account's second factor off over SSH, refusing first when the
// box is a listed row whose identity has changed, and while another job
// holds the box (job-running). An SSH secret nothing on
// this command line can supply is asked for in the Server Management window, the
// reset then running as a job (resetJob).
func runReset(ctx context.Context, jobs Jobs, list servers.Store, env Env, args []string) int {
	jsonMode := wantsJSON(args)
	fs := newFlags("reset-2fa")
	out := addOutputFlags(fs)
	sshf := addSSHFlags(fs)
	var account string
	fs.StringVar(&account, "account", "", "the HyperDrop account whose second factor to reset")
	if err := parse(env, fs, out, args); err != nil {
		return fail(env, jsonMode, "usage", err)
	}
	jsonMode = out.json
	if account == "" {
		return fail(env, jsonMode, "usage", usagef("--account is required"))
	}

	form, err := gatedForm(ctx, jobs, list, env, sshf, nil)
	if windowAvailable(env, err) {
		return resetJob(ctx, env, jsonMode, out.progress, sshf.target(), account)
	}
	if err != nil {
		return formFailure(env, jsonMode, err)
	}
	unlock, err := lockTarget(env, form, jobKindResetTwoFactor)
	if err != nil {
		return fail(env, jsonMode, "job-running", err)
	}
	defer unlock()

	onEvent := progress(env, out.progress)
	res, err := jobs.ResetSecondFactor(ctx, form, account, onEvent)
	if err != nil {
		return fail(env, jsonMode, "reset-failed", err)
	}
	return resetDone(env, jsonMode, res)
}

// resetDone answers a finished reset.
func resetDone(env Env, jsonMode bool, res flow.ResetResult) int {
	human := fmt.Sprintf("Two-factor is off for %s. Sign in with just the password, then set up a fresh second factor.", res.Account)
	if res.AlreadyOff {
		human = fmt.Sprintf("%s has no second factor on this server; there was nothing to reset.", res.Account)
	}
	return answer(env, jsonMode, resetAnswer{Account: res.Account, AlreadyOff: res.AlreadyOff}, human)
}

// resetJob runs the reset as a job whose window asks for the SSH secret
// the command line could not read, and answers as a reset run here does.
func resetJob(ctx context.Context, env Env, jsonMode bool, mode string, target flow.ConnectForm, account string) int {
	s, interrupted, err := runJob(ctx, env, mode, JobRequest{Kind: jobs.KindResetTwoFactor, Target: target,
		Params: jobs.Params{Account: account}, Agent: agentFor("reset-2fa")})
	if err != nil {
		return fail(env, jsonMode, "reset-failed", err)
	}
	if s.Status != jobs.StatusDone {
		return fail(env, jsonMode, "reset-failed", jobFailure(s, interrupted, "reset-failed"))
	}
	res := flow.ResetResult{Account: resultString(s, "account")}
	res.AlreadyOff, _ = s.Result["alreadyOff"].(bool)
	return resetDone(env, jsonMode, res)
}

// guardChanged is the changed-server guard (native.GuardChanged) reset-2fa
// and remove run before reading any credential: a "changed" answer for a
// listed host refuses before a password, a passphrase or a --password-stdin
// line is ever read, and before any SSH connection is attempted. A server
// list that cannot be read refuses server-changed-unknown the same way.
func guardChanged(ctx context.Context, jobs Jobs, list servers.Store, target flow.ConnectForm) error {
	return native.GuardChanged(ctx, jobs, list, target.Host, target.Port, confirmByCheck(target.Host))
}

// confirmByCheck is how a command line user confirms a changed server at
// host: check re-records a listed server's identity once its SSH check
// passes. The command's guard and its job's guard both name it.
func confirmByCheck(host string) string {
	return fmt.Sprintf("run `hyperdrop-server-management check --host %s ...` to confirm it", host)
}

// gatedForm validates the SSH flags enough to know the target (host, port,
// user and auth kind) without reading any credential, runs extraGate
// against that target when it is not nil, then runs the changed-server
// guard, and only reads the SSH credential once every gate has passed: a
// refused target never prompts for a password, a passphrase or a
// --password-stdin line it will not use. extraGate lets remove check
// --confirm ahead of the guard. A secret nothing can supply is a noSource
// refusal, raised only once every gate has passed.
func gatedForm(ctx context.Context, jobs Jobs, list servers.Store, env Env, sshf *sshFlags, extraGate func(flow.ConnectForm) error) (flow.ConnectForm, error) {
	if err := sshf.validate(); err != nil {
		return flow.ConnectForm{}, err
	}
	target := sshf.target()
	if extraGate != nil {
		if err := extraGate(target); err != nil {
			return flow.ConnectForm{}, err
		}
	}
	if err := guardChanged(ctx, jobs, list, target); err != nil {
		return flow.ConnectForm{}, err
	}
	return sshf.form(env)
}
