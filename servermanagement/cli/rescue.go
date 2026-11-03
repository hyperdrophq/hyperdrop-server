package cli

import (
	"context"
	"fmt"
	"strings"

	"hyperdrop/core/provision"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/servers"
)

// rescueAnswer is rescue's --json answer for a change. It never carries the
// new password.
type rescueAnswer struct {
	Account          string `json:"account"`
	Role             string `json:"role"`
	PasswordSet      bool   `json:"passwordSet"`
	TwoFactorCleared bool   `json:"twoFactorCleared"`
	ServerVersion    string `json:"serverVersion"`
	OthersHidden     bool   `json:"othersHidden"`
}

// runRescue is `rescue [ssh flags] (--list | --account A [--set-password]
// [--clear-2fa]) [--json] [--progress=json]`: the account rescue over SSH.
// --list prints every account the box holds (administrators only on a
// server older than provision.AccountRescueSince) and changes nothing.
// --account sets a new password for A, turns its second factor off, or
// both, refusing first when the box is a listed row whose identity has
// changed, and while another job holds the box (job-running). The new
// password is never a flag: it is typed twice at a no-echo prompt on a
// terminal. A secret this command line has no terminal for (the SSH
// password or a key's passphrase, or the new password) is asked for in the
// Server Management window instead, the rescue then running as a job whose
// window also asks the person to confirm it (rescueJob).
func runRescue(ctx context.Context, jobs Jobs, list servers.Store, env Env, args []string) int {
	jsonMode := wantsJSON(args)
	fs := newFlags("rescue")
	out := addOutputFlags(fs)
	sshf := addSSHFlags(fs)
	var listOnly, setPassword, clearTwoFactor bool
	var account string
	fs.BoolVar(&listOnly, "list", false, "list the box's accounts and change nothing")
	fs.StringVar(&account, "account", "", "the HyperDrop account to rescue")
	fs.BoolVar(&setPassword, "set-password", false, "set a new password, typed twice at a prompt")
	fs.BoolVar(&clearTwoFactor, "clear-2fa", false, "turn the account's second factor off")
	if err := parse(env, fs, out, args); err != nil {
		return fail(env, jsonMode, "usage", err)
	}
	jsonMode = out.json
	switch {
	case listOnly && (account != "" || setPassword || clearTwoFactor):
		return fail(env, jsonMode, "usage", usagef("--list takes no --account, --set-password or --clear-2fa"))
	case !listOnly && account == "":
		return fail(env, jsonMode, "usage", usagef("pass --list, or --account with --set-password, --clear-2fa or both"))
	case !listOnly && !setPassword && !clearTwoFactor:
		return fail(env, jsonMode, "usage", usagef("choose what to change: --set-password, --clear-2fa or both"))
	case account != "" && !provision.ValidAccountName(account):
		return fail(env, jsonMode, "usage", usagef("--account %q is not an account name", account))
	}

	form, err := gatedForm(ctx, jobs, list, env, sshf, nil)
	if !listOnly && windowAvailable(env, err) {
		return rescueJob(ctx, env, jsonMode, out.progress, sshf.target(), account, setPassword, clearTwoFactor)
	}
	if err != nil {
		return formFailure(env, jsonMode, err)
	}
	if listOnly {
		return rescueList(ctx, jobs, env, jsonMode, out.progress, form)
	}

	newPassword := ""
	if setPassword {
		if !env.StdinTTY || env.ReadSecret == nil {
			if env.Window != nil {
				return rescueJob(ctx, env, jsonMode, out.progress, sshf.target(), account, setPassword, clearTwoFactor)
			}
			return fail(env, jsonMode, "password-needed", needed("there is no terminal to type the new password at, and no Server Management window can open"))
		}
		if newPassword, err = readNewPassword(env, account); err != nil {
			return fail(env, jsonMode, "password-needed", err)
		}
	}
	unlock, err := lockTarget(env, form, jobKindRescueAccount)
	if err != nil {
		return fail(env, jsonMode, "job-running", err)
	}
	defer unlock()
	req := flow.RescueRequest{Account: account, NewPassword: newPassword, ClearTwoFactor: clearTwoFactor}
	res, err := jobs.RescueAccount(ctx, form, req, progress(env, out.progress))
	if err != nil {
		return fail(env, jsonMode, "rescue-failed", err)
	}
	return rescueDone(env, jsonMode, res, req)
}

// readNewPassword reads the new password twice at the no-echo prompt and
// refuses two that differ or one the server's length rule refuses.
func readNewPassword(env Env, account string) (string, error) {
	pw, err := env.ReadSecret("New password for " + account + ": ")
	if err != nil || pw == "" {
		return "", needed("no new password was entered")
	}
	again, err := env.ReadSecret("New password for " + account + " again: ")
	if err != nil {
		return "", needed("the new password was not entered again")
	}
	if errs := flow.CheckRescueChoice(flow.RescueAccount{Name: account}, flow.RescueChoice{SetPassword: true, Password: pw, Again: again}); len(errs) > 0 {
		for _, id := range []string{flow.FieldRescuePassword, flow.FieldRescuePasswordAgain} {
			if msg := errs[id]; msg != "" {
				return "", needed(msg)
			}
		}
	}
	return pw, nil
}

// rescueList answers --list.
func rescueList(ctx context.Context, jobs Jobs, env Env, jsonMode bool, mode string, form flow.ConnectForm) int {
	unlock, err := lockTarget(env, form, jobKindRescueAccount)
	if err != nil {
		return fail(env, jsonMode, "job-running", err)
	}
	defer unlock()
	list, err := jobs.ListAccounts(ctx, form, progress(env, mode))
	if err != nil {
		return fail(env, jsonMode, "rescue-failed", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "HyperDrop %s on %s:", list.Version, form.Host)
	if len(list.Accounts) == 0 {
		b.WriteString("\n  no account")
	}
	for _, a := range list.Accounts {
		b.WriteString("\n  " + flow.RescueOptionTitle(a))
	}
	for _, note := range []string{list.Note, list.Hidden} {
		if note != "" {
			b.WriteString("\n" + note)
		}
	}
	return answer(env, jsonMode, list, b.String())
}

// rescueDone answers a finished rescue.
func rescueDone(env Env, jsonMode bool, res flow.RescueResult, req flow.RescueRequest) int {
	name := res.Account.Name
	if name == "" {
		name = req.Account
	}
	return answer(env, jsonMode, rescueAnswer{Account: name, Role: res.Account.Role, PasswordSet: res.PasswordSet,
		TwoFactorCleared: res.TwoFactorCleared, ServerVersion: res.Version, OthersHidden: res.AdminsOnly},
		strings.Join(flow.RescueOutcome(res, req), " "))
}

// rescueJob runs the rescue as a job whose window asks for the secrets the
// command line could not read, shows the accounts with account picked and
// the choice ticked, and asks the person to confirm, as every rescue job
// does. It answers as a rescue run here does.
func rescueJob(ctx context.Context, env Env, jsonMode bool, mode string, target flow.ConnectForm, account string, setPassword, clearTwoFactor bool) int {
	s, interrupted, err := runJob(ctx, env, mode, JobRequest{Kind: jobs.KindRescueAccount, Target: target,
		Params: jobs.Params{Account: account, SetPassword: setPassword, ClearTwoFactor: clearTwoFactor}, Agent: agentFor("rescue")})
	if err != nil {
		return fail(env, jsonMode, "rescue-failed", err)
	}
	if s.Status != jobs.StatusDone {
		return fail(env, jsonMode, "rescue-failed", jobFailure(s, interrupted, "rescue-failed"))
	}
	res := flow.RescueResult{Account: flow.RescueAccount{Name: resultString(s, "account"), Role: resultString(s, "role")},
		Version: resultString(s, "serverVersion")}
	res.PasswordSet, _ = s.Result["passwordSet"].(bool)
	res.TwoFactorCleared, _ = s.Result["twoFactorCleared"].(bool)
	res.AdminsOnly, _ = s.Result["othersHidden"].(bool)
	req := flow.RescueRequest{Account: res.Account.Name, ClearTwoFactor: res.TwoFactorCleared}
	return rescueDone(env, jsonMode, res, req)
}
