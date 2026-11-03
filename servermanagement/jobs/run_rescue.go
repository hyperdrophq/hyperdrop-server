package jobs

import (
	"context"
	"strings"

	"hyperdrop/servermanagement/flow"
)

// rescueAccount is an account rescue: the changed-server guard, the SSH
// secret from the page, the read pass (its version, identity and accounts,
// the service running), then the page's three screens, where the person
// picks the account, chooses a new password, turning two-factor off or
// both, and confirms naming the account and the host; then the rescue,
// held to the identity the read pass found. Params only propose the account
// and the choice; nothing but the page confirms it. The result is
// {account, role, passwordSet, twoFactorCleared, serverVersion,
// othersHidden}, and never the password.
func (d Deps) rescueAccount(ctx context.Context, j *Job) error {
	params := j.Params()
	if err := params.Check(KindRescueAccount); err != nil {
		return err
	}
	if err := d.guard(ctx, j); err != nil {
		return err
	}
	f, err := d.connection(j)
	if err != nil {
		return err
	}
	read := &progress{j: j, stepLabel: flow.RescueStepLabel, prefix: "list-"}
	list, err := d.Actions.ListAccounts(ctx, f, read.event)
	if err := read.endWith(err); err != nil {
		return err
	}
	if list.Note != "" {
		j.AddLog(list.Note)
	}
	if len(list.Accounts) == 0 {
		return &flow.CodedError{Code: "no-account", Message: "this server holds no account to rescue"}
	}
	req, err := j.WaitRescue(f.Host, list, strings.TrimSpace(params.Account), params.SetPassword, params.ClearTwoFactor)
	if err != nil {
		return err
	}
	req.ExpectServerID = list.ServerID
	p := &progress{j: j, stepLabel: flow.RescueStepLabel}
	res, err := d.Actions.RescueAccount(ctx, f, req, p.event)
	if err := p.endWith(err); err != nil {
		return err
	}
	name := res.Account.Name
	if name == "" {
		name = req.Account
	}
	j.SetResult("account", name)
	j.SetResult("role", res.Account.Role)
	j.SetResult("passwordSet", res.PasswordSet)
	j.SetResult("twoFactorCleared", res.TwoFactorCleared)
	j.SetResult("serverVersion", res.Version)
	j.SetResult("othersHidden", res.AdminsOnly)
	j.SetNext(strings.Join(flow.RescueOutcome(res, req), " "))
	return nil
}
