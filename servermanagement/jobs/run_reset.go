package jobs

import (
	"context"
	"strings"

	"hyperdrop/servermanagement/flow"
)

// resetTwoFactor turns the second factor of Params.Account off over SSH:
// the changed-server guard, the person's confirmation on the page naming
// the account and the host (whatever the login, before any SSH secret is
// asked for or any session opens), the SSH secret from the page, then
// ResetSecondFactor. The result is {account, alreadyOff}.
func (d Deps) resetTwoFactor(ctx context.Context, j *Job) error {
	if err := j.Params().Check(KindResetTwoFactor); err != nil {
		return err
	}
	account := strings.TrimSpace(j.Params().Account)
	if err := d.guard(ctx, j); err != nil {
		return err
	}
	if err := j.WaitConfirmReset(j.Target().Host, account); err != nil {
		return err
	}
	f, err := d.connection(j)
	if err != nil {
		return err
	}
	p := &progress{j: j, stepLabel: flow.ResetStepLabel}
	res, err := d.Actions.ResetSecondFactor(ctx, f, account, p.event)
	if err := p.endWith(err); err != nil {
		return err
	}
	j.SetResult("account", res.Account)
	j.SetResult("alreadyOff", res.AlreadyOff)
	if res.AlreadyOff {
		j.SetNext(res.Account + " has no second factor on this server; there was nothing to reset.")
	} else {
		j.SetNext("Two-factor is off for " + res.Account + ". They sign in with just the password, then set up a fresh second factor.")
	}
	return nil
}
