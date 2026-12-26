package jobs

import (
	"context"

	"hyperdrop/servermanagement/flow"
)

// remove uninstalls HyperDrop over SSH: the changed-server guard, the
// person's confirmation (typing the host on the page), the SSH secret, then
// Uninstall with Params.Purge. The result is {removed, purged}.
func (d Deps) remove(ctx context.Context, j *Job) error {
	if err := d.guard(ctx, j); err != nil {
		return err
	}
	host := j.Target().Host
	if err := j.WaitConfirm(host); err != nil {
		return err
	}
	f, err := d.connection(j)
	if err != nil {
		return err
	}
	purge := j.Params().Purge
	p := &progress{j: j, stepLabel: flow.RemoveStepLabel}
	if err := p.endWith(d.Actions.Uninstall(ctx, f, purge, p.event)); err != nil {
		return err
	}
	j.SetResult("removed", true)
	j.SetResult("purged", purge)
	if purge {
		j.SetNext("HyperDrop is removed from " + host + ". Its data directory and service user are deleted.")
	} else {
		j.SetNext("HyperDrop is removed from " + host + ". Its data directory is kept for a later install.")
	}
	return nil
}
