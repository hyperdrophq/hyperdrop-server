package jobs

import (
	"context"
	"errors"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/native"
)

// confirmIdentity checks a listed server over SSH and records the identity
// it reports (native.Repin), which clears a changed status. A box that
// presents a new SSH host key waits for the person to trust the key it
// presented, shown on the page and never on State; the job then checks
// again adopting exactly that key, which replaces it in known_hosts and on
// the row. The key is always the one this job observed, never one an agent
// named. The result is {uname, sudo, serverID, version, hostKeyReplaced}.
func (d Deps) confirmIdentity(ctx context.Context, j *Job) error {
	f, err := d.connection(j)
	if err != nil {
		return err
	}
	const step, label = "check", "Checking the server over SSH"
	j.SetStep(step, label, "running")
	res, err := d.Actions.Check(ctx, f)
	var changed *flow.HostKeyChanged
	switch {
	case errors.As(err, &changed) && changed.Presented != "":
		j.SetStep(step, label, "done")
		if err := j.WaitHostKey(changed.Recorded, changed.Presented); err != nil {
			return err
		}
		f.HostKey, f.AdoptHostKey = changed.Presented, true
		const trust, trustLabel = "trust", "Trusting the new host key"
		j.SetStep(trust, trustLabel, "running")
		if res, err = d.Actions.Check(ctx, f); err != nil {
			j.SetStep(trust, trustLabel, "failed")
			return err
		}
		j.SetStep(trust, trustLabel, "done")
		j.SetResult("hostKeyReplaced", true)
	case err != nil:
		j.SetStep(step, label, "failed")
		return err
	default:
		j.SetStep(step, label, "done")
	}
	j.SetResult("uname", res.Uname)
	j.SetResult("sudo", res.Sudo)
	row, repinned, err := native.Repin(ctx, d.Actions, d.Servers, f.Host, f.Port)
	if err != nil {
		return &flow.CodedError{Code: "list-failed", Message: "the server answers over SSH, but the server list could not be updated: " + err.Error()}
	}
	if !repinned || row.ServerID == "" {
		return &flow.CodedError{Code: "no-identity", Message: "the SSH check passed, but the HyperDrop server did not answer with its identity; nothing was recorded"}
	}
	j.SetResult("serverID", row.ServerID)
	j.SetResult("version", row.Version)
	j.SetNext("The server's identity is recorded: reset and removal jobs on " + f.Host + " run again.")
	return nil
}
