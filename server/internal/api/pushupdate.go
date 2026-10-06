package api

import (
	"context"
	"slices"

	"hyperdrop/core/updatenotice"
	"hyperdrop/server/internal/pushseal"
)

// sentUpdateKeys bounds the memory of reminders pushed: keys are per
// version and per deadline, so the newest few are all that can recur.
const sentUpdateKeys = 32

// updatePass pushes each server-update reminder due now to every admin's
// devices, once (read each pass, so a demoted admin is not told; deliver
// reaches no suspended or expired account, PushTargets). The keys sent are
// recorded BEFORE sending, and a pass that meets the reminders for the
// first time (a new server, or one back from an absence) only records
// them, so a phone registering later is not told what was already due. It
// answers whether the reminders were recorded completely.
func (p *pusher) updatePass(ctx context.Context) (complete bool) {
	if p.updates == nil {
		return true
	}
	var mem struct {
		Sent []string `json:"sent"`
	}
	known := p.loadState(pushStateServer, pushStateUpdate, &mem)
	var fresh []updatenotice.Notice
	for _, n := range p.updates() {
		if !slices.Contains(mem.Sent, n.Key) {
			fresh = append(fresh, n)
			mem.Sent = append(mem.Sent, n.Key)
		}
	}
	if len(mem.Sent) > sentUpdateKeys {
		mem.Sent = mem.Sent[len(mem.Sent)-sentUpdateKeys:]
	}
	if mem.Sent == nil {
		mem.Sent = []string{}
	}
	var admins []string
	if known && len(fresh) > 0 {
		// Who to tell is read before the keys are recorded: without it,
		// record nothing, so the next pass sends the same reminders.
		var err error
		if admins, err = p.adminNames(); err != nil {
			p.logEvery("admins", "push: admins: %v", err)
			return false
		}
	}
	if !p.saveState(pushStateServer, pushStateUpdate, mem) {
		return false
	}
	if !known || len(fresh) == 0 {
		return true
	}
	for _, a := range admins {
		if ctx.Err() != nil {
			return true
		}
		if p.quiet(a) {
			continue
		}
		for _, n := range fresh {
			p.deliver(ctx, a, pushKindServerUpdate, "su-"+n.Key, updateMessage(n))
		}
	}
	return true
}

// updateMessage carries the server's own words: core/updatenotice writes
// them for any device.
func updateMessage(n updatenotice.Notice) pushseal.Message {
	return pushseal.Message{Title: n.Title, Body: n.Body, Thread: "server-update"}
}
