package api

import (
	"context"

	"hyperdrop/core/pushseal"
	"hyperdrop/core/updatenotice"
)

// sentUpdateKeys bounds the memory of reminders pushed: keys are per
// version, so the newest few are all that can recur.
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
	// An absence (amnesia) only stops this pass from sending: the reminders
	// already pushed stay remembered, so they are not pushed again when they
	// are next due (a rebooted server reads its manifest minutes after its
	// first pass).
	mem, known, _, err := p.sentMemory(pushStateUpdate)
	if err != nil {
		p.logEvery("update-state", "push: server-update memory: %v", err)
		return false
	}
	var fresh []updatenotice.Notice
	for _, n := range p.updates() {
		if !mem.note(n.Key) {
			fresh = append(fresh, n)
		}
	}
	admins, ok := p.recordSent(pushStateUpdate, mem, sentUpdateKeys, known && len(fresh) > 0)
	if !ok {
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
