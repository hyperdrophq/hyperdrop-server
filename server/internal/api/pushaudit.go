package api

import (
	"context"
	"encoding/json"
	"time"

	"hyperdrop/core/auditnotice"
	"hyperdrop/core/pushseal"
)

// auditMemory is the push_state row of the audit-log notice: whether the
// administrators were told about the stretch the log is in, and the state
// they were told.
type auditMemory struct {
	Told  bool   `json:"told"`
	State string `json:"state,omitempty"`
}

// auditStateNow answers the state the audit log is in for everything that
// reports it: the log's own State, or, while that is empty only because the
// log has not yet written since this process started, the state of the
// stretch the administrators were told. The log keeps its start times in
// memory, so after a restart during an outage it says nothing for
// auditlog.FailingAfter; the stretch is the same one until the log has
// recorded again. It reads the stored memory as it is (p.db.PushState), so
// a request's goroutine calls it without touching the pass's absence state.
func (p *pusher) auditStateNow() string {
	return p.auditStateWith(func() (mem auditMemory, ok bool) {
		raw, stored, err := p.db.PushState(pushStateServer, pushStateAudit)
		if err != nil || !stored {
			return mem, false
		}
		return mem, json.Unmarshal([]byte(raw), &mem) == nil
	})
}

// auditStateWith is auditStateNow with the told stretch read by memory,
// which it calls only while the log has not written since this process
// started.
func (p *pusher) auditStateWith(memory func() (auditMemory, bool)) string {
	if p.auditState == nil {
		return ""
	}
	if state := p.auditState(); state != "" {
		return state
	}
	if p.auditSettled == nil || p.auditSettled() {
		return ""
	}
	if mem, ok := memory(); ok && mem.Told {
		return mem.State
	}
	return ""
}

// auditNoticePass tells every admin's devices, once per stretch, that the
// audit log has stopped recording (pushKindAuditFailing); the words are
// core/auditnotice's. It reads the state as auditStateNow does, with the
// told stretch read through loadState. That state is "" until the log has
// been paused or failing for auditlog.FailingAfter, and while the log is
// off, so the notice follows that delay and a log that is off is never reported. The
// stretch is recorded BEFORE anything is sent, after the admins are read,
// and forgotten once the state clears, so a stretch that returns is told
// again; a restart inside a stretch does not clear it. A stretch that moves
// from paused to failing is the same stretch. Like domainChangePass it never
// asks p.quiet: the computers post it from status's auditNotice, so no
// computer's activity holds the push back. It answers whether everything was
// recorded.
func (p *pusher) auditNoticePass(ctx context.Context) (complete bool) {
	if p.auditState == nil {
		return true
	}
	var mem auditMemory
	p.loadState(pushStateServer, pushStateAudit, &mem)
	state := p.auditStateWith(func() (auditMemory, bool) { return mem, true })
	if state == "" {
		if !mem.Told {
			return true
		}
		return p.saveState(pushStateServer, pushStateAudit, auditMemory{})
	}
	n, ok := auditnotice.For(state)
	if !ok || mem.Told {
		return true
	}
	admins, err := p.adminNames()
	if err != nil {
		p.logEvery("admins", "push: admins: %v", err)
		return false
	}
	if !p.saveState(pushStateServer, pushStateAudit, auditMemory{Told: true, State: state}) {
		return false
	}
	for _, a := range admins {
		if ctx.Err() != nil {
			return true
		}
		p.deliver(ctx, a, pushKindAuditFailing, auditNoticeCollapse,
			pushseal.Message{Title: n.Title, Body: n.Body, Thread: "audit-log"})
	}
	return true
}

// auditNoticeCollapse is the push's collapse id: one audit notice replaces
// the last on a device.
const auditNoticeCollapse = "audit-log"

// auditRetentionMemory is the push_state row of the lowered-retention notice:
// the key (auditnotice.RetentionNotice.Key) of the last change told.
type auditRetentionMemory struct {
	Told string `json:"told"`
}

// auditRetentionPass tells every admin but the one who chose it, once per
// change, that a lowered audit-log retention waits to take effect
// (pushKindAuditRetention); the words are core/auditnotice's, the day in this
// server's time zone. The change's key,
// audit-retention:<EraseFrom unix>:<days>:<8 hex of sha256(by)>
// (auditnotice.RetentionLowered), is recorded BEFORE anything is sent, after
// the admins are read; a lowering that replaces it has another key and is
// told again. The memory is read whatever the pusher's
// absence, since the key names one change exactly and a pending change is
// news for all of its wait. Like auditNoticePass it never asks p.quiet: the
// computers post it from status's auditRetentionNotice. It answers whether
// everything was recorded.
func (p *pusher) auditRetentionPass(ctx context.Context) (complete bool) {
	if p.auditRetention == nil {
		return true
	}
	pending, err := p.auditRetention()
	if err != nil {
		p.logEvery("audit-retention", "push: audit retention: %v", err)
		return false
	}
	if pending == nil {
		return true
	}
	n := auditnotice.RetentionLowered(pending.By, pending.Days, pending.EraseFrom.In(time.Local))
	raw, stored, err := p.db.PushState(pushStateServer, pushStateAuditRetain)
	if err != nil {
		p.logEvery("audit-retention-state", "push: audit retention memory: %v", err)
		return false
	}
	var mem auditRetentionMemory
	if stored && json.Unmarshal([]byte(raw), &mem) == nil && mem.Told == n.Key {
		return true
	}
	admins, err := p.adminNames()
	if err != nil {
		p.logEvery("admins", "push: admins: %v", err)
		return false
	}
	if !p.saveState(pushStateServer, pushStateAuditRetain, auditRetentionMemory{Told: n.Key}) {
		return false
	}
	for _, a := range admins {
		if ctx.Err() != nil {
			return true
		}
		if a == pending.By {
			continue
		}
		p.deliver(ctx, a, pushKindAuditRetention, auditRetentionCollapse,
			pushseal.Message{Title: n.Title, Body: n.Body, Thread: "audit-log"})
	}
	return true
}

// auditRetentionCollapse is the retention notice's collapse id: a newer
// lowering replaces the last on a device.
const auditRetentionCollapse = "audit-retention"
