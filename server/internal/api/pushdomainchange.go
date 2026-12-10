package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"hyperdrop/core/domainconn"
	"hyperdrop/core/pushseal"
)

// sentDomainChangeKeys bounds the memory of address changes pushed: the
// server lists no more than domainconn.ChangesKept at a time.
const sentDomainChangeKeys = 16

const (
	// movePaceAfter is how many messages one address change sends, to
	// admins and to everyone else together, before it paces itself, and
	// movePaceEvery
	// the pause between messages after that. The relay takes a burst of 60
	// messages from one server address and one a second after it
	// (names.PushSendPerAddress); a server with hundreds of devices stays
	// under it, and the first movePaceAfter, admins' messages among them,
	// leave room in the burst for the other kinds.
	movePaceAfter = 50
	movePaceEvery = time.Second
)

// domainChangePass pushes each address change not yet told, once, to every
// account with a registered device: an admin in the alarm's words
// (domainconn.NoticeOf), every other account in the move's
// (domainconn.MoveNoticeOf), each message carrying the two addresses so the
// phone can follow. Admins are read each pass, so a demoted admin is told as
// a user is, and deliver reaches no suspended or expired account. The keys
// are recorded BEFORE sending, and a pass that meets the changes for the
// first time (a new server, or one back from an absence) only records those
// older than pushAbsence and sends the newer ones. Unlike the reminders it
// never asks p.quiet: a computer in use must not silence the one warning an
// administrator who did not move the server needs, and a phone follows a
// move whatever a computer is doing. It answers whether the changes were
// recorded completely.
func (p *pusher) domainChangePass(ctx context.Context) (complete bool) {
	if p.domainChanges == nil {
		return true
	}
	raw, stored, err := p.db.PushState(pushStateServer, pushStateDomainChange)
	if err != nil {
		p.logEvery("domain-change-state", "push: domain-change memory: %v", err)
		return false
	}
	var mem sentKeys
	parsed := stored && json.Unmarshal([]byte(raw), &mem) == nil
	if !parsed {
		mem = sentKeys{}
	}
	known := parsed && !(p.amnesia && !p.recorded[pushStateServer])
	// Without trusted memory a change older than pushAbsence is backlog and
	// is only recorded; a newer one is news (a domain changed at boot, or
	// between boot and the first pass) and is sent. Memory stored but
	// unreadable sends nothing.
	unreadable := stored && !parsed
	now := p.now()
	var fresh []domainconn.ChangeNotice
	for _, n := range p.domainChanges() {
		if !mem.note(n.Key) && (known || !unreadable && now.Sub(n.At) <= pushAbsence) {
			fresh = append(fresh, n)
		}
	}
	admins, ok := p.recordSent(pushStateDomainChange, mem, sentDomainChangeKeys, len(fresh) > 0)
	if !ok {
		return false
	}
	if len(fresh) == 0 {
		return true
	}
	p.tellChanges(ctx, fresh, admins)
	return true
}

// domainChangeMessage is the push for n: its words, and the two addresses
// of the change.
func domainChangeMessage(n domainconn.ChangeNotice) pushseal.Message {
	return pushseal.Message{Title: n.Title, Body: n.Body, Thread: "domain-changed", From: n.From, To: n.To}
}

// moveJob is one change told to one account: the message and its collapse
// id.
type moveJob struct {
	user, collapse string
	message        pushseal.Message
}

// tellChanges sends each change in fresh to every account the pass
// evaluated: the admins first, in the alarm's words, then every other
// account in the move's. Every message of the pass, an admin's included,
// counts against one budget: the first movePaceAfter go out inside the
// pass, and from the device the budget ends at the rest are sent on a
// goroutine of their own, a message every movePaceEvery, so a large server
// neither outruns the relay's limit nor holds the pass. The changes are
// already recorded as sent: a stop mid-way drops the rest, and those phones
// follow the server at their next status instead.
func (p *pusher) tellChanges(ctx context.Context, fresh []domainconn.ChangeNotice, admins []string) {
	var jobs []moveJob
	for _, a := range admins {
		for _, n := range fresh {
			jobs = append(jobs, moveJob{a, domainChangeCollapse(n.Key), domainChangeMessage(n)})
		}
	}
	for _, u := range p.users {
		if slices.Contains(admins, u) {
			continue
		}
		for _, n := range fresh {
			move := domainconn.MoveNoticeOf(domainconn.Change{From: n.From, To: n.To, At: n.At})
			jobs = append(jobs, moveJob{u, domainChangeCollapse(n.Key), domainChangeMessage(move)})
		}
	}
	sent, spent := 0, false
	budget := func(context.Context) bool {
		if sent >= movePaceAfter {
			spent = true
			return false
		}
		sent++
		return true
	}
	for i, j := range jobs {
		if ctx.Err() != nil {
			return
		}
		answered, _, _ := p.deliverEach(ctx, j.user, nil, pushKindDomainChanged, j.collapse, j.message, budget)
		if !spent {
			continue
		}
		// The budget ended inside this account: its devices already
		// answered about are skipped, and the rest of it goes first.
		rest := jobs[i:]
		p.sendSoon(func(ctx context.Context) {
			paced := func(ctx context.Context) bool { return p.pause(ctx, movePaceEvery) }
			skip := answered
			for _, j := range rest {
				if p.deliverEach(ctx, j.user, skip, pushKindDomainChanged, j.collapse, j.message, paced); ctx.Err() != nil {
					return
				}
				skip = nil
			}
		})
		return
	}
}

// pauseFor waits d and answers false when ctx ended first.
func pauseFor(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// domainChangeCollapse is the push's collapse id, dc-<24 hex>: a SHA-256 of
// the change's key, stable per change and of a fixed length whatever the
// domain's, well inside the relay's 64 characters.
func domainChangeCollapse(key string) string {
	sum := sha256.Sum256([]byte("domainChanged\x00" + key))
	return "dc-" + hex.EncodeToString(sum[:12])
}
