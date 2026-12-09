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
	// movePaceAfter is how many messages one address change sends to the
	// accounts that are not admins before it paces itself, and movePaceEvery
	// the pause between messages after that. The relay takes a burst of 60
	// messages from one server address and one a second after it
	// (names.PushSendPerAddress); a server with hundreds of devices stays
	// under it, and the first movePaceAfter leave room in the burst for the
	// admins' messages and for the other kinds.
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
	for _, a := range admins {
		if ctx.Err() != nil {
			return true
		}
		for _, n := range fresh {
			p.deliver(ctx, a, pushKindDomainChanged, domainChangeCollapse(n.Key), domainChangeMessage(n))
		}
	}
	p.tellMove(ctx, fresh, admins)
	return true
}

// domainChangeMessage is the push for n: its words, and the two addresses
// of the change.
func domainChangeMessage(n domainconn.ChangeNotice) pushseal.Message {
	return pushseal.Message{Title: n.Title, Body: n.Body, Thread: "domain-changed", From: n.From, To: n.To}
}

// tellMove sends each change in fresh to every account the pass evaluated
// that is not in admins, in the move's words. The first movePaceAfter
// messages go out inside the pass; the accounts after them are told on a
// goroutine of their own, a message every movePaceEvery, so a large server
// neither outruns the relay's limit nor holds the pass. The changes are
// already recorded as sent: a stop mid-way drops the rest, and those phones
// follow the server at their next status instead.
func (p *pusher) tellMove(ctx context.Context, fresh []domainconn.ChangeNotice, admins []string) {
	var moves []domainconn.ChangeNotice
	for _, n := range fresh {
		moves = append(moves, domainconn.MoveNoticeOf(domainconn.Change{From: n.From, To: n.To, At: n.At}))
	}
	var others []string
	for _, u := range p.users {
		if !slices.Contains(admins, u) {
			others = append(others, u)
		}
	}
	sent := 0
	for i, u := range others {
		if ctx.Err() != nil {
			return
		}
		if sent >= movePaceAfter {
			rest := others[i:]
			p.sendSoon(func(ctx context.Context) {
				paced := func(ctx context.Context) bool { return p.pause(ctx, movePaceEvery) }
				for _, u := range rest {
					for _, n := range moves {
						if _, _, _ = p.deliverEach(ctx, u, nil, pushKindDomainChanged, domainChangeCollapse(n.Key), domainChangeMessage(n), paced); ctx.Err() != nil {
							return
						}
					}
				}
			})
			return
		}
		for _, n := range moves {
			_, _, sends := p.deliverEach(ctx, u, nil, pushKindDomainChanged, domainChangeCollapse(n.Key), domainChangeMessage(n), nil)
			sent += sends
		}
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
