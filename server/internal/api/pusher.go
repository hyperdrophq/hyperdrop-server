package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"strconv"
	"sync"
	"time"

	"hyperdrop/core/domainconn"
	"hyperdrop/core/inboxannounce"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/pushrelay"
	"hyperdrop/server/internal/pushseal"
)

const (
	// pushTick re-examines a delivery waiting out its quiet window: the
	// window is an interval, and nothing else would look at the clock.
	pushTick = 2 * time.Second
	// pushSweep is the slow pass that catches what no share commit wakes:
	// the domain's state and an owner's seen mark settling a held delivery.
	// It also prunes forgotten accounts and writes the heartbeat.
	pushSweep = time.Minute
	// pushAbsence is how old the heartbeat may be for this process to trust
	// what the pusher remembered. Past it, another server (a rolled-back
	// release) may have served the volume meanwhile, and the remembered
	// state would announce everything that arrived in that window at once.
	pushAbsence = 2*pushSweep + desktopIdleLimit
)

// The server's own rows in push_state live under the empty owner, which no
// account can have and PrunePushState never removes.
const (
	pushStateServer = ""
	pushStateAlive  = "alive" // the heartbeat: unix seconds of the last sweep
	pushStateInbox  = "inbox" // an owner's inboxannounce.State
)

// serverActivity is the server's own verdict for inboxannounce: always
// "at it". Whether a computer of the account speaks instead is decided per
// delivery (quiet), after the decision is recorded, so a delivery the Mac
// announced is settled and never pushed later.
var serverActivity = inboxannounce.Activity{OnConsole: true}

// pusher decides what to announce from the server's own rows, with the
// client core's pure rules, and sends each announcement to every
// registered device of its account that has not muted the kind. It runs
// only in the serving process (NewServer starts it, Drain stops it).
type pusher struct {
	db       *metadb.DB
	relay    pushrelay.Sender
	relayURL string
	incoming func(shareID string) []inboxannounce.Claim
	domain   func() (domainconn.Facts, string) // nil = no free name to watch
	now      func() time.Time

	mu      sync.Mutex
	pending bool

	// users are the accounts the previous pass evaluated; one missing now
	// unregistered its last device, and its memory is pruned at once.
	users []string
	// amnesia makes the next pass treat every owner's memory as unknown:
	// it records what exists and announces nothing (resume).
	amnesia bool

	cancel context.CancelFunc
	done   chan struct{}
}

func newPusher(db *metadb.DB, relay pushrelay.Sender, relayURL string) *pusher {
	return &pusher{db: db, relay: relay, relayURL: relayURL, now: time.Now,
		incoming: func(string) []inboxannounce.Claim { return nil }}
}

func (p *pusher) waiting() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pending
}

// start runs the pusher until stop: a pass on every share commit, on the
// tick while a delivery waits out its quiet window, and on the sweep.
func (p *pusher) start() {
	p.resume()
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel, p.done = cancel, make(chan struct{})
	wake, unsubscribe := p.db.Subscribe()
	go func() {
		defer close(p.done)
		defer unsubscribe()
		tick, sweep := time.NewTicker(pushTick), time.NewTicker(pushSweep)
		defer tick.Stop()
		defer sweep.Stop()
		p.sweep(ctx)
		for {
			select {
			case <-ctx.Done():
				return
			case <-wake:
				p.pass(ctx)
			case <-tick.C:
				if p.waiting() {
					p.pass(ctx)
				}
			case <-sweep.C:
				p.sweep(ctx)
			}
		}
	}()
}

// stop ends the loop and waits for a send in flight to finish. Calling it
// again, or on a pusher never started, is fine.
func (p *pusher) stop() {
	if p.cancel == nil {
		return
	}
	p.cancel()
	<-p.done
}

// resume decides whether this process may trust what the pusher remembered:
// only when the heartbeat says a pusher swept within pushAbsence. Otherwise
// the first pass records and announces nothing.
func (p *pusher) resume() {
	raw, ok, err := p.db.PushState(pushStateServer, pushStateAlive)
	if err != nil {
		log.Printf("push: heartbeat: %v", err)
	}
	at, perr := strconv.ParseInt(raw, 10, 64)
	p.amnesia = !ok || err != nil || perr != nil || p.now().Sub(time.Unix(at, 0)) > pushAbsence
}

// sweep is the slow pass: it forgets accounts with no registered device,
// evaluates every account, and writes the heartbeat.
func (p *pusher) sweep(ctx context.Context) {
	if err := p.db.PrunePushState(); err != nil {
		log.Printf("push: prune: %v", err)
	}
	p.pass(ctx)
	if ctx.Err() != nil {
		return
	}
	if err := p.db.SetPushState(pushStateServer, pushStateAlive, strconv.FormatInt(p.now().Unix(), 10)); err != nil {
		log.Printf("push: heartbeat: %v", err)
	}
}

// pass evaluates every account with a registered device. Accounts without
// one are not evaluated at all, and their memory is pruned, so a device
// registering later starts from what exists then.
func (p *pusher) pass(ctx context.Context) {
	users, err := p.db.PushUsers()
	if err != nil {
		log.Printf("push: %v", err)
		return
	}
	if gone(p.users, users) {
		if err := p.db.PrunePushState(); err != nil {
			log.Printf("push: prune: %v", err)
		}
	}
	p.users = users
	pending := false
	for _, u := range users {
		if ctx.Err() != nil {
			return
		}
		if p.inboxPass(ctx, u) {
			pending = true
		}
	}
	p.amnesia = false
	p.mu.Lock()
	p.pending = pending
	p.mu.Unlock()
}

// gone reports whether some account in before is missing from after; both
// are sorted (PushUsers).
func gone(before, after []string) bool {
	j := 0
	for _, u := range before {
		for j < len(after) && after[j] < u {
			j++
		}
		if j == len(after) || after[j] != u {
			return true
		}
	}
	return false
}

// quiet reports whether a computer of the account saw its owner recently:
// that computer announces, so the phone is not told twice.
func (p *pusher) quiet(username string) bool {
	active, err := p.db.DesktopActiveSince(username, p.now().Add(-desktopIdleLimit))
	return err == nil && active
}

// loadState reads what was announced; false when nothing was remembered,
// or when this process does not trust the memory (resume).
func (p *pusher) loadState(owner, kind string, v any) bool {
	if p.amnesia {
		return false
	}
	raw, ok, err := p.db.PushState(owner, kind)
	if err != nil || !ok {
		return false
	}
	return json.Unmarshal([]byte(raw), v) == nil
}

// saveState records it. It is written BEFORE anything is sent: a crash
// between the two loses a notification, which delivery never promised,
// rather than repeating one. An unchanged value writes nothing.
func (p *pusher) saveState(owner, kind string, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		return
	}
	if old, ok, _ := p.db.PushState(owner, kind); ok && old == string(raw) {
		return
	}
	if err := p.db.SetPushState(owner, kind, string(raw)); err != nil {
		log.Printf("push: remember %s for %s: %v", kind, owner, err)
	}
}

// deliver seals m to every registered device of username that takes kind
// and registered with this server's relay, and sends it. A handle the
// relay calls gone is dropped; any other failure keeps the registration
// and drops this one notification. No log line names a handle or carries
// a ciphertext.
func (p *pusher) deliver(ctx context.Context, username, kind, collapse string, m pushseal.Message) {
	targets, err := p.db.PushTargets(username)
	if err != nil {
		log.Printf("push: devices of %s: %v", username, err)
		return
	}
	for _, t := range targets {
		if t.Relay != p.relayURL || t.Mutes(kind) {
			continue
		}
		msg := m
		msg.V, msg.Kind, msg.Tag = 1, kind, t.Tag
		ct, err := pushseal.Seal(t.PublicKey, msg)
		if err != nil {
			log.Printf("push: seal for a device of %s: %v", username, err)
			continue
		}
		err = p.relay.Send(ctx, pushrelay.Message{Handle: t.Handle, Ciphertext: ct, CollapseID: collapse})
		switch {
		case errors.Is(err, pushrelay.ErrGone):
			if err := p.db.DropPushHandle(t.Handle); err != nil {
				log.Printf("push: drop a gone device of %s: %v", username, err)
			}
		case err != nil:
			log.Printf("push: %s to a device of %s: %v", kind, username, err)
		}
	}
}
