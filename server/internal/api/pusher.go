package api

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"hyperdrop/core/domainconn"
	"hyperdrop/core/inboxannounce"
	"hyperdrop/core/pushseal"
	"hyperdrop/core/updatenotice"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/pushrelay"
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
	pushStateServer       = ""
	pushStateAlive        = "alive"          // the heartbeat: unix seconds of the last sweep
	pushStateInbox        = "inbox"          // an owner's inboxannounce.State
	pushStateRevoke       = "revoke"         // an owner's revokeannounce.State
	pushStateDomain       = "domain"         // the server's domainconn.Memory
	pushStateUpdate       = "serverUpdate"   // the server-update reminder keys pushed
	pushStateDomainChange = "domainChange"   // the address-change keys pushed (pushdomainchange.go)
	pushStateSignIn       = "signIn"         // an owner's announced phone sign-ins (pushsignin.go)
	pushStateLogin        = "login"          // the company-login notice keys pushed (pushlogin.go)
	pushStateLoginTrust   = "loginTrust"     // the company-login trust-change keys pushed (pushlogintrust.go)
	pushStateAudit        = "audit"          // whether the audit log's stretch was told (pushaudit.go)
	pushStateAuditRetain  = "auditRetention" // the key of the lowered retention told (pushaudit.go)
)

// pushLogEvery is how often one recurring failure is logged: a pass runs
// every pushTick while a delivery waits, and a failure that holds one
// would otherwise log on every tick.
const pushLogEvery = time.Minute

// serverActivity is the server's own verdict for inboxannounce and
// revokeannounce: always "at it". Whether a computer of the account speaks
// instead is decided per owner (quiet): a quiet owner's announcements are
// recorded like sent ones and never pushed, so what the Mac announced is
// settled and never pushed later.
var serverActivity = inboxannounce.Activity{OnConsole: true}

// serverPresence is the server's presence for inboxannounce and
// revokeannounce: always unknown, which leaves their verdict to
// serverActivity. Who was at a computer is a device's question about its
// own banners; the pusher answers it with quiet.
func serverPresence(time.Time) inboxannounce.Presence { return inboxannounce.PresenceUnknown }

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
	updates  func() []updatenotice.Notice      // nil = nothing to watch
	// domainChanges lists the address changes to tell admins of; nil = none.
	domainChanges func() []domainconn.ChangeNotice
	// logins reads the company logins the admins are told about
	// (pushlogin.go); nil = none.
	logins func() ([]loginFacts, error)
	// auditState answers the audit log's auditlog.Log.State (pushaudit.go);
	// nil = nothing to watch.
	auditState func() string
	// auditSettled answers auditlog.Log.Settled; nil = settled.
	auditSettled func() bool
	// auditRetention answers the lowered audit-log retention waiting to
	// take effect, nil when none waits, or the error reading it
	// (pushaudit.go); a nil func watches nothing.
	auditRetention func() (*auditRetentionPending, error)
	revoked        func(owner string) ([]metadb.RevokedSource, error)
	now            func() time.Time
	// setState, unseenOf, adminNames and tokenLive are the database calls
	// whose failure changes what is sent; tests replace them to fail.
	setState   func(owner, kind, value string) error
	unseenOf   func(owner string) (int, error)
	adminNames func() ([]string, error)
	tokenLive  func(owner, tokenID string, now time.Time) (kind string, live bool, err error)
	// pause waits d between two paced sends (pushdomainchange.go) and
	// answers false when ctx ended first; tests replace it.
	pause func(ctx context.Context, d time.Duration) bool
	// dropNotice settles an owed share notice (pushshareadded.go).
	dropNotice func(shareID, username, kind string) error
	// secret keys the shareAdded collapse id: the volume secret's subkey for
	// shareAddedKeyInfo.
	secret []byte

	mu sync.Mutex
	// pending holds the accounts with a delivery waiting out its quiet
	// window, which the tick evaluates again.
	pending map[string]struct{}

	// users are the accounts the previous pass evaluated; one missing now
	// unregistered its last device, and its memory is pruned at once.
	users []string
	// amnesia makes passes treat an owner's memory as unknown until a pass
	// has recorded that owner completely (recorded): it records what exists
	// and announces nothing (resume).
	amnesia  bool
	recorded map[string]bool

	// logged is when each recurring failure was last logged (logEvery),
	// under loggedMu: the shareAdded pass logs from its own goroutine.
	loggedMu sync.Mutex
	logged   map[string]time.Time

	// signInMu serialises recording phone sign-ins: a read and a write of
	// one owner's push_state row (pushsignin.go), and signInSending, the
	// token ids of the sign-ins being sent now.
	signInMu      sync.Mutex
	signInSending map[string]bool

	// shareAdding is set while a shareAdded pass runs (pushshareadded.go),
	// and noticeAnswered, read and written only by that pass, holds per owed
	// notice the devices the relay already answered about.
	shareAdding    atomic.Bool
	noticeAnswered map[string][]string

	// sends are the deliveries running on their own goroutine (sendSoon),
	// under sendsCtx; stop cancels it and waits for them, after which
	// sendSoon starts none.
	sendsMu      sync.Mutex
	sends        sync.WaitGroup
	sendsCtx     context.Context
	sendsCancel  context.CancelFunc
	sendsStopped bool

	cancel context.CancelFunc
	done   chan struct{}
}

func newPusher(db *metadb.DB, relay pushrelay.Sender, relayURL string, secret []byte) *pusher {
	ctx, cancel := context.WithCancel(context.Background())
	return &pusher{db: db, relay: relay, relayURL: relayURL, secret: secret, dropNotice: db.DropNotice, now: time.Now, pause: pauseFor,
		incoming: func(string) []inboxannounce.Claim { return nil },
		setState: db.SetPushState, unseenOf: db.UnseenInboxFiles, adminNames: db.AdminNames, tokenLive: db.TokenLive,
		revoked: db.RevokedSources, sendsCtx: ctx, sendsCancel: cancel}
}

// waiting answers the accounts with a delivery waiting out its quiet
// window.
func (p *pusher) waiting() map[string]struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]struct{}, len(p.pending))
	for u := range p.pending {
		out[u] = struct{}{}
	}
	return out
}

// start runs the pusher until stop: after a commit a pass over the owners
// its share journal rows named (what the pusher announces of an account is
// read from that account's own shares, metadb.SubscribeOwners), on the tick
// a pass over the accounts with a delivery waiting out its quiet window,
// and on the sweep a pass over every account. It first sends the phone
// sign-ins a previous process left owed.
func (p *pusher) start() {
	p.resume()
	p.resumeSignIns()
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel, p.done = cancel, make(chan struct{})
	wake, take, unsubscribe := p.db.SubscribeOwners()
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
				owners, all := take()
				if all {
					p.pass(ctx)
					continue
				}
				for u := range p.waiting() {
					owners[u] = struct{}{}
				}
				p.passOwners(ctx, owners)
			case <-tick.C:
				if w := p.waiting(); len(w) > 0 {
					p.passOwners(ctx, w)
				}
			case <-sweep.C:
				p.sweep(ctx)
			}
		}
	}()
}

// stop ends the loop and the deliveries sendSoon started, and waits for a
// send in flight to finish. Calling it again, or on a pusher never
// started, is fine.
func (p *pusher) stop() {
	p.sendsMu.Lock()
	p.sendsStopped = true
	p.sendsCancel()
	p.sendsMu.Unlock()
	p.sends.Wait()
	if p.cancel == nil {
		return
	}
	p.cancel()
	<-p.done
}

// sendSoon runs send on its own goroutine, so a request that announces
// something answers without waiting on the relay, and reports whether it
// started it. A stopped pusher starts nothing.
func (p *pusher) sendSoon(send func(ctx context.Context)) bool {
	p.sendsMu.Lock()
	defer p.sendsMu.Unlock()
	if p.sendsStopped {
		return false
	}
	p.sends.Add(1)
	go func() {
		defer p.sends.Done()
		send(p.sendsCtx)
	}()
	return true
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
	p.recorded = map[string]bool{}
}

// sweep is the slow pass: it forgets accounts with no registered device,
// evaluates every account, sends the phone sign-ins whose next try is due
// (pushsignin.go), starts the shareAdded pass (pushshareadded.go), and
// writes the heartbeat. While some owner is
// still unrecorded after an absence the heartbeat is not written, so a
// restart in that time distrusts the memory again instead of trusting an
// owner's state from before the absence.
func (p *pusher) sweep(ctx context.Context) {
	if err := p.db.PrunePushState(); err != nil {
		log.Printf("push: prune: %v", err)
	}
	p.pass(ctx)
	if ctx.Err() != nil {
		return
	}
	p.sendOwedSignIns()
	p.startShareAdded()
	if p.amnesia {
		return
	}
	if err := p.db.SetPushState(pushStateServer, pushStateAlive, strconv.FormatInt(p.now().Unix(), 10)); err != nil {
		log.Printf("push: heartbeat: %v", err)
	}
}

// pass evaluates every account with a registered device. Accounts without
// one are not evaluated at all, and their memory is pruned, so a device
// registering later starts from what exists then.
func (p *pusher) pass(ctx context.Context) { p.run(ctx, nil) }

// passOwners is pass over the owners named alone, those with a registered
// device, and the server's own announcements.
func (p *pusher) passOwners(ctx context.Context, owners map[string]struct{}) {
	if owners == nil {
		owners = map[string]struct{}{}
	}
	p.run(ctx, owners)
}

// run evaluates the accounts with a registered device that only names, or
// every one when only is nil. Only a pass over every account reads every
// account's devices, prunes the memory of the accounts left with none and
// ends an absence (resume), since only it has seen every owner.
func (p *pusher) run(ctx context.Context, only map[string]struct{}) {
	var users []string
	var err error
	if only == nil {
		users, err = p.db.PushUsers()
	} else {
		users, err = p.db.PushUsersAmong(slices.Collect(maps.Keys(only)))
	}
	if err != nil {
		log.Printf("push: %v", err)
		return
	}
	if only == nil {
		if gone(p.users, users) {
			if err := p.db.PrunePushState(); err != nil {
				log.Printf("push: prune: %v", err)
			}
		}
		p.users = users
	}
	complete := only == nil
	waiting := map[string]bool{}
	for _, u := range users {
		if ctx.Err() != nil {
			return
		}
		waits, done := p.inboxPass(ctx, u)
		waiting[u] = waits
		done = p.revokePass(ctx, u) && done
		p.settled(u, done, &complete)
	}
	if ctx.Err() != nil {
		return
	}
	d := p.domainPass(ctx)
	u := p.updatePass(ctx)
	c := p.domainChangePass(ctx)
	l := p.loginNoticePass(ctx)
	t := p.loginTrustPass(ctx)
	a := p.auditNoticePass(ctx)
	k := p.auditRetentionPass(ctx)
	p.settled(pushStateServer, d && u && c && l && t && a && k, &complete)
	if complete {
		p.amnesia, p.recorded = false, nil
	}
	p.mu.Lock()
	if only == nil || p.pending == nil {
		p.pending = map[string]struct{}{}
	}
	for u, waits := range waiting {
		if waits {
			p.pending[u] = struct{}{}
		} else {
			delete(p.pending, u)
		}
	}
	p.mu.Unlock()
}

// settled notes one owner's (or the server's own) verdict for this pass:
// recorded completely, which after an absence makes its memory trusted
// again, or not, which keeps the absence in force for everyone.
func (p *pusher) settled(owner string, done bool, complete *bool) {
	if !done {
		*complete = false
	} else if p.amnesia {
		p.recorded[owner] = true
	}
}

// logEvery logs a recurring failure at most once per pushLogEvery for key.
// Nothing secret goes in: callers pass a kind and a username at most.
func (p *pusher) logEvery(key, format string, args ...any) {
	p.loggedMu.Lock()
	defer p.loggedMu.Unlock()
	now := p.now()
	if at, ok := p.logged[key]; ok && now.Sub(at) < pushLogEvery {
		return
	}
	if p.logged == nil {
		p.logged = map[string]time.Time{}
	}
	p.logged[key] = now
	log.Printf(format, args...)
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
// that computer announces, so the phone is not told twice. A phone sign-in
// (pushsignin.go) never asks it: a computer's activity must not silence
// the alarm about a computer.
func (p *pusher) quiet(username string) bool {
	active, err := p.db.DesktopActiveSince(username, p.now().Add(-desktopIdleLimit))
	return err == nil && active
}

// loadState reads what was announced; false when nothing was remembered,
// or when this process does not trust the owner's memory yet (resume). It
// belongs to the pusher's own goroutine, which alone writes amnesia and
// recorded; a request's goroutine reads push_state through p.db.PushState.
func (p *pusher) loadState(owner, kind string, v any) bool {
	if p.amnesia && !p.recorded[owner] {
		return false
	}
	raw, ok, err := p.db.PushState(owner, kind)
	if err != nil || !ok {
		return false
	}
	return json.Unmarshal([]byte(raw), v) == nil
}

// saveState records it and reports whether it is durable (an unchanged
// value is). It is written BEFORE anything is sent, and nothing is sent
// unless it is durable: a crash or a failed write loses a notification,
// which delivery never promised, rather than repeating it on every pass.
func (p *pusher) saveState(owner, kind string, v any) bool {
	raw, err := json.Marshal(v)
	if err != nil {
		return false
	}
	if old, ok, _ := p.db.PushState(owner, kind); ok && old == string(raw) {
		return true
	}
	if err := p.setState(owner, kind, string(raw)); err != nil {
		log.Printf("push: remember %s for %s: %v", kind, owner, err)
		return false
	}
	return true
}

// sentKeys is a server-wide pass's memory of the keys already pushed, oldest
// first, stored under pushStateServer.
type sentKeys struct {
	Sent []string `json:"sent"`
}

// sentMemory reads the server-wide memory of kind. mem is the keys already
// pushed, empty when none is stored or what is stored does not parse. known
// reports that mem holds everything sent: it parsed, and the pusher has not
// come back from an absence without recording since (loadState's answer for
// the same row). What was sent is kept either way, so a key pushed before
// an absence is not pushed again when it is next due. unreadable reports a
// stored memory that did not parse.
func (p *pusher) sentMemory(kind string) (mem sentKeys, known, unreadable bool, err error) {
	raw, stored, err := p.db.PushState(pushStateServer, kind)
	if err != nil {
		return sentKeys{}, false, false, err
	}
	parsed := stored && json.Unmarshal([]byte(raw), &mem) == nil
	if !parsed {
		mem = sentKeys{}
	}
	return mem, parsed && !(p.amnesia && !p.recorded[pushStateServer]), stored && !parsed, nil
}

// note remembers key as the newest and reports whether it was already there.
// A key still due moves to the end, so recordSent's bound evicts only keys no
// longer due.
func (m *sentKeys) note(key string) (seen bool) {
	if i := slices.Index(m.Sent, key); i >= 0 {
		m.Sent = slices.Delete(m.Sent, i, i+1)
		seen = true
	}
	m.Sent = append(m.Sent, key)
	return seen
}

// recordSent records the newest limit keys of mem under kind, BEFORE the pass
// sends anything, and reports whether they are durable. With wantAdmins it
// first answers who to tell: without that read it records nothing, so the next
// pass sends the same keys.
func (p *pusher) recordSent(kind string, mem sentKeys, limit int, wantAdmins bool) (admins []string, ok bool) {
	if len(mem.Sent) > limit {
		mem.Sent = mem.Sent[len(mem.Sent)-limit:]
	}
	if mem.Sent == nil {
		mem.Sent = []string{}
	}
	if wantAdmins {
		var err error
		if admins, err = p.adminNames(); err != nil {
			p.logEvery("admins", "push: admins: %v", err)
			return nil, false
		}
	}
	return admins, p.saveState(pushStateServer, kind, mem)
}

// deliver seals m to every registered device of username that takes kind
// and registered with this server's relay, and sends it. A handle the
// relay calls gone is dropped; any other failure keeps the registration
// and drops this one notification. No log line names a handle or carries
// a ciphertext.
func (p *pusher) deliver(ctx context.Context, username, kind, collapse string, m pushseal.Message) {
	p.deliverTo(ctx, username, nil, kind, collapse, m)
}

// deliverTo is deliver to every such device but those whose token id skip
// names. It answers the devices (their token ids) the relay answered about,
// and whether it finished: the devices were read, ctx did not end, and the
// relay answered about every device sent to. A device whose message cannot
// be sealed counts as answered, since no later send could seal it either.
func (p *pusher) deliverTo(ctx context.Context, username string, skip []string, kind, collapse string, m pushseal.Message) (answered []string, finished bool) {
	answered, finished, _ = p.deliverEach(ctx, username, skip, kind, collapse, m, nil)
	return answered, finished
}

// deliverEach is deliverTo that also answers how many messages it handed
// the relay and, when before is set, asks it ahead of each one: a false
// answer stops the delivery there, unfinished.
func (p *pusher) deliverEach(ctx context.Context, username string, skip []string, kind, collapse string, m pushseal.Message, before func(context.Context) bool) (answered []string, finished bool, sends int) {
	targets, err := p.db.PushTargets(username)
	if err != nil {
		log.Printf("push: devices of %s: %v", username, err)
		return nil, false, 0
	}
	finished = true
	for _, t := range targets {
		if ctx.Err() != nil {
			return answered, false, sends // stopping: the rest of this notification is dropped quietly
		}
		if t.Relay != p.relayURL || t.Mutes(kind) || slices.Contains(skip, t.TokenID) {
			continue
		}
		msg := m
		msg.V, msg.Kind, msg.Tag = 1, kind, t.Tag
		ct, err := pushseal.Seal(t.PublicKey, msg)
		if err != nil {
			log.Printf("push: seal for a device of %s: %v", username, err)
			answered = append(answered, t.TokenID)
			continue
		}
		if before != nil && !before(ctx) {
			return answered, false, sends
		}
		sends++
		err = p.relay.Send(ctx, pushrelay.Message{Handle: t.Handle, Ciphertext: ct, CollapseID: collapse})
		if ctx.Err() != nil {
			return answered, false, sends
		}
		if errors.Is(err, pushrelay.ErrGone) {
			if err := p.db.DropPushHandle(t.Handle); err != nil {
				log.Printf("push: drop a gone device of %s: %v", username, err)
			}
		} else if err != nil {
			log.Printf("push: %s to a device of %s: %v", kind, username, err)
		}
		if relayAnswered(err) {
			answered = append(answered, t.TokenID)
		} else {
			finished = false
		}
	}
	return answered, finished, sends
}

// relayAnswered reports whether a send's outcome is the relay's answer
// about the device: a success, or a refusal of this message for it (a 4xx,
// Gone among them). A transport error, a redirect, a 5xx and a 429 say
// nothing about the device; the relay or the way to it failed, and a later
// send can succeed.
func relayAnswered(err error) bool {
	var re *pushrelay.Error
	switch {
	case err == nil, errors.Is(err, pushrelay.ErrGone):
		return true
	case errors.As(err, &re):
		return re.Status >= 400 && re.Status < 500 && re.Status != http.StatusTooManyRequests
	default:
		return false
	}
}
