package ddns

import (
	"context"
	"errors"
	"log"
	"math/rand"
	"sync"
	"time"
)

const (
	// The address is checked this often and posted far less. One DNS query a
	// minute costs us nothing; a post per minute per server would exhaust
	// the names service's daily budget at about seventy servers.
	TickInterval = 60 * time.Second
	// A post happens at least this often even when nothing moved, because
	// the service releases a name after sixty days of silence.
	Heartbeat = 12 * time.Hour
	// MaxBackoff caps how long a persistently failing server waits between
	// attempts. Without a cap, a server that cannot reach the service (an
	// IPv6-only box against a service that answers 400) would retry every
	// tick forever, spending the daily post budget in a single day; capped
	// at an hour it settles near the heartbeat rate instead.
	MaxBackoff = time.Hour
)

type Updater struct {
	store *Store
	names *Client
	addr  func(context.Context) (string, bool)

	// Now and Interval are seams for tests; production leaves them alone.
	Now      func() time.Time
	Interval time.Duration

	// runMu guards stop: Start and Stop are called from HTTP handlers (PUT
	// and DELETE /api/ddns) that can race each other and the boot-time
	// call, and both must agree on whether a loop is currently running.
	// stop is nil exactly when no loop is running; a fresh channel is
	// allocated on every Start, so a Stop from an earlier run can never
	// reach a later one.
	runMu sync.Mutex
	stop  chan struct{}

	// tickMu serializes Tick: PUT /api/ddns forces one while the run loop
	// may be ticking on its own schedule, and both reading the same
	// "not due" snapshot before either writes back would post twice.
	tickMu sync.Mutex

	// failStreak and backoffUntil hold the consecutive-failure backoff.
	// Both are touched only from inside Tick, which tickMu already
	// serializes, so they need no lock of their own. A restart forgets
	// them, so a server that was backed off retries once immediately after
	// coming back up, which is fine: one extra attempt costs nothing next
	// to the budget a stuck backoff would otherwise burn.
	failStreak   int
	backoffUntil time.Time

	// lastClaimError holds why the most recent claim was refused, guarded
	// by tickMu. A refused claim leaves the store holding no name, and
	// Store.Record is a no-op with no name to attach a reason to, so this
	// is where GET /api/ddns finds it instead. Cleared the moment a claim
	// succeeds.
	lastClaimError string
}

func NewUpdater(s *Store, c *Client, addr func(context.Context) (string, bool)) *Updater {
	return &Updater{
		store: s, names: c, addr: addr,
		Now: time.Now, Interval: TickInterval,
	}
}

func (u *Updater) Store() *Store { return u.store }

// Adopt takes a name and its token: it posts against the token FIRST, and
// only once the service accepts it does it persist the name and record the
// result. PUT /api/ddns uses this rather than Store().Set followed by Tick,
// because persisting an unconfirmed token would leave the server reporting
// a name it does not actually hold until someone notices and clears it by
// hand.
func (u *Updater) Adopt(ctx context.Context, name, token string) (UpdateResult, error) {
	u.tickMu.Lock()
	defer u.tickMu.Unlock()
	addr, known := u.addr(ctx)
	res, err := u.names.Update(ctx, token)
	if err != nil {
		return UpdateResult{}, err
	}
	if err := u.store.Set(name, token); err != nil {
		return UpdateResult{}, err
	}
	probe := ""
	if known {
		probe = addr
	}
	if err := u.store.Record(res.IP, probe, u.Now().Unix(), res.ExpiresAt, ""); err != nil {
		return UpdateResult{}, err
	}
	u.failStreak = 0
	u.backoffUntil = time.Time{}
	return res, nil
}

// Take claims a name for this install and starts holding it: claim,
// persist, then post the first update so the address is published.
// Adoption is the caller's, because boot and PUT /api/ddns adopt at
// different moments.
//
// A name already held is left exactly as it is. Without that a restart
// would claim again on every boot, burning the per-address limit against a
// name this server already owns.
func (u *Updater) Take(ctx context.Context, name, serverID string) error {
	u.tickMu.Lock()
	defer u.tickMu.Unlock()
	if st := u.store.Snapshot(); st.Name != "" && st.Token != "" {
		return nil
	}
	res, err := u.names.Claim(ctx, name, serverID)
	if err != nil {
		// Store.Record is a no-op with no name held, and a refused claim
		// leaves no name held, so the reason is kept here instead of on
		// the store: ddnsOut reports it when the store holds no name.
		u.lastClaimError = err.Error()
		return err
	}
	u.lastClaimError = ""
	if err := u.store.Set(res.Name, res.Token); err != nil {
		return err
	}
	// A name just claimed has never posted, so any backoff this updater was
	// carrying belongs to whatever name it held before: without clearing it
	// here, a claim that follows a failing streak (DELETE /api/ddns does not
	// touch these fields) would skip the first publish and leave the fresh
	// address resolving nowhere until the backoff lapses.
	u.failStreak = 0
	u.backoffUntil = time.Time{}
	return u.postLocked(ctx)
}

// LastClaimError is why the most recent Take was refused, or empty if none
// has been refused or the most recent one succeeded.
func (u *Updater) LastClaimError() string {
	u.tickMu.Lock()
	defer u.tickMu.Unlock()
	return u.lastClaimError
}

// Tick decides whether to post, and posts. It is exported so PUT /api/ddns
// can force one the moment a name is configured, rather than leaving the
// user's records unwritten until the next minute.
func (u *Updater) Tick(ctx context.Context) error {
	u.tickMu.Lock()
	defer u.tickMu.Unlock()
	return u.postLocked(ctx)
}

// postLocked is Tick's body, called with tickMu already held. Take needs
// the same posting logic under the same lock it takes for the claim and
// persist that precede it, so the lock and the body are two separate
// functions rather than Tick calling itself.
func (u *Updater) postLocked(ctx context.Context) error {
	st := u.store.Snapshot()
	if st.Name == "" || st.Token == "" {
		return nil
	}
	nowTime := u.Now()
	if u.failStreak > 0 && nowTime.Before(u.backoffUntil) {
		// A consecutive failure is backing this tick off: attempting again
		// before the deadline would only spend another request against the
		// same daily budget the whole cadence protects, for a service that
		// is already refusing this token or this server's requests.
		return nil
	}
	addr, known := u.addr(ctx)
	now := nowTime.Unix()

	// Two reasons to post, and only two: the address moved, or the scheduled
	// heartbeat is due. The probe is only a TRIGGER, so it is compared
	// against the PREVIOUS PROBE, never against LastIP: what the names
	// service writes is the source address of ITS OWN connection, a
	// different observer that can disagree with this server's probe
	// forever (a multi-homed server, an intercepting resolver) without the
	// address ever having moved. An unknown probe is no news, so it
	// triggers nothing; the heartbeat still fires and the service writes
	// whatever source address it sees. A row that has never posted has
	// LastUpdate zero, which is always overdue, so the very first tick
	// always posts.
	moved := known && addr != st.LastProbe
	due := now-st.LastUpdate >= int64(Heartbeat/time.Second)
	if !moved && !due {
		return nil
	}

	res, err := u.names.Update(ctx, st.Token)
	if err != nil {
		_ = u.store.Record("", "", now, 0, err.Error())
		u.failStreak++
		u.backoffUntil = nowTime.Add(backoffFor(u.failStreak))
		return err
	}
	u.failStreak = 0
	u.backoffUntil = time.Time{}
	// The probe this tick becomes the value the NEXT tick compares
	// against, unless it came back unknown, in which case there is
	// nothing new to remember and the previous probe stands.
	probe := st.LastProbe
	if known {
		probe = addr
	}
	return u.store.Record(res.IP, probe, now, res.ExpiresAt, "")
}

// backoffFor is the wait before the next attempt after streak consecutive
// failures: one tick interval after the first, doubling per further
// failure, capped at MaxBackoff so a server stuck failing settles near the
// heartbeat rate instead of retrying forever.
func backoffFor(streak int) time.Duration {
	d := TickInterval
	for i := 1; i < streak; i++ {
		if d >= MaxBackoff {
			return MaxBackoff
		}
		d *= 2
	}
	if d > MaxBackoff {
		d = MaxBackoff
	}
	return d
}

// Start launches the update loop on its own goroutine, unless one is
// already running, in which case it does nothing. Safe to call from more
// than one goroutine, and safe to call again after Stop: each launch opens
// a fresh stop channel, so a loop stopped and restarted keeps running
// until its own Stop call, never an earlier one's.
func (u *Updater) Start(ctx context.Context) {
	u.runMu.Lock()
	if u.stop != nil {
		u.runMu.Unlock()
		return
	}
	stop := make(chan struct{})
	u.stop = stop
	u.runMu.Unlock()
	go u.run(ctx, stop)
}

// Stop ends the running loop, if one is running, and is safe to call from
// more than one goroutine and more than once: a call with no loop running
// does nothing.
func (u *Updater) Stop() {
	u.runMu.Lock()
	defer u.runMu.Unlock()
	if u.stop == nil {
		return
	}
	close(u.stop)
	u.stop = nil
}

// run is the loop Start launches: it ticks until the context ends or Stop
// closes stop. The jitter matters at scale: without it every server in the
// fleet queries on the same second.
//
// On the way out it clears the stop channel, so a loop that ends on its
// own (a terminal error, or ctx.Done) leaves the updater restartable
// exactly like an explicit Stop would. Comparing against the channel this
// call was given, rather than unconditionally clearing u.stop, means a
// goroutine finishing late (after Stop already opened a fresh one for a
// new Start) never clobbers the run it does not own.
func (u *Updater) run(ctx context.Context, stop chan struct{}) {
	defer func() {
		u.runMu.Lock()
		if u.stop == stop {
			u.stop = nil
		}
		u.runMu.Unlock()
	}()
	for {
		if err := u.Tick(ctx); err != nil {
			if errors.Is(err, ErrReleased) || errors.Is(err, ErrUnknownToken) {
				// Terminal: the name is not ours. Retrying every minute
				// would achieve nothing, and GET /api/ddns carries the
				// reason for the app to show.
				log.Printf("ddns: %v; the updater is stopping", err)
				return
			}
			log.Printf("ddns: update failed: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return
		case <-time.After(u.jittered()):
		}
	}
}

// jittered spreads the fleet across the interval rather than having every
// server query on the same second.
func (u *Updater) jittered() time.Duration {
	if u.Interval <= 0 {
		return TickInterval
	}
	return u.Interval + time.Duration(rand.Int63n(int64(u.Interval/2)))
}
