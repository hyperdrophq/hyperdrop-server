package ddns

import (
	"context"
	crand "crypto/rand"
	"encoding/base64"
	"errors"
	"log"
	"math/rand"
	"net/http"
	"sync"
	"time"
)

const (
	// Public address observation is a credential-free request to HyperDrop's
	// names service. Five minutes detects a changed home address promptly while
	// jittering the fleet far below a request per server per minute.
	TickInterval = 5 * time.Minute
	// A post happens at least this often even when nothing moved, because
	// the service releases a name after sixty days of silence.
	Heartbeat = 12 * time.Hour
	// MaxBackoff caps how long a persistently failing server waits between
	// attempts. It prevents a disconnected fleet from hammering the service
	// on every tick while still recovering within an hour once connectivity
	// returns.
	MaxBackoff = time.Hour
)

type Updater struct {
	RecipeHTTP *http.Client // test transport; production uses the restricted HTTPS client
	Domain     func() string
	ServerID   func() string
	Enabled    func() bool
	ProbeHost  func(context.Context, string, string) HostStatus
	store      *Store
	names      *Client
	addr       func(context.Context) (string, bool)

	// Now and Interval are seams for tests; production leaves them alone.
	Now      func() time.Time
	Interval time.Duration

	// runMu guards stop: Start and Stop are called from HTTP handlers (PUT
	// and DELETE /api/ddns) that can race each other and the boot-time
	// call, and both must agree on whether a loop is currently running.
	// stop is nil exactly when no loop is running; a fresh channel is
	// allocated on every Start, so a Stop from an earlier run can never
	// reach a later one.
	runMu    sync.Mutex
	stop     chan struct{}
	done     chan struct{}
	stopping bool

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
	st := u.store.Snapshot()
	if (st.Name != "" && st.Name != name) || (st.AssignedName != "" && st.AssignedName != name) {
		return UpdateResult{}, ErrNamePermanent
	}
	addr, known := u.addr(ctx)
	res, err := u.names.Update(ctx, token)
	if err != nil {
		return UpdateResult{}, err
	}
	if res.Name != "" && res.Name != name {
		return UpdateResult{}, errors.New("recovery token belongs to a different name")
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

// Take claims a name for this install and starts holding it: durably stage a
// generated token, claim idempotently, confirm locally, then post the first
// update so the address is published.
// Adoption is the caller's, because boot and PUT /api/ddns adopt at
// different moments.
//
// A name already held is left exactly as it is. Without that a restart
// would claim again on every boot, burning the per-address limit against a
// name this server already owns.
func (u *Updater) Take(ctx context.Context, name, serverID string) error {
	u.tickMu.Lock()
	defer u.tickMu.Unlock()
	st := u.store.Snapshot()
	if st.Pending && st.Name == name {
		return u.finishClaimLocked(ctx, st)
	}
	if st.Name != "" && st.Token != "" {
		return nil
	}
	return u.beginClaimLocked(ctx, name, serverID)
}

func (u *Updater) beginClaimLocked(ctx context.Context, name, serverID string) error {
	if assigned := u.store.Snapshot().AssignedName; assigned != "" {
		return ErrNamePermanent
	}
	raw := make([]byte, 32)
	if _, err := crand.Read(raw); err != nil {
		return err
	}
	if err := u.store.BeginClaim(name, base64.RawURLEncoding.EncodeToString(raw), serverID); err != nil {
		return err
	}
	return u.finishClaimLocked(ctx, u.store.Snapshot())
}

func (u *Updater) finishClaimLocked(ctx context.Context, st State) error {
	_, err := u.names.Claim(ctx, st.Name, st.ServerID, st.Token)
	if err != nil {
		// Store.Record is a no-op with no name held, and a refused claim
		// leaves no name held, so the reason is kept here instead of on
		// the store: ddnsOut reports it when the store holds no name.
		u.lastClaimError = err.Error()
		if errors.Is(err, ErrNameTaken) || errors.Is(err, ErrNameRefused) || errors.Is(err, ErrClaimRateLimited) {
			_ = u.store.Clear()
		}
		return err
	}
	u.lastClaimError = ""
	if err := u.store.ConfirmClaim(); err != nil {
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

// Choose is the single product operation for a managed name. A fresh server
// claims it itself; an existing assignment is permanent. Recovery and
// migration transfer the same name rather than spending another reservation.
func (u *Updater) Choose(ctx context.Context, name, serverID string) error {
	u.tickMu.Lock()
	defer u.tickMu.Unlock()
	st := u.store.Snapshot()
	if st.Name != "" && st.Name != name {
		return ErrNamePermanent
	}
	if st.Pending {
		return u.finishClaimLocked(ctx, st)
	}
	if st.Name == "" || st.Token == "" {
		return u.beginClaimLocked(ctx, name, serverID)
	}
	return u.postLocked(ctx)
}

// Release removes DNS and returns the managed name to the pool before the
// local token is forgotten. A failed central release therefore remains
// retryable instead of silently leaking a name for sixty days.
func (u *Updater) Release(ctx context.Context) error {
	u.tickMu.Lock()
	defer u.tickMu.Unlock()
	st := u.store.Snapshot()
	if st.Name == "" || st.Token == "" {
		return nil
	}
	if err := u.names.Release(ctx, st.Token); err != nil && !errors.Is(err, ErrReleased) && !errors.Is(err, ErrUnknownToken) {
		return err
	}
	if err := u.store.Clear(); err != nil {
		return err
	}
	u.failStreak = 0
	u.backoffUntil = time.Time{}
	return nil
}

// LastClaimError is why the most recent claim was refused, or empty if none
// has been refused or the most recent one succeeded.
func (u *Updater) LastClaimError() string {
	u.tickMu.Lock()
	defer u.tickMu.Unlock()
	return u.lastClaimError
}

// Tick decides whether to post, and posts. It is exported so PUT /api/ddns
// can force one the moment a name is configured, rather than leaving the
// user's records unwritten until the next scheduled tick.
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
	if u.Enabled != nil && !u.Enabled() {
		return nil
	}
	st := u.store.Snapshot()
	if st.Pending {
		return u.finishClaimLocked(ctx, st)
	}
	if st.Name == "" || st.Token == "" {
		if u.Domain != nil && u.Domain() != "" {
			return u.customTick(ctx)
		}
		return nil
	}
	nowTime := u.Now()
	if st.LastError != "" && st.Connectivity.NextAttempt > nowTime.Unix() {
		return nil
	}
	if u.failStreak == 0 && st.LastError != "" {
		u.failStreak = st.Connectivity.Failures
	}
	if u.failStreak > 0 && nowTime.Before(u.backoffUntil) {
		// A consecutive failure is backing this tick off: attempting again
		// before the deadline would only spend another request against the
		// same daily budget the whole cadence protects, for a service that
		// is already refusing this token or this server's requests.
		return nil
	}
	addr, known := u.addr(ctx)
	now := nowTime.Unix()
	if err := u.observe(addr, now); err != nil {
		return err
	}

	// Two reasons to post, and only two: the address moved, or the scheduled
	// heartbeat is due. The unauthenticated observation is only a TRIGGER,
	// so it is compared against the PREVIOUS PROBE, never against LastIP:
	// it and the authenticated update use separate connections and can take
	// different egress paths on a multi-homed server. An unknown probe is no news, so it
	// triggers nothing; the heartbeat still fires and the service writes
	// whatever source address it sees. A row that has never posted has
	// LastUpdate zero, which is always overdue, so the very first tick
	// always posts.
	moved := known && addr != st.LastProbe
	due := now-st.LastUpdate >= int64(Heartbeat/time.Second)
	if !moved && !due {
		if !known {
			return u.failure(ctx, "Public IPv4 observation failed", now+300, false)
		}
		return u.verify(ctx, addr)
	}

	_ = u.store.change(func(s *State) {
		s.Connectivity.LastAttempt = now
		addEvent(&s.Connectivity, now, "update-started", "Updating managed DNS reservation")
	})
	res, err := u.names.Update(ctx, st.Token)
	if err != nil {
		_ = u.store.Record("", "", now, 0, err.Error())
		u.failStreak++
		u.backoffUntil = nowTime.Add(backoffFor(u.failStreak))
		var serviceErr *ServiceError
		if errors.As(err, &serviceErr) && serviceErr.RetryAfter > u.backoffUntil.Unix() {
			u.backoffUntil = time.Unix(serviceErr.RetryAfter, 0)
		}
		_ = u.failure(ctx, err.Error(), u.backoffUntil.Unix(), errors.Is(err, ErrReleased) || errors.Is(err, ErrUnknownToken))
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
	if err := u.store.Record(res.IP, probe, now, res.ExpiresAt, ""); err != nil {
		return err
	}
	_ = u.store.change(func(s *State) {
		s.Connectivity.LastSuccess = now
		addEvent(&s.Connectivity, now, "update-accepted", "Managed DNS update accepted")
	})
	return u.verify(ctx, res.IP)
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
	done := make(chan struct{})
	u.stop = stop
	u.done = done
	u.stopping = false
	u.runMu.Unlock()
	go u.run(ctx, stop, done)
}

// Stop ends the running loop, if one is running, and is safe to call from
// more than one goroutine and more than once: a call with no loop running
// does nothing.
func (u *Updater) Stop() {
	u.runMu.Lock()
	if u.stop == nil {
		u.runMu.Unlock()
		return
	}
	stop, done := u.stop, u.done
	if !u.stopping {
		close(stop)
		u.stopping = true
	}
	u.runMu.Unlock()
	<-done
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
func (u *Updater) run(ctx context.Context, stop, done chan struct{}) {
	defer func() {
		u.runMu.Lock()
		if u.stop == stop {
			u.stop = nil
			u.done = nil
			u.stopping = false
		}
		close(done)
		u.runMu.Unlock()
	}()
	for {
		if err := u.Tick(ctx); err != nil {
			if errors.Is(err, ErrReleased) || errors.Is(err, ErrUnknownToken) {
				// Terminal: the name is not ours. Retrying every tick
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
