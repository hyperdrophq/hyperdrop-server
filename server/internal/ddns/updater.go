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
	Heartbeat = 24 * time.Hour
)

type Updater struct {
	store *Store
	names *Client
	addr  func(context.Context) (string, bool)

	// Now and Interval are seams for tests; production leaves them alone.
	Now      func() time.Time
	Interval time.Duration

	stop     chan struct{}
	stopOnce sync.Once

	// tickMu serializes Tick: PUT /api/ddns forces one while Run's loop may
	// be ticking on its own schedule, and both reading the same "not due"
	// snapshot before either writes back would post twice.
	tickMu sync.Mutex
}

func NewUpdater(s *Store, c *Client, addr func(context.Context) (string, bool)) *Updater {
	return &Updater{
		store: s, names: c, addr: addr,
		Now: time.Now, Interval: TickInterval,
		stop: make(chan struct{}),
	}
}

func (u *Updater) Store() *Store { return u.store }

// Tick decides whether to post, and posts. It is exported so PUT /api/ddns
// can force one the moment a name is configured, rather than leaving the
// user's records unwritten until the next minute.
func (u *Updater) Tick(ctx context.Context) error {
	u.tickMu.Lock()
	defer u.tickMu.Unlock()
	st := u.store.Snapshot()
	if st.Name == "" || st.Token == "" {
		return nil
	}
	addr, known := u.addr(ctx)
	now := u.Now().Unix()

	// Two reasons to post, and only two: the address moved, or the daily
	// heartbeat is due. An unknown address is no news, so it triggers
	// nothing; the heartbeat still fires and the service writes whatever
	// source address it sees. A row that has never posted has LastUpdate
	// zero, which is always overdue, so the very first tick always posts.
	moved := known && addr != st.LastIP
	due := now-st.LastUpdate >= int64(Heartbeat/time.Second)
	if !moved && !due {
		return nil
	}

	res, err := u.names.Update(ctx, st.Token)
	if err != nil {
		_ = u.store.Record("", now, 0, err.Error())
		return err
	}
	return u.store.Record(res.IP, now, res.ExpiresAt, "")
}

// Run ticks until the context ends or Stop is called. The jitter matters at
// scale: without it every server in the fleet queries on the same second.
func (u *Updater) Run(ctx context.Context) {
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
		case <-u.stop:
			return
		case <-time.After(u.jittered()):
		}
	}
}

// Stop is safe to call from more than one goroutine and more than once: the
// close happens on the first call only, so a concurrent second caller (or a
// later one) never races it.
func (u *Updater) Stop() {
	u.stopOnce.Do(func() { close(u.stop) })
}

// jittered spreads the fleet across the interval rather than having every
// server query on the same second.
func (u *Updater) jittered() time.Duration {
	if u.Interval <= 0 {
		return TickInterval
	}
	return u.Interval + time.Duration(rand.Int63n(int64(u.Interval/2)))
}
