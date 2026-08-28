package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"sync"
	"time"
)

// watchDebounce is the floor between two wakes of the same waiter. It is a
// correctness requirement, not tuning: the store's change hook fires once per
// COMMITTED FILE (recordFile deliberately bypasses writeMeta — that was the
// O(files²) fix), so a 765k-file share would otherwise wake every watcher
// 765k times. Bumps inside the window collapse into the wake that follows.
const watchDebounce = 500 * time.Millisecond

// changeTracker answers "has this account's share listing changed since the
// cursor it holds?" for the long-poll watch route.
//
// The cursor is "<instance>:<counter>" and is opaque to clients — they only
// ever compare it for equality, never parse or order it. A content digest was
// considered and rejected: it would walk the owner's whole listing on every
// wake to produce a token the client treats as opaque anyway. The instance id
// is what makes a restart safe: the counter resets to zero, but the cursor
// still differs from the one the client holds, so the client re-reads once and
// carries on.
type changeTracker struct {
	instance string

	mu       sync.Mutex
	counters map[string]uint64 // per owner
	global   uint64            // bumped by every owner's change; what admin watches
	// wake is closed (and replaced) to release every parked waiter. One
	// channel for all of them rather than one per owner: a waiter re-checks
	// its own counter after waking, so a wake it does not care about costs it
	// a single comparison, and nothing has to be cleaned up when a waiter for
	// some owner goes away.
	wake chan struct{}
	// drained is closed by Drain and never replaced: a closed channel wins
	// every later select, so parked waiters release and new ones never park.
	drained chan struct{}
}

func newChangeTracker() *changeTracker {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return &changeTracker{
		instance: hex.EncodeToString(b[:]),
		counters: make(map[string]uint64),
		wake:     make(chan struct{}),
		drained:  make(chan struct{}),
	}
}

// Bump records a change to owner's shares.
//
// owner MUST come from stored data (a share's owner) or the authenticated
// account, never from request input: it keys a map, so a caller-controlled key
// would let a stranger grow it without bound. Same rule as fairSem.
func (t *changeTracker) Bump(owner string) {
	t.mu.Lock()
	t.counters[owner]++
	t.global++
	// Release everyone; each waiter decides for itself whether its own
	// counter moved.
	close(t.wake)
	t.wake = make(chan struct{})
	t.mu.Unlock()
}

// Cursor is the token for this account right now.
func (t *changeTracker) Cursor(owner string, admin bool) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cursorLocked(owner, admin)
}

func (t *changeTracker) cursorLocked(owner string, admin bool) string {
	n := t.counters[owner]
	if admin {
		// Admin's listing includes every owner's shares (/api/shares returns
		// all of them), so any change is admin's change.
		n = t.global
	}
	return t.instance + ":" + strconv.FormatUint(n, 10)
}

// Wait blocks until this account's cursor differs from since, ctx ends, or
// timeout elapses. A since that is already stale — including an empty one —
// returns immediately, which is what reports changes the client missed while
// it was disconnected.
//
// The returned cursor is the one to poll with next, so a caller can loop with
// it whether or not anything changed. When changed is false that is the
// caller's OWN since, never a fresher reading: the counter can move between
// the last read and the deadline firing (and always has, once a wake started
// the debounce window), and handing back a cursor whose change was never
// reported is how a change gets lost for good.
func (t *changeTracker) Wait(ctx context.Context, owner string, admin bool,
	since string, timeout time.Duration) (string, bool) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	// One reusable timer for the debounce window rather than a time.After per
	// turn: a waiter woken repeatedly by OTHER owners' changes would otherwise
	// leave a 500 ms timer behind on every turn, and a busy server has a lot
	// of turns.
	settleTimer := time.NewTimer(0)
	if !settleTimer.Stop() {
		<-settleTimer.C
	}
	defer settleTimer.Stop()
	// settling is true while a burst is being absorbed: something woke us, and
	// we hold the answer back until the window closes so one multi-file upload
	// is one wake rather than one per file.
	settling := false
	for {
		t.mu.Lock()
		cur := t.cursorLocked(owner, admin)
		wake := t.wake
		t.mu.Unlock()

		if !settling && cur != since {
			return cur, true
		}
		if settling {
			select {
			case <-settleTimer.C:
				t.mu.Lock()
				cur = t.cursorLocked(owner, admin)
				t.mu.Unlock()
				if cur != since {
					return cur, true
				}
				// Someone else's change woke us; go back to waiting for ours.
				settling = false
			case <-ctx.Done():
				return since, false
			case <-deadline.C:
				return since, false
			case <-t.drained:
				return since, false
			}
			continue
		}
		select {
		case <-wake:
			settleTimer.Reset(watchDebounce)
			settling = true
		case <-ctx.Done():
			return since, false
		case <-deadline.C:
			return since, false
		case <-t.drained:
			return since, false
		}
	}
}

// Drain releases every parked waiter and makes every later Wait answer
// immediately, so a graceful shutdown never waits out a long-poll.
func (t *changeTracker) Drain() {
	t.mu.Lock()
	defer t.mu.Unlock()
	select {
	case <-t.drained:
	default:
		close(t.drained)
	}
}
