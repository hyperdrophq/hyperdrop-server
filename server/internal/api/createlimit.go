package api

import (
	"sync"
	"time"
)

// Per-account throttle on share CREATION. Uploads are deliberately not
// throttled — they're bounded by the owner's quota, and a folder share is one
// PUT per file, so a rate limit there would break a legitimate 500-file
// upload. Creating shares is the cheap operation that no quota bounds: an
// empty share costs a directory and a meta write, and empty shares are only
// swept after an hour, which a loop easily outruns.
//
// Token bucket per username: burst absorbs normal use (share a batch of files
// in a minute and nothing notices), the refill rate is what a script hits.
// In-memory like the password lockout — a restart forgiving the counters is
// fine for this threat model.
const (
	createBurst      = 30
	createPerHour    = 300
	createPruneAbove = 1024
)

type createBucket struct {
	tokens float64
	last   time.Time
}

type createLimiter struct {
	mu        sync.Mutex
	byUser    map[string]*createBucket
	lastPrune time.Time
	// burst/perHour are fields (not the consts directly) so tests can drive
	// the limiter without sleeping for real refills.
	burst   float64
	perHour float64
}

func newCreateLimiter() *createLimiter {
	return &createLimiter{byUser: make(map[string]*createBucket),
		burst: createBurst, perHour: createPerHour}
}

// allow spends one token for user. ok=false means the caller is over its rate;
// retryAfter is how long until one token is back (always ≥ 1s so a client's
// Retry-After is never "0").
func (l *createLimiter) allow(user string, now time.Time) (retryAfter time.Duration, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(now)

	b := l.byUser[user]
	if b == nil {
		b = &createBucket{tokens: l.burst, last: now}
		l.byUser[user] = b
	}
	perSecond := l.perHour / 3600
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = min64f(b.tokens+elapsed*perSecond, l.burst)
		b.last = now
	}
	if b.tokens < 1 {
		wait := time.Duration((1 - b.tokens) / perSecond * float64(time.Second))
		if wait < time.Second {
			wait = time.Second
		}
		return wait, false
	}
	b.tokens--
	return 0, true
}

// pruneLocked drops buckets that have refilled completely — they carry no
// information a fresh bucket wouldn't.
func (l *createLimiter) pruneLocked(now time.Time) {
	if len(l.byUser) <= createPruneAbove && now.Sub(l.lastPrune) < time.Hour {
		return
	}
	l.lastPrune = now
	full := l.burst / (l.perHour / 3600) // seconds to refill from empty
	for user, b := range l.byUser {
		if b.tokens >= l.burst || now.Sub(b.last).Seconds() > full {
			delete(l.byUser, user)
		}
	}
}

func min64f(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
