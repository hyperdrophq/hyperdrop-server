package api

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Brute-force lockout for the password routes: a key (an address, or an
// account for the guesses only a password holder can make) that guesses
// wrong pwFailLimit times within pwFailWindow is refused further
// verification for pwBlockFor. In-memory by design: a restart clears it,
// which is fine for this threat model (bcrypt + the compare cap already make
// guessing slow; this adds the hard stop).
const (
	pwFailLimit  = 10
	pwFailWindow = time.Hour
	pwBlockFor   = 12 * time.Hour
)

// pwMaxKeys bounds the limiter's map. Past it a new key takes the place of a
// sampled entry that carries the least (never a blocked one or one with an
// attempt in flight), or is refused when the sample holds none, so a stranger
// rotating addresses cannot grow the map without bound. pwPruneEvery is how
// often stale entries are swept, whatever the map's size.
const (
	pwMaxKeys    = 1 << 16
	pwEvictProbe = 8
	pwPruneEvery = time.Minute
)

// pwBusyRetry is the Retry-After of a key whose remaining guesses are all
// held by attempts still being checked: one of them settles within a
// compare's time.
const pwBusyRetry = 5 * time.Second

// pwTargetMax bounds the target a failure records: the longest account
// name and share id fit with room to spare.
const pwTargetMax = 64

// pwFailure is one wrong guess and what it was aimed at: an account's name,
// a share's id, or the kind of secret ("invite", "device-link"). failed
// keeps at most pwTargetMax bytes of a target, its own copy, so a caller's
// request body is never what the limiter holds on to.
type pwFailure struct {
	at     time.Time
	target string
}

type pwAttempts struct {
	failures     []pwFailure // wrong guesses inside the sliding window
	inFlight     int         // admitted attempts not yet settled
	blockedUntil time.Time   // zero when not blocked
}

type pwLimiter struct {
	mu        sync.Mutex
	byKey     map[string]*pwAttempts
	lastPrune time.Time
}

func newPWLimiter() *pwLimiter {
	return &pwLimiter{byKey: make(map[string]*pwAttempts)}
}

// live counts the failures inside the window at now.
func (a *pwAttempts) live(now time.Time) int {
	n := 0
	for _, f := range a.failures {
		if now.Sub(f.at) < pwFailWindow {
			n++
		}
	}
	return n
}

// stale reports whether the entry carries no information at `now`.
func (a *pwAttempts) stale(now time.Time) bool {
	return a.inFlight == 0 && !now.Before(a.blockedUntil) && a.live(now) == 0
}

// pwAttempt is one admitted guess. Exactly one of failed, succeeded or
// abandon settles it; until then it holds one of each key's guesses, so a
// burst sent at once can never have more guesses checked than the key has
// left.
type pwAttempt struct {
	l    *pwLimiter
	keys []string
	now  time.Time
	done bool
}

// admit reserves one guess under every key, or none: a key that is blocked,
// or whose remaining guesses are all held by attempts in flight, refuses the
// attempt and reports when to retry.
func (l *pwLimiter) admit(now time.Time, keys ...string) (*pwAttempt, time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastPrune) >= pwPruneEvery {
		for k, a := range l.byKey {
			if a.stale(now) {
				delete(l.byKey, k)
			}
		}
		l.lastPrune = now
	}
	for _, k := range keys {
		a, ok := l.byKey[k]
		if !ok {
			continue
		}
		if now.Before(a.blockedUntil) {
			return nil, a.blockedUntil, false
		}
		if !a.blockedUntil.IsZero() {
			*a = pwAttempts{inFlight: a.inFlight} // the served block is over; start fresh
		}
		if a.live(now)+a.inFlight >= pwFailLimit {
			return nil, now.Add(pwBusyRetry), false
		}
	}
	for i, k := range keys {
		a := l.byKey[k]
		if a == nil {
			if len(l.byKey) >= pwMaxKeys && !l.evictOne(now) {
				for _, back := range keys[:i] {
					l.release(back)
				}
				return nil, now.Add(pwPruneEvery), false
			}
			a = &pwAttempts{}
			l.byKey[k] = a
		}
		a.inFlight++
	}
	return &pwAttempt{l: l, keys: keys, now: now}, time.Time{}, true
}

// evictOne drops the sampled entry that carries the least: the fewest live
// failures, never one blocked or with an attempt in flight. It reports false
// when the sample holds no such entry. Runs under l.mu.
func (l *pwLimiter) evictOne(now time.Time) bool {
	victim, least, seen := "", pwFailLimit, 0
	for k, a := range l.byKey {
		if seen++; seen > pwEvictProbe {
			break
		}
		if a.inFlight > 0 || now.Before(a.blockedUntil) {
			continue
		}
		if n := a.live(now); n < least {
			victim, least = k, n
		}
	}
	if victim == "" {
		return false
	}
	delete(l.byKey, victim)
	return true
}

// release returns one in-flight guess of key, dropping an entry left with
// nothing to say. Runs under l.mu.
func (l *pwLimiter) release(key string) {
	a := l.byKey[key]
	if a == nil {
		return
	}
	if a.inFlight > 0 {
		a.inFlight--
	}
	if a.inFlight == 0 && a.blockedUntil.IsZero() && len(a.failures) == 0 {
		delete(l.byKey, key)
	}
}

// extend adds key to an admitted attempt, refusing as admit does. A refusal
// leaves the attempt as it was, still to be settled.
func (a *pwAttempt) extend(key string) (time.Time, bool) {
	more, until, ok := a.l.admit(a.now, key)
	if !ok {
		return until, false
	}
	more.done = true
	a.keys = append(a.keys, key)
	return time.Time{}, true
}

// failed settles the attempt as a wrong guess at target, counted under every
// key, and reports whether any key is now locked out and until when.
func (a *pwAttempt) failed(target string) (time.Time, bool) {
	l := a.l
	l.mu.Lock()
	defer l.mu.Unlock()
	if a.done {
		return time.Time{}, false
	}
	a.done = true
	target = strings.Clone(target[:min(len(target), pwTargetMax)])
	var until time.Time
	for _, k := range a.keys {
		e := l.byKey[k]
		if e == nil {
			e = &pwAttempts{inFlight: 1}
			l.byKey[k] = e
		}
		e.inFlight--
		kept := e.failures[:0]
		for _, f := range e.failures {
			if a.now.Sub(f.at) < pwFailWindow {
				kept = append(kept, f)
			}
		}
		e.failures = append(kept, pwFailure{at: a.now, target: target})
		if len(e.failures) >= pwFailLimit && e.blockedUntil.IsZero() {
			e.blockedUntil = a.now.Add(pwBlockFor)
		}
		if a.now.Before(e.blockedUntil) && e.blockedUntil.After(until) {
			until = e.blockedUntil
		}
	}
	return until, !until.IsZero()
}

// succeeded settles the attempt as a proof of target and forgets the wrong
// guesses aimed at that target under every key, and nothing else: whoever
// signs in to their own account, or opens a share whose password they hold,
// learns nothing about another account or share, so the guesses made at
// those still count. A block stands until it is served.
func (a *pwAttempt) succeeded(target string) {
	l := a.l
	l.mu.Lock()
	defer l.mu.Unlock()
	if a.done {
		return
	}
	a.done = true
	for _, k := range a.keys {
		if e := l.byKey[k]; e != nil {
			kept := e.failures[:0]
			for _, f := range e.failures {
				if f.target != target {
					kept = append(kept, f)
				}
			}
			e.failures = kept
		}
		l.release(k)
	}
}

// abandon settles the attempt without an outcome: nothing was guessed (a
// missing code, a pending poll), the check could not run (a database fault),
// or the client left before it ran.
func (a *pwAttempt) abandon() {
	l := a.l
	l.mu.Lock()
	defer l.mu.Unlock()
	if a.done {
		return
	}
	a.done = true
	for _, k := range a.keys {
		l.release(k)
	}
}

// clientIP is the per-connection peer address: the TCP peer, or, on HTTPS,
// the source of the PROXY header a proxy listed in HYPERDROP_TRUSTED_PROXIES
// is required to send (the listener rewrites RemoteAddr below net/http,
// server/proxyproto.go; any other peer's header refuses the connection, and
// nothing is trusted unlisted, loopback included). Docker's DNAT preserves
// source addresses.
func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// addrKey is the lockout's key for a client address: an IPv4 address as
// itself (an IPv4-mapped IPv6 one included), and an IPv6 address by its /64,
// the smallest prefix a host is routed, since a host holding one has 2^64
// addresses to spread its guesses over.
func addrKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a.String()
	}
	return netip.PrefixFrom(a, 64).Masked().String()
}
