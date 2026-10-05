package api

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// Brute-force lockout for the public password routes: an IP that guesses
// wrong pwFailLimit times within pwFailWindow is refused further password
// verification for pwBlockFor. In-memory by design: a restart clears it,
// which is fine for this threat model (bcrypt + the compare cap already make
// guessing slow; this adds the hard stop).
const (
	pwFailLimit  = 10
	pwFailWindow = time.Hour
	pwBlockFor   = 12 * time.Hour
)

// pruneAbove forces an immediate sweep when the map outgrows it; otherwise
// sweeps run at most once per pwFailWindow, piggybacked on writes.
const pruneAbove = 1024

type pwAttempts struct {
	failures     []time.Time // wrong guesses inside the sliding window
	blockedUntil time.Time   // zero when not blocked
}

type pwLimiter struct {
	mu        sync.Mutex
	byIP      map[string]*pwAttempts
	lastPrune time.Time
}

func newPWLimiter() *pwLimiter {
	return &pwLimiter{byIP: make(map[string]*pwAttempts)}
}

// stale reports whether the entry carries no information at `now`.
func (a *pwAttempts) stale(now time.Time) bool {
	if now.Before(a.blockedUntil) {
		return false
	}
	for _, f := range a.failures {
		if now.Sub(f) < pwFailWindow {
			return false
		}
	}
	return true
}

// blockedUntil reports whether ip is currently locked out and until when.
func (l *pwLimiter) blockedUntil(ip string, now time.Time) (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a, ok := l.byIP[ip]
	if !ok {
		return time.Time{}, false
	}
	if now.Before(a.blockedUntil) {
		return a.blockedUntil, true
	}
	if a.stale(now) {
		delete(l.byIP, ip) // expired block wipes the slate
	}
	return time.Time{}, false
}

// fail records a wrong guess and starts the block when the windowed count
// reaches the limit.
func (l *pwLimiter) fail(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.byIP) > pruneAbove || now.Sub(l.lastPrune) >= pwFailWindow {
		for k, a := range l.byIP {
			if a.stale(now) {
				delete(l.byIP, k)
			}
		}
		l.lastPrune = now
	}
	a := l.byIP[ip]
	if a == nil {
		a = &pwAttempts{}
		l.byIP[ip] = a
	} else if !a.blockedUntil.IsZero() && !now.Before(a.blockedUntil) {
		*a = pwAttempts{} // the served block is over; start fresh
	}
	kept := a.failures[:0]
	for _, f := range a.failures {
		if now.Sub(f) < pwFailWindow {
			kept = append(kept, f)
		}
	}
	a.failures = append(kept, now)
	if len(a.failures) >= pwFailLimit {
		a.blockedUntil = now.Add(pwBlockFor)
	}
}

// failed records a wrong guess and reports whether ip is now locked out
// and until when: fail then blockedUntil, the sequence every password
// route runs after a wrong guess.
func (l *pwLimiter) failed(ip string, now time.Time) (time.Time, bool) {
	l.fail(ip, now)
	return l.blockedUntil(ip, now)
}

// success clears the IP's history: the legitimate owner typo-ing a few
// times must not inch toward a block forever.
func (l *pwLimiter) success(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.byIP, ip)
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
