package api

import (
	"testing"
	"time"
)

func TestPWLimiterBlocksAfterLimit(t *testing.T) {
	l := newPWLimiter()
	t0 := time.Date(2026, 7, 23, 12, 0, 0, 0, time.UTC)
	ip := "203.0.113.9"

	for i := 0; i < pwFailLimit-1; i++ {
		l.fail(ip, t0.Add(time.Duration(i)*time.Second))
	}
	if _, blocked := l.blockedUntil(ip, t0.Add(time.Minute)); blocked {
		t.Fatalf("blocked after %d failures, limit is %d", pwFailLimit-1, pwFailLimit)
	}

	l.fail(ip, t0.Add(time.Minute))
	until, blocked := l.blockedUntil(ip, t0.Add(2*time.Minute))
	if !blocked {
		t.Fatalf("not blocked after %d failures", pwFailLimit)
	}
	if want := t0.Add(time.Minute).Add(pwBlockFor); !until.Equal(want) {
		t.Fatalf("blockedUntil = %v, want %v", until, want)
	}
}

func TestPWLimiterWindowExpiry(t *testing.T) {
	l := newPWLimiter()
	t0 := time.Date(2026, 7, 23, 12, 0, 0, 0, time.UTC)
	ip := "203.0.113.9"

	// pwFailLimit-1 old failures fall out of the 1 h window before the next
	// one lands, so a slow trickle never blocks.
	for i := 0; i < pwFailLimit-1; i++ {
		l.fail(ip, t0)
	}
	l.fail(ip, t0.Add(pwFailWindow+time.Second))
	if _, blocked := l.blockedUntil(ip, t0.Add(pwFailWindow+2*time.Second)); blocked {
		t.Fatal("stale failures outside the window still count")
	}
}

func TestPWLimiterBlockExpires(t *testing.T) {
	l := newPWLimiter()
	t0 := time.Date(2026, 7, 23, 12, 0, 0, 0, time.UTC)
	ip := "203.0.113.9"

	for i := 0; i < pwFailLimit; i++ {
		l.fail(ip, t0)
	}
	if _, blocked := l.blockedUntil(ip, t0.Add(pwBlockFor).Add(-time.Second)); !blocked {
		t.Fatal("block lifted early")
	}
	if _, blocked := l.blockedUntil(ip, t0.Add(pwBlockFor).Add(time.Second)); blocked {
		t.Fatal("block outlived its duration")
	}
	// The expired block also cleared the failure history: one more wrong
	// guess is 1/10, not 11/10.
	l.fail(ip, t0.Add(pwBlockFor).Add(2*time.Second))
	if _, blocked := l.blockedUntil(ip, t0.Add(pwBlockFor).Add(3*time.Second)); blocked {
		t.Fatal("failures from before the block still count after it expired")
	}
}

func TestPWLimiterSuccessResets(t *testing.T) {
	l := newPWLimiter()
	t0 := time.Date(2026, 7, 23, 12, 0, 0, 0, time.UTC)
	ip := "203.0.113.9"

	for i := 0; i < pwFailLimit-1; i++ {
		l.fail(ip, t0)
	}
	l.success(ip)
	l.fail(ip, t0.Add(time.Second))
	if _, blocked := l.blockedUntil(ip, t0.Add(2*time.Second)); blocked {
		t.Fatal("success did not reset the failure count")
	}
}

func TestPWLimiterIPsAreIndependent(t *testing.T) {
	l := newPWLimiter()
	t0 := time.Date(2026, 7, 23, 12, 0, 0, 0, time.UTC)

	for i := 0; i < pwFailLimit; i++ {
		l.fail("203.0.113.9", t0)
	}
	if _, blocked := l.blockedUntil("198.51.100.4", t0.Add(time.Second)); blocked {
		t.Fatal("one IP's failures blocked another IP")
	}
}

func TestPWLimiterPrunesStaleEntries(t *testing.T) {
	l := newPWLimiter()
	t0 := time.Date(2026, 7, 23, 12, 0, 0, 0, time.UTC)

	l.fail("203.0.113.9", t0)
	// Far in the future, the entry is dead weight; any traffic prunes it.
	l.fail("198.51.100.4", t0.Add(48*time.Hour))
	l.mu.Lock()
	_, staleAlive := l.byIP["203.0.113.9"]
	l.mu.Unlock()
	if staleAlive {
		t.Fatal("stale IP entry survived pruning")
	}
}
