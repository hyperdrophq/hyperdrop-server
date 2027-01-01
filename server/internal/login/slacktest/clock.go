package slacktest

import (
	"context"
	"slices"
	"sync"
	"time"

	"hyperdrop/server/internal/login"
)

// Clock is a login.Clock for tests that never sleeps: Sleep moves Now on by its duration, notes
// it and returns at once. A Sleep of no time notes nothing. A Sleep Hold catches waits for its
// context to end instead.
type Clock struct {
	mu       sync.Mutex
	now      time.Time
	slept    []time.Duration
	holdFrom time.Duration
	held     chan time.Duration
}

var _ login.Clock = (*Clock)(nil)

// NewClock answers a Clock reading now.
func NewClock(now time.Time) *Clock { return &Clock{now: now} }

// Now is the clock's time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Sleep notes d and moves the clock on by it, answering ctx's error if ctx has ended. A held
// Sleep sends d on Hold's channel and waits for ctx to end.
func (c *Clock) Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	c.mu.Lock()
	held := c.held != nil && d >= c.holdFrom
	if !held {
		c.slept = append(c.slept, d)
		c.now = c.now.Add(d)
	}
	ch := c.held
	c.mu.Unlock()
	if held {
		select {
		case ch <- d:
		default:
		}
		<-ctx.Done()
		return ctx.Err()
	}
	return ctx.Err()
}

// Slept answers every duration Sleep moved the clock on by, in order.
func (c *Clock) Slept() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.slept)
}

// Hold makes every Sleep of at least from wait for its context to end, sending its duration on
// the channel answered (which holds one) as it starts waiting.
func (c *Clock) Hold(from time.Duration) <-chan time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.holdFrom = from
	c.held = make(chan time.Duration, 1)
	return c.held
}
