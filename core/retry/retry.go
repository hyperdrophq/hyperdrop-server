// Package retry holds the wait ladder every long-running client operation
// backs off with.
//
// Its own package because the two users have nothing else in common:
// core/api retries an interrupted upload, core/provision retries a step of a
// remote install, and neither should import the other to agree on how long to
// wait. Same reasoning as core/relpath and core/credfields.
package retry

import "time"

// Backoff returns the wait before attempt n (1-based): 1, 2, 4, 8, then 15 s
// forever.
//
// The tail is deliberately flat and unbounded. There is no give-up budget:
// the user decides when to stop, not a timer, so an hours-long outage still
// resumes rather than failing a share that was going to succeed.
func Backoff(n int) time.Duration {
	steps := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}
	if n >= 1 && n <= len(steps) {
		return steps[n-1]
	}
	return 15 * time.Second
}
