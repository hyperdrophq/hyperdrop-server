package retry

import (
	"testing"
	"time"
)

func TestBackoffClimbsThenHolds(t *testing.T) {
	for n, want := range map[int]time.Duration{
		1: time.Second, 2: 2 * time.Second, 3: 4 * time.Second, 4: 8 * time.Second,
		5: 15 * time.Second, 50: 15 * time.Second,
	} {
		if got := Backoff(n); got != want {
			t.Errorf("Backoff(%d) = %v, want %v", n, got, want)
		}
	}
	// Nonsense attempt numbers get the long wait rather than none: a zero
	// wait would turn a retry loop into a spin.
	for _, n := range []int{0, -1} {
		if got := Backoff(n); got != 15*time.Second {
			t.Errorf("Backoff(%d) = %v, want the long wait", n, got)
		}
	}
}
