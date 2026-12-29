//go:build !hyperdrop_devscim

package api

import (
	"testing"
	"time"
)

// A release build ignores HYPERDROP_DEV_SCIM_RATE: a login's token is served
// a burst of scimRateDefault, the next scimRateDefault each wait for their
// token up to a second, and the one after is refused.
func TestAReleaseBuildServesTheDefaultSCIMRate(t *testing.T) {
	t.Setenv("HYPERDROP_DEV_SCIM_RATE", "1")
	if got := scimRatePerSecond(); got != scimRateDefault {
		t.Fatalf("scimRatePerSecond() = %g, want %d", got, scimRateDefault)
	}
	l := newSCIMLimiter()
	now := time.Now()
	for i := range 2 * scimRateDefault {
		wait, _, _, ok := l.reserve("p", now, scimWaitMax, scimWaitersMax)
		if !ok || (i < scimRateDefault) != (wait == 0) {
			t.Fatalf("request %d: wait %v, ok %v", i+1, wait, ok)
		}
	}
	if _, _, _, ok := l.reserve("p", now, scimWaitMax, scimWaitersMax); ok {
		t.Fatalf("request %d served", 2*scimRateDefault+1)
	}
}
