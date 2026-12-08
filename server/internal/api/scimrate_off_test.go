//go:build !hyperdrop_devscim

package api

import (
	"testing"
	"time"
)

func TestAReleaseBuildServesTheDefaultSCIMRate(t *testing.T) {
	t.Setenv("HYPERDROP_DEV_SCIM_RATE", "1")
	if got := scimRatePerSecond(); got != scimRateDefault {
		t.Fatalf("scimRatePerSecond() = %g, want %d", got, scimRateDefault)
	}
	l := newSCIMLimiter()
	now := time.Now()
	for i := range scimRateDefault {
		if _, ok := l.allow("p", now); !ok {
			t.Fatalf("request %d of a burst of %d refused", i+1, scimRateDefault)
		}
	}
	if _, ok := l.allow("p", now); ok {
		t.Fatalf("request %d of a burst of %d served", scimRateDefault+1, scimRateDefault)
	}
}
