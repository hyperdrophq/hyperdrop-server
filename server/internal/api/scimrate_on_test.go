//go:build hyperdrop_devscim

package api

import (
	"testing"
	"time"
)

func TestADevelopmentBuildTakesTheSCIMRateItIsGiven(t *testing.T) {
	for v, want := range map[string]float64{"": scimRateDefault, "1": 1, "0.5": 0.5, "0": scimRateDefault, "-1": scimRateDefault,
		"fast": scimRateDefault, "NaN": scimRateDefault} {
		if got := devSCIMRate(v); got != want {
			t.Errorf("devSCIMRate(%q) = %g, want %g", v, got, want)
		}
	}
}

// The development rate still drives a 429: at 1 a second the first request
// is served, the second waits a second, and the third, due in two, is
// refused; at 0.5 a second the second is already refused.
func TestADevelopmentRateDrivesA429(t *testing.T) {
	for _, c := range []struct {
		rate   string
		served int
	}{{"1", 2}, {"0.5", 1}} {
		t.Setenv(devSCIMRateEnv, c.rate)
		l := newSCIMLimiter()
		now := time.Now()
		for i := range c.served {
			if _, _, _, ok := l.reserve("p", now, scimWaitMax, scimWaitersMax); !ok {
				t.Fatalf("rate %s: request %d refused", c.rate, i+1)
			}
		}
		if _, _, retry, ok := l.reserve("p", now, scimWaitMax, scimWaitersMax); ok || retry < time.Second {
			t.Fatalf("rate %s: request %d served (%v, retry %v)", c.rate, c.served+1, ok, retry)
		}
	}
}
