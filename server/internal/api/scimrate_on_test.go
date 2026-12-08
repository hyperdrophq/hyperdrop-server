//go:build hyperdrop_devscim

package api

import "testing"

func TestADevelopmentBuildTakesTheSCIMRateItIsGiven(t *testing.T) {
	for v, want := range map[string]float64{"": scimRateDefault, "1": 1, "0.5": 0.5, "0": scimRateDefault, "-1": scimRateDefault,
		"fast": scimRateDefault, "NaN": scimRateDefault} {
		if got := devSCIMRate(v); got != want {
			t.Errorf("devSCIMRate(%q) = %g, want %g", v, got, want)
		}
	}
}
