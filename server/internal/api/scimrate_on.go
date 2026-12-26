//go:build hyperdrop_devscim

package api

import (
	"log"
	"os"
	"strconv"
)

// devSCIMRateEnv names the SCIM rate a development build serves, so a
// rehearsal can watch a provider meet 429.
const devSCIMRateEnv = "HYPERDROP_DEV_SCIM_RATE"

// scimRatePerSecond is the requests a second h.scimRate serves one login's
// token, and the burst it may spend at once (newSCIMLimiter): in this
// development build (tag hyperdrop_devscim) the positive number
// devSCIMRateEnv names, else scimRateDefault. No release build sets the tag.
func scimRatePerSecond() float64 {
	return devSCIMRate(os.Getenv(devSCIMRateEnv))
}

// devSCIMRate is the rate the value v names: a number above 0, else
// scimRateDefault.
func devSCIMRate(v string) float64 {
	if v == "" {
		return scimRateDefault
	}
	r, err := strconv.ParseFloat(v, 64)
	if err != nil || !(r > 0) {
		log.Printf("%s=%q is not a number above 0; the SCIM rate stays %d a second", devSCIMRateEnv, v, scimRateDefault)
		return scimRateDefault
	}
	log.Printf("the SCIM endpoint serves %g requests a second for testing (%s)", r, devSCIMRateEnv)
	return r
}
