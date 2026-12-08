//go:build !hyperdrop_devscim

package api

// scimRatePerSecond is the requests a second h.scimRate serves one login's
// token, and the burst it may spend at once (newSCIMLimiter):
// scimRateDefault. A development build (tag hyperdrop_devscim,
// scimrate_on.go) can lower it; no release build sets that tag.
func scimRatePerSecond() float64 { return scimRateDefault }
