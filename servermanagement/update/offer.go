package update

// Offer is what a manifest offers the running Server Management: its newest
// release, and, when Installable, the Plan that installs that release on
// this platform.
type Offer struct {
	Release     Release
	Plan        Plan
	Installable bool
}

// OfferFor is m's newest release for a Server Management at version and build
// on goos/goarch; false when that release is no newer (NewerRelease: a
// later version, or the same version with a higher build). Only
// the newest release is ever offered: it is Installable when PlanFor's
// pick is that release itself, and a platform whose newest release carries
// no signed archive is offered its download page rather than an older
// signed build.
func OfferFor(m Manifest, goos, goarch, version string, build int) (Offer, bool) {
	if len(m.Releases) == 0 || !NewerRelease(m.Releases[0].Version, m.Releases[0].Build, version, build) {
		return Offer{}, false
	}
	o := Offer{Release: m.Releases[0]}
	if p, ok := PlanFor(m, goos, goarch, build); ok && p.Build == o.Release.Build {
		o.Plan, o.Installable = p, true
	}
	return o, true
}
