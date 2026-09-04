//go:build !race

package store

// raceDetector reports whether this binary was built with -race. See the
// -race build of this file for why the budget tests consult it.
const raceDetector = false
