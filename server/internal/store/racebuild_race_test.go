//go:build race

package store

// raceDetector reports whether this binary was built with -race.
//
// The budget tests below measure ALLOCATIONS and WALL TIME against fixed
// ceilings. The race detector adds both, by enough to blow every one of them:
// a commit that allocates 12 KB measures over 1 MB under it, and a meta
// rewrite that takes 20 ms measures 190. They are not detecting a regression
// then, only reporting that the detector is on, so they skip and say so.
//
// Everything else in the package runs under -race and should: the store's
// locking is the reason the detector is worth running here at all.
const raceDetector = true
