//go:build !linux && !darwin

package metadb

// availableMemory answers 0 on a system this build cannot ask, so no file
// is read ahead there. A variable so a test can stand in for a box.
var availableMemory = func() int64 { return 0 }
