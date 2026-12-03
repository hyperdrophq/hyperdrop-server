package metadb

import (
	"os"
)

// ServingLockFile is the file in the data directory a serving open locks
// for as long as its process serves the volume. It holds nothing and is
// never removed.
const ServingLockFile = "serving.lock"

// lockState is how a serving open stands to the serving lock.
type lockState int

const (
	// lockHeld: this open holds the lock, so no other serving open of a
	// build that takes it serves the data directory.
	lockHeld lockState = iota
	// lockBusy: another process holds it.
	lockBusy
	// lockUnsupported: this system or filesystem gives no such lock.
	lockUnsupported
)

// Why an open that could not hold the serving lock checked the file
// (OpenStats.Distrust).
const (
	distrustBusy   = "another server holds the data directory"
	distrustNoLock = "no serving lock on this system"
)

// lockServing takes the serving lock of dataDir without waiting and answers
// the file that holds it, which is closed to let it go. A variable so a
// test can stand in for a system without one.
var lockServing = takeServingLock

// unlock lets the serving lock go.
func unlock(f *os.File) {
	if f != nil {
		f.Close()
	}
}
