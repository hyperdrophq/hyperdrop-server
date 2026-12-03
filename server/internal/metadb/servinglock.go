package metadb

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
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
	// lockShared: the lock is held, on a filesystem where it may exclude
	// only this machine's processes (networkFS).
	lockShared
)

// networkFS reports whether path, links followed, is on a filesystem
// another machine can have mounted at the same time. A variable so a test
// can stand in for such a mount.
var networkFS = onNetworkFS

// volumeOnNetworkFS reports whether any part of the volume is on such a
// filesystem: the data directory (where the record, the lock and the stage
// list are), the database file and the shares directory, each asked as the
// server opens it, so a link to another mount is asked about its target. A
// part that is not there yet is made inside the data directory and is not
// asked.
func volumeOnNetworkFS(dataDir string) bool {
	if networkFS(dataDir) {
		return true
	}
	for _, part := range []string{FileName, "shares"} {
		path := filepath.Join(dataDir, part)
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if networkFS(path) {
			return true
		}
	}
	return false
}

// Why an open that could not hold the serving lock checked the file
// (OpenStats.Distrust).
const (
	distrustBusy   = "another server holds the data directory"
	distrustNoLock = "no serving lock on this system"
	distrustShared = "the data directory is on a network filesystem"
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
