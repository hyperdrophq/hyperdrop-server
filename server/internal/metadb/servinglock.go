package metadb

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

// ErrServing is a serving open refused because another process serves the
// data directory: what keeps two writers of one file apart (sharefs' locks,
// a replacement's record) lives in the serving process, so two of them
// would overwrite each other's files.
var ErrServing = errors.New("another HyperDrop server is already running on this data folder: stop it first")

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
		if !existsAt(path) {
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

// servingLockWait is how long a serving open waits for another process to
// let the serving lock go: a server started while the one it replaces is
// still stopping takes over from it. It is shorter than the time a Synology
// start is watched for (start-stop-status), so a refusal is reported there.
var servingLockWait = 3 * time.Second

// awaitServingLock is lockServing, asked again for servingLockWait while
// another process holds the lock. A lock still held then is ErrServing.
func awaitServingLock(dataDir string) (*os.File, lockState, error) {
	for deadline := time.Now().Add(servingLockWait); ; time.Sleep(50 * time.Millisecond) {
		lock, state, err := lockServing(dataDir)
		if err != nil {
			return nil, state, err
		}
		if state != lockBusy {
			return lock, state, nil
		}
		if !time.Now().Before(deadline) {
			return nil, lockBusy, ErrServing
		}
	}
}
