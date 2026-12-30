package sharefs

import (
	"errors"
	"os"
	"syscall"
)

// runSyncWorkers is how many of a run's syncs run at once.
const runSyncWorkers = 16

// syncWritten hands f's written data and metadata to the drive: a plain
// fsync, which on macOS leaves them in the drive's own cache. os.File.Sync
// is F_FULLFSYNC there, a flush of that cache per call; a run pays it once
// (flushesDrive), after every plain fsync of the run has returned.
func syncWritten(f *os.File) error {
	for {
		err := syscall.Fsync(int(f.Fd()))
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

// flushesDrive is whether a run ends its syncs with one os.File.Sync of a
// file it wrote: F_FULLFSYNC, which flushes the drive's whole cache and so
// makes durable everything syncWritten handed to the drive before it.
const flushesDrive = true
