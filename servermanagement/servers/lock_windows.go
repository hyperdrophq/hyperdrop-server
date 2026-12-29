//go:build windows

package servers

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// LockFile takes an exclusive lock on path (created if absent) with
// LockFileEx, waiting up to wait for another holder to let go; a zero wait
// tries once. A lock still held when the wait ends is an error wrapping
// ErrLockHeld. Each call opens its own handle, so a second holder in the
// same process is refused as well. Windows releases the lock when the
// handle closes however the holder exits, so a crashed process can never
// wedge the store.
func LockFile(path string, wait time.Duration) (unlock func(), err error) {
	return lockFile(path, wait, windows.LOCKFILE_EXCLUSIVE_LOCK)
}

// LockShared takes a shared lock on path (created if absent), LockFileEx
// without LOCKFILE_EXCLUSIVE_LOCK, which any number of holders keep at once
// and which keeps LockFile out until the last lets go; LockFile's holder
// keeps it out in turn. The wait, the error and the release are
// LockFile's.
func LockShared(path string, wait time.Duration) (unlock func(), err error) {
	return lockFile(path, wait, 0)
}

func lockFile(path string, wait time.Duration, flags uint32) (unlock func(), err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	handle := windows.Handle(f.Fd())
	overlapped := new(windows.Overlapped)

	deadline := time.Now().Add(wait)
	for {
		err := windows.LockFileEx(handle, flags|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, overlapped)
		if err == nil {
			return func() {
				windows.UnlockFileEx(handle, 0, 1, 0, overlapped)
				f.Close()
			}, nil
		}
		if time.Now().After(deadline) {
			f.Close()
			return nil, fmt.Errorf("lock %s: %w", path, ErrLockHeld)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
