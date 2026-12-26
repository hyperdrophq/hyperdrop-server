//go:build unix

package servers

import (
	"fmt"
	"os"
	"syscall"
	"time"
)

// LockFile takes an exclusive kernel lock on path (created if absent),
// waiting up to wait for another holder to let go; a zero wait tries once.
// A lock still held when the wait ends is an error wrapping ErrLockHeld.
// Each call opens its own file description, so a second holder in the same
// process is refused as well. The kernel drops the lock however the holder
// dies, so a crashed process can never wedge the store.
func LockFile(path string, wait time.Duration) (unlock func(), err error) {
	return lockFile(path, wait, syscall.LOCK_EX)
}

// LockShared takes a shared kernel lock on path (created if absent), which
// any number of holders keep at once and which keeps LockFile out until
// the last lets go; LockFile's holder keeps it out in turn. The wait, the
// error and the release are LockFile's.
func LockShared(path string, wait time.Duration) (unlock func(), err error) {
	return lockFile(path, wait, syscall.LOCK_SH)
}

func lockFile(path string, wait time.Duration, how int) (unlock func(), err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(wait)
	for {
		err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB)
		if err == nil {
			return func() {
				syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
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
