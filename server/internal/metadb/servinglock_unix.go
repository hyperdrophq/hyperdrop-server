//go:build unix

package metadb

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// takeServingLock is lockServing where flock exists: an exclusive lock on
// ServingLockFile, which the kernel lets go when the process ends however
// it ends. A filesystem that refuses the call answers lockUnsupported, and so
// does one where the file cannot be made, which nobody can hold. A file that
// is there and cannot be opened may be held: that is an error.
func takeServingLock(dataDir string) (*os.File, lockState, error) {
	path := filepath.Join(dataDir, ServingLockFile)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		if existsAt(path) {
			return nil, lockBusy, fmt.Errorf("the lock on this data folder cannot be read: %w", err)
		}
		return nil, lockUnsupported, nil
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	switch {
	case err == nil:
		return f, lockHeld, nil
	case errors.Is(err, syscall.EWOULDBLOCK):
		f.Close()
		return nil, lockBusy, nil
	}
	f.Close()
	return nil, lockUnsupported, nil
}
