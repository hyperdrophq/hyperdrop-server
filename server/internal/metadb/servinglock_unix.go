//go:build unix

package metadb

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// takeServingLock is lockServing where flock exists: an exclusive lock on
// ServingLockFile, which the kernel lets go when the process ends however
// it ends. A filesystem that refuses the call answers lockUnsupported.
func takeServingLock(dataDir string) (*os.File, lockState) {
	f, err := os.OpenFile(filepath.Join(dataDir, ServingLockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, lockUnsupported
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	switch {
	case err == nil:
		return f, lockHeld
	case errors.Is(err, syscall.EWOULDBLOCK):
		f.Close()
		return nil, lockBusy
	}
	f.Close()
	return nil, lockUnsupported
}
