package agents

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// configLockWait bounds how long a writer waits for another writer of the
// same config file to finish.
const configLockWait = 10 * time.Second

// lockName is the lock file for the config file at path: a file in the
// temp directory named by the SHA-256 of the path resolved (absolute,
// symlinks followed, or its directory's when the file does not exist yet),
// so every spelling of one file shares one lock, whichever process takes it.
func lockName(path string) string {
	p, err := filepath.Abs(path)
	if err != nil {
		p = path
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	} else if d, err := filepath.EvalSymlinks(filepath.Dir(p)); err == nil {
		p = filepath.Join(d, filepath.Base(p))
	}
	return filepath.Join(os.TempDir(), "hyperdrop-config-"+sha256Hex([]byte(p))+".lock")
}

// lockConfig takes the cross-process lock for the config file at path
// (flock on Unix, LockFileEx on Windows), waiting up to configLockWait for
// another writer to let go, and answers the function that releases it. The
// kernel drops the lock however its holder exits. A lock not had in time
// answers "config-changed", as the other writer is changing the file. The
// lock file stays in place: removing it would let two writers lock two
// different files of one name.
func lockConfig(path string) (unlock func(), err error) {
	f, err := os.OpenFile(lockName(path), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("locking %s: %w", path, err)
	}
	deadline := time.Now().Add(configLockWait)
	for {
		ok, err := tryLock(f)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("locking %s: %w", path, err)
		}
		if ok {
			return func() {
				unlockFile(f)
				f.Close()
			}, nil
		}
		if time.Now().After(deadline) {
			f.Close()
			return nil, &CodedError{Code: "config-changed",
				Message: fmt.Sprintf("%s is being changed by another program; review it again", path)}
		}
		time.Sleep(10 * time.Millisecond)
	}
}
