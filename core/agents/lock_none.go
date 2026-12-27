//go:build !(darwin || linux || freebsd || netbsd || openbsd || dragonfly || windows)

package agents

import "os"

// tryLock always succeeds on a platform with no file lock this package
// uses: its writers are serialized only by the snapshot check.
func tryLock(*os.File) (bool, error) { return true, nil }

func unlockFile(*os.File) {}
