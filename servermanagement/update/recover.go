package update

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// staleStaging is how old an entry named stagingPrefix must be before
// Recover removes it; a younger one may belong to an update running now.
const staleStaging = time.Hour

// Recover finishes or undoes a swap a crash interrupted, for the Server
// Management whose executable is exe; it is safe to call first thing at every
// start. On Windows, whose swap moves the old copy aside, and on macOS,
// whose swap does so only on a filesystem that cannot exchange two paths
// in one step, a target.old beside a missing target is moved back and a
// target.old beside a complete target is removed; Linux keeps no .old and
// leaves one alone.
// Everywhere, staging files older than staleStaging beside the target are
// removed. It never removes the only complete copy.
func Recover(exe string) {
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	target := recoverFor(exe)
	if target == "" {
		return
	}
	recoverTarget(target)
	recoverStaging(filepath.Dir(target))
}

// recoverAside resolves a target.old beside target, for the swaps that move
// the old copy aside (macOS and Windows).
func recoverAside(target string) {
	old := target + ".old"
	if _, err := os.Lstat(old); err != nil {
		return
	}
	if _, err := os.Lstat(target); os.IsNotExist(err) {
		rename(old, target)
		return
	}
	if complete(target) {
		os.RemoveAll(old)
	}
}

// complete reports whether target is a whole program: a regular file, or a
// bundle directory holding its executable.
func complete(target string) bool {
	info, err := os.Lstat(target)
	if err != nil {
		return false
	}
	if info.Mode().IsRegular() {
		return true
	}
	if !info.IsDir() {
		return false
	}
	exe, err := os.Lstat(filepath.Join(target, "Contents", "MacOS", bundleProgram))
	return err == nil && exe.Mode().IsRegular()
}

// recoverStaging removes the entries of dir named stagingPrefix that are
// older than staleStaging.
func recoverStaging(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-staleStaging)
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), stagingPrefix) {
			continue
		}
		info, err := e.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		os.RemoveAll(filepath.Join(dir, e.Name()))
	}
}
