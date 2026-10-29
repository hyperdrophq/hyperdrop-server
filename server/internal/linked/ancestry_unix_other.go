//go:build unix && !linux

package linked

import "golang.org/x/sys/unix"

// ancestryOpenFlags opens each ".." of a root's ancestry for reading: these
// systems have no path-only descriptor, so a root under a parent the
// service account may enter but not read is refused here.
const ancestryOpenFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC
