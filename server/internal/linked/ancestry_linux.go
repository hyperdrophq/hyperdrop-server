//go:build linux

package linked

import "golang.org/x/sys/unix"

// ancestryOpenFlags opens each ".." of a root's ancestry as a path-only
// descriptor, which needs search permission on the directory and not read,
// so a root under a parent the service account may enter but not list
// opens. An O_PATH descriptor serves as an openat directory and for fstat,
// the only uses handleAncestry makes of it.
const ancestryOpenFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC
