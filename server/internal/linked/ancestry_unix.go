//go:build unix

package linked

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

var errAncestryTooDeep = errors.New("linked roots: directory ancestry deeper than the walk allows")

// handleAncestry answers the identities of the directory the handle or holds
// and of each directory above it, read through the handle's own ".." chain with
// openat and fstat, up to the filesystem root (the step where the identity
// stops changing). It reads no path, so a rename or a symlink swapped in
// after the open does not change what it answers. More than max hops is an
// error. Each ".." opens with ancestryOpenFlags, and its descriptor is used
// only as the next openat's directory, for fstat and for close.
func handleAncestry(or *os.Root, max int) ([]os.FileInfo, error) {
	cur, err := or.Open(".")
	if err != nil {
		return nil, err
	}
	info, err := cur.Stat()
	if err != nil {
		cur.Close()
		return nil, err
	}
	out := []os.FileInfo{info}
	for range max {
		var fd int
		for {
			fd, err = unix.Openat(int(cur.Fd()), "..", ancestryOpenFlags, 0)
			if !errors.Is(err, unix.EINTR) {
				break
			}
		}
		cur.Close()
		if err != nil {
			return nil, err
		}
		cur = os.NewFile(uintptr(fd), "..")
		info, err := cur.Stat()
		if err != nil {
			cur.Close()
			return nil, err
		}
		if os.SameFile(info, out[len(out)-1]) {
			cur.Close()
			return out, nil
		}
		out = append(out, info)
	}
	cur.Close()
	return nil, errAncestryTooDeep
}
