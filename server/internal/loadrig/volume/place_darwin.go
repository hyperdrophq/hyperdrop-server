//go:build darwin

package volume

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// placeFile makes dst a copy of blob without copying its bytes: an APFS
// clone, which shares the blob's blocks yet is a file of its own (its own
// inode, one link, its own deletion cost), as an uploaded file is. On a file
// system that cannot clone it falls back to a hard link.
func placeFile(blob, dst string) error {
	err := unix.Clonefile(blob, dst, unix.CLONE_NOFOLLOW)
	if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EXDEV) {
		return os.Link(blob, dst)
	}
	if err != nil {
		return fmt.Errorf("clone %s: %w", dst, err)
	}
	return nil
}
