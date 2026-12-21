package main

import (
	"os"
	"syscall"
)

// openAddressRequest opens the request file for reading. Windows has no
// O_NOFOLLOW: lfi, the path's Lstat, is already a regular file, which a
// symbolic link, a junction or any other reparse point is not, and the opened
// file must be that same file, so a link swapped in between the two fails
// with ELOOP as it would on Unix.
func openAddressRequest(path string, lfi os.FileInfo) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	ofi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !os.SameFile(lfi, ofi) {
		f.Close()
		return nil, syscall.ELOOP
	}
	return f, nil
}
