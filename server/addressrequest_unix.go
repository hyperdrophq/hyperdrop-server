//go:build unix

package main

import (
	"os"
	"syscall"
)

// openAddressRequest opens the request file for reading without following a
// link at its last element (a link fails with ELOOP) and without blocking on
// a FIFO.
func openAddressRequest(path string, _ os.FileInfo) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
