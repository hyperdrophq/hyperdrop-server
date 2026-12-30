package metadb

import (
	"encoding/hex"
	"syscall"
)

// kernelBootID answers an id the kernel made when it started and keeps
// until it stops, "" when it cannot be read: on macOS the time the kernel
// booted (kern.boottime), which a change of the clock moves, so a boot
// after one checks the file. A variable so a test can stand in for another
// boot.
var kernelBootID = func() string {
	v, err := syscall.Sysctl("kern.boottime")
	if err != nil || v == "" {
		return ""
	}
	return hex.EncodeToString([]byte(v))
}
