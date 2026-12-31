package metadb

import (
	"os"
	"strings"
)

// kernelBootID answers an id the kernel made when it started and keeps
// until it stops, "" when it cannot be read: Linux's random boot id. A
// variable so a test can stand in for another boot.
var kernelBootID = func() string {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
