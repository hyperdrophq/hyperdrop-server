package metadb

import (
	"encoding/binary"
	"syscall"
)

// availableMemory answers how many bytes of file the page cache can take,
// 0 when it cannot say: on macOS, a development system, half the memory
// installed. A variable so a test can stand in for another box.
var availableMemory = func() int64 {
	v, err := syscall.Sysctl("hw.memsize")
	if err != nil {
		return 0
	}
	// Sysctl drops a trailing zero byte of the 8 the value has.
	b := make([]byte, 8)
	copy(b, v)
	return int64(binary.LittleEndian.Uint64(b) / 2)
}
