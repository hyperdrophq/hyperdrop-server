package metadb

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// availableMemory answers how many bytes of file the page cache can take
// without pushing anything this process needs out, 0 when it cannot say:
// the kernel's MemAvailable, and no more than the room left under any
// memory limit of the process's control group or one above it (the cache
// a process fills is charged to its group). A variable so a test can stand
// in for another box.
var availableMemory = func() int64 {
	avail := meminfoAvailable()
	if avail <= 0 {
		return 0
	}
	if room, ok := cgroupRoom(); ok && room < avail {
		avail = room
	}
	return avail
}

func meminfoAvailable() int64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for line := range strings.Lines(string(data)) {
		if rest, ok := strings.CutPrefix(line, "MemAvailable:"); ok {
			kb, err := strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "kB")), 10, 64)
			if err != nil {
				return 0
			}
			return kb << 10
		}
	}
	return 0
}

// cgroupRoom answers the least room (memory.max less memory.current) of the
// process's cgroup v2 group and every group above it, false when none of
// them sets a limit or the hierarchy cannot be read.
func cgroupRoom() (room int64, limited bool) {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return 0, false
	}
	group := ""
	for line := range strings.Lines(string(data)) {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok {
			group = rest
		}
	}
	if group == "" {
		return 0, false
	}
	readInt := func(path string) (int64, bool) {
		b, err := os.ReadFile(path)
		if err != nil {
			return 0, false
		}
		n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		return n, err == nil
	}
	const root = "/sys/fs/cgroup"
	for dir := filepath.Join(root, group); strings.HasPrefix(dir, root); dir = filepath.Dir(dir) {
		limit, ok := readInt(filepath.Join(dir, "memory.max"))
		if ok {
			if used, ok := readInt(filepath.Join(dir, "memory.current")); ok {
				if r := max(limit-used, 0); !limited || r < room {
					room, limited = r, true
				}
			}
		}
		if dir == root {
			break
		}
	}
	return room, limited
}
