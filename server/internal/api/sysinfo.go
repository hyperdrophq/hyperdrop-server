package api

import (
	"os"
	"strconv"
	"strings"
)

// Server health beyond disk: memory + load, read from /proc (host-wide —
// the container runs without cgroup limits, so /proc shows the VPS
// itself). Everything is best-effort: on platforms without /proc the
// fields simply stay zero and the client treats them as unknown.

func parseMeminfo(data []byte) (totalBytes, availableBytes int64) {
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		kb, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalBytes = kb * 1024
		case "MemAvailable:":
			availableBytes = kb * 1024
		}
	}
	return totalBytes, availableBytes
}

func parseLoad1(data []byte) float64 {
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return v
}

func readSysinfo() (memTotal, memAvailable int64, load1 float64) {
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		memTotal, memAvailable = parseMeminfo(data)
	}
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		load1 = parseLoad1(data)
	}
	return memTotal, memAvailable, load1
}
