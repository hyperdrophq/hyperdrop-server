package api

import (
	"os"
	"strconv"
	"strings"

	"hyperdrop/server/internal/store"
)

// Server health beyond disk: memory + load. Memory comes from
// store.MemInfo (host-wide by design; the parser lives there so the
// /api/usage numbers and the index budget can never read one box two
// ways). Everything is best-effort: on platforms without /proc the
// fields simply stay zero and the client treats them as unknown.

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
	memTotal, memAvailable = store.MemInfo()
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		load1 = parseLoad1(data)
	}
	return memTotal, memAvailable, load1
}
