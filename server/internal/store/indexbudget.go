package store

// How many shares this process may index. The listing index is the one
// structure whose size scales with the share count, so its budget IS the
// server's share ceiling - and a ceiling that announces itself (507
// "index-full", a health warning) is the difference between a server that
// says it is full and one the kernel OOM-kills on every boot.

import (
	"math"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

const (
	// indexBytesPerShare is the measured cost of one index row including its
	// map entry, sorted-slice slot and string data. Measured 2026-08-03 with
	// TestIndexRowCostStaysUnderBudget, which fails above
	// indexBytesPerShareCeiling; keep the two in step.
	indexBytesPerShare = 160
	// indexBudgetFraction is the share of the process memory limit the index
	// may occupy. The rest is request handling: a listing page, an upload's
	// buffers, a zip stream. 40% leaves roughly 290 MB free on a 1 GB box at
	// the full 2M shares.
	indexBudgetFraction = 0.40
	// indexAdmissionFraction is where share CREATION starts being refused, so
	// the last 10% of the budget absorbs whatever is already in flight.
	indexAdmissionFraction = 0.90
	// provisionMemFraction mirrors the GOMEMLIMIT provision.sh computes (60%
	// of MemTotal). Only used when the limit is unset, i.e. a hand-run server.
	provisionMemFraction = 0.60
)

// MemInfo reports the host's total and available memory in bytes, or zeroes
// where /proc is unavailable (macOS dev machines, tests). Host-wide by
// design: the server runs under systemd without cgroup limits, so /proc
// describes the VPS itself.
func MemInfo() (totalBytes, availableBytes int64) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	return parseMemInfo(data)
}

func parseMemInfo(data []byte) (totalBytes, availableBytes int64) {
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

// MaxSharesOverride reads HYPERDROP_MAX_SHARES: an explicit share ceiling,
// bypassing the memory-budget computation. Returns -1 when unset or
// unparseable, 0 for a deliberate "no ceiling".
//
// Two reasons it exists. An operator sharing the box with other services may
// want to hold HyperDrop's index to a number they chose rather than a
// fraction of the whole machine. And the degraded path - the one that keeps a
// too-large volume from OOM-looping - is otherwise unreachable in a live
// test: at 160 bytes a share, any GOMEMLIMIT a Go program can actually run
// under implies a ceiling in the tens of thousands.
func MaxSharesOverride() int {
	v := os.Getenv("HYPERDROP_MAX_SHARES")
	if v == "" {
		return -1
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return -1
	}
	return n
}

// MemoryLimit reports the process's soft memory ceiling in bytes, or 0 when
// nothing can be determined. Prefers the real GOMEMLIMIT - provisioning
// writes one sized to the box - over a guess from MemTotal.
func MemoryLimit() int64 {
	// A negative argument returns the current limit without setting it.
	if lim := debug.SetMemoryLimit(-1); lim > 0 && lim != math.MaxInt64 {
		return lim
	}
	if total, _ := MemInfo(); total > 0 {
		return int64(float64(total) * provisionMemFraction)
	}
	return 0
}

// maxSharesFor is the share ceiling implied by a memory limit. 0 means
// unbounded: with no limit to reason from, refusing shares on a guess would
// be worse than the OOM it is meant to prevent.
func maxSharesFor(memLimit int64) int {
	if memLimit <= 0 {
		return 0
	}
	n := int(float64(memLimit) * indexBudgetFraction / indexBytesPerShare)
	if n < 1 {
		n = 1
	}
	return n
}

// MaxShares is how many shares this server will index; 0 = unbounded.
func (s *Store) MaxShares() int { return s.maxShares }

// SetMaxShares overrides the computed ceiling. Tests use it; nothing on the
// request path does.
func (s *Store) SetMaxShares(n int) {
	s.maxShares = n
	s.index.mu.Lock()
	s.index.max = n
	s.index.mu.Unlock()
}

// AdmissionLimit is the share count at which creation starts being refused,
// leaving the top of the budget for work already in flight. 0 = no limit.
func (s *Store) AdmissionLimit() int {
	if s.maxShares <= 0 {
		return 0
	}
	return int(float64(s.maxShares) * indexAdmissionFraction)
}

// AtCapacity reports whether new shares must be refused: either the
// admission limit is reached, or the index is already evicting, which means
// the volume did not fit in the first place.
func (s *Store) AtCapacity() bool {
	if s.Degraded() {
		return true
	}
	lim := s.AdmissionLimit()
	return lim > 0 && s.CountShares() >= lim
}

// Degraded reports whether the index is a WINDOW onto the volume rather than
// all of it - the boot scan found more shares than the budget allows. In
// this state the server serves reads and deletes and refuses every write;
// see the shareIndex eviction rules.
func (s *Store) Degraded() bool {
	s.index.mu.Lock()
	defer s.index.mu.Unlock()
	return s.index.evicted > 0
}

// OverCapacity reports how many shares exceed the ceiling: what the owner
// has to delete to get the server back to a complete index. 0 when healthy.
func (s *Store) OverCapacity() int {
	s.index.mu.Lock()
	defer s.index.mu.Unlock()
	return s.index.evicted
}
