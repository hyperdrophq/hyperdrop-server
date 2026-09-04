package store

// A capped read of a compact share must stay O(cap): the tail of the log is
// counted, never materialized. This pins the per-line allocation of that
// tail so a regression back to building the whole []FileEntry + map fails
// loudly, the way indexcost_test.go pins the index row.

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Ceilings, set at ~2x the values measured 2026-08-03 (see the t.Logf line):
//   - tailBytesPerLineCeiling: the {op,path,size} probe costs 251 B of GARBAGE
//     per tail line (json decode state + the path string; nothing retained).
//     The full replay allocates ~733 B/line and RETAINS ~280 B/file, so a
//     regression back to materializing the tail lands far above this ceiling.
//   - cappedFractionOfFullCeiling: whole capped read vs whole full read,
//     allocation-wise; measured 0.34.
//   - cappedRetainedBytesCeiling: what a capped read RETAINS while its result
//     is referenced - the window, never the share. Measured 31 KB at a
//     100-entry window over 50k files.
const (
	tailBytesPerLineCeiling     = 400
	cappedFractionOfFullCeiling = 0.50
	cappedRetainedBytesCeiling  = 1 << 20
)

func totalAlloc() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.TotalAlloc
}

func TestCappedReadCostStaysUnderBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a 50k-file share")
	}
	if raceDetector {
		t.Skip("allocation budget: the race detector adds its own, see raceDetector")
	}
	const n, window = 50_000, 100
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, err := s.CreateShare(CreateOptions{Name: "big", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	files := make([]FileEntry, n)
	for i := range files {
		files[i] = FileEntry{
			Path: fmt.Sprintf("dir%02d/file%05d.bin", i%50, i), Size: int64(i%9000) + 100,
			Slug: NewUUID(), SHA256: strings.Repeat("ab", 32),
			Mime: "application/octet-stream", CommittedAt: &now,
		}
	}
	sh.Files = files
	if err := s.writeMeta(sh.ID, sh); err != nil {
		t.Fatal(err)
	}
	files, sh.Files = nil, nil

	// Warm once so one-time costs (scanner buffer pool fill) don't skew.
	if _, err := s.GetCapped(sh.ID, window); err != nil {
		t.Fatal(err)
	}

	before := streamHeap()
	a0 := totalAlloc()
	capped, err := s.GetCapped(sh.ID, window)
	if err != nil {
		t.Fatal(err)
	}
	a1 := totalAlloc()
	after := streamHeap() // capped still referenced: this is what a read RETAINS
	cappedAlloc := a1 - a0

	a2 := totalAlloc()
	full, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	a3 := totalAlloc()
	fullAlloc := a3 - a2

	if c, _ := capped.Totals(); c != n || !capped.Truncated || len(capped.Files) != window {
		t.Fatalf("capped read wrong: %d files, count %d, truncated %v", len(capped.Files), c, capped.Truncated)
	}
	perTail := float64(cappedAlloc) / float64(n-window)
	fraction := float64(cappedAlloc) / float64(fullAlloc)
	retained := int64(after) - int64(before)
	t.Logf("%d files, window %d: capped read allocates %.1f KB total (%.0f B/tail line), full read %.1f KB, fraction %.2f, retained %.1f KB",
		n, window, float64(cappedAlloc)/1e3, perTail, float64(fullAlloc)/1e3, fraction, float64(retained)/1e3)
	if perTail > tailBytesPerLineCeiling {
		t.Errorf("capped read allocates %.0f B per tail line, ceiling %d - the tail is being materialized", perTail, tailBytesPerLineCeiling)
	}
	if fraction > cappedFractionOfFullCeiling {
		t.Errorf("capped read allocates %.2f of the full read, ceiling %.2f", fraction, cappedFractionOfFullCeiling)
	}
	if retained > cappedRetainedBytesCeiling {
		t.Errorf("capped read retains %d bytes, ceiling %d", retained, cappedRetainedBytesCeiling)
	}
	runtime.KeepAlive(full)
	runtime.KeepAlive(capped)
}
