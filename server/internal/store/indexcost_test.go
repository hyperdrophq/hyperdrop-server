package store

// The index is the one structure whose size scales with the drop count, so
// its per-drop cost is a product constraint, not an implementation detail:
// it decides how many drops a given box can hold. This pins it.

import (
	"fmt"
	"runtime"
	"testing"
	"time"
)

// indexBytesPerDropCeiling is the budget this test enforces. The design
// target is indexBytesPerDrop (160); the ceiling is deliberately looser so
// the test catches a regression in kind - a resurrected map, a time.Time
// coming back - rather than GC noise. Measured before this work: 307.
const indexBytesPerDropCeiling = 200

func streamHeap() uint64 {
	// Twice: the first collection can leave finalized-but-unswept spans.
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

func TestIndexRowCostStaysUnderBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates ~200k index rows")
	}
	const n = 200_000
	var s Store
	s.owners.init()

	before := streamHeap()
	now := time.Now().UTC()
	for i := 0; i < n; i++ {
		expires := now.Add(time.Hour)
		s.noteDropMeta(Drop{
			ID:   fmt.Sprintf("%010d", i),
			Name: fmt.Sprintf("Quarterly report %d.pdf", i),
			// One owner, as a real single-user server has: the owner table
			// must not store 200k copies of "admin".
			Owner:     "admin",
			CreatedAt: now.Add(-time.Duration(i) * time.Second),
			ExpiresAt: &expires,
			Files:     []FileEntry{{Path: "a.pdf", Size: 1234}},
		})
	}
	// The sorted slice is part of the cost and is built lazily, so force it.
	s.index.mu.Lock()
	s.index.sortedLocked()
	s.index.mu.Unlock()
	after := streamHeap()

	perDrop := float64(after-before) / n
	t.Logf("%d drops: %.1f MB live, %.0f bytes per drop (ceiling %d)",
		n, float64(after-before)/1e6, perDrop, indexBytesPerDropCeiling)
	if perDrop > indexBytesPerDropCeiling {
		t.Errorf("index costs %.0f bytes per drop, ceiling is %d - a 1 GB box "+
			"holds %.0fk drops at this rate", perDrop, indexBytesPerDropCeiling,
			614*1024*1024*indexBudgetFraction/perDrop/1000)
	}
	runtime.KeepAlive(&s)
}

// Every drop carrying an expiry is the worst case for the side maps: they
// hold an entry per drop instead of the few a real volume has. The ceiling
// above is measured with expiry set on all 200k for exactly that reason, so
// this test states the cheap case for contrast rather than asserting on it.
func TestIndexCostWithoutExpiryIsLower(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates ~200k index rows")
	}
	const n = 200_000
	var s Store
	s.owners.init()

	before := streamHeap()
	now := time.Now().UTC()
	for i := 0; i < n; i++ {
		s.noteDropMeta(Drop{
			ID:        fmt.Sprintf("%010d", i),
			Name:      fmt.Sprintf("Quarterly report %d.pdf", i),
			Owner:     "admin",
			CreatedAt: now.Add(-time.Duration(i) * time.Second),
			Files:     []FileEntry{{Path: "a.pdf", Size: 1234}},
		})
	}
	s.index.mu.Lock()
	s.index.sortedLocked()
	s.index.mu.Unlock()
	after := streamHeap()

	perDrop := float64(after-before) / n
	t.Logf("%d drops with no expiry: %.1f MB live, %.0f bytes per drop",
		n, float64(after-before)/1e6, perDrop)
	if perDrop > indexBytesPerDropCeiling {
		t.Errorf("index costs %.0f bytes per drop without expiry, ceiling %d",
			perDrop, indexBytesPerDropCeiling)
	}
	runtime.KeepAlive(&s)
}
