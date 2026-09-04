package store

// Committing the Nth file must cost the same as the 1st: the commit path
// reads share-level meta plus the per-share commit cache, never a full
// replay of entries.jsonl. This pins the Nth commit's allocations flat
// across share sizes, the way entriescost_test.go pins the capped read.

import (
	"bytes"
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

// nthCommitAlloc reports the allocations of ONE AddFile into a share that
// already holds n committed files (log written in one shot; two warm-up
// commits so the cache build and pool fills are paid before measuring).
// GC is disabled during the measurement: a GC between the warm-up and the
// measured commit would empty the sync.Pools and charge a fresh 1 MB copy
// buffer to whichever commit runs next.
func nthCommitAlloc(t *testing.T, n int) uint64 {
	t.Helper()
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, err := s.CreateShare(CreateOptions{Name: fmt.Sprintf("big%d", n), Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	files := make([]FileEntry, n)
	for i := range files {
		files[i] = FileEntry{
			Path: fmt.Sprintf("dir%02d/file%06d.bin", i%50, i), Size: int64(i%9000) + 100,
			Slug: NewUUID(), SHA256: strings.Repeat("ab", 32),
			Mime: "application/octet-stream", CommittedAt: &now,
		}
	}
	sh.Files = files
	unlock := s.lockShare(sh.ID)
	err = s.writeMeta(sh.ID, sh)
	unlock()
	if err != nil {
		t.Fatal(err)
	}
	files, sh.Files = nil, nil
	runtime.GC()
	old := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(old)
	for i, name := range []string{"warm/first.bin", "warm/second.bin"} {
		if _, err := s.AddFile(sh.ID, name, bytes.NewReader([]byte(fmt.Sprintf("warm-%d-%04d", i, n%1000))), 11, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
	}
	// The CHEAPEST of several commits, not one sample. AddFile takes its copy
	// buffer from a sync.Pool, whose per-P caches a Get can miss when the
	// runtime moves this goroutine between processors; that miss charges a
	// fresh 1 MiB buffer to whichever commit it lands on and says nothing
	// about the commit path. A cost that genuinely scaled with share size
	// would inflate EVERY sample, so the minimum keeps the signal while
	// dropping the scheduling noise.
	best := ^uint64(0)
	for i := range 3 {
		a0 := totalAlloc()
		name := fmt.Sprintf("meas/%d.bin", i)
		if _, err := s.AddFile(sh.ID, name, bytes.NewReader([]byte(fmt.Sprintf("meas-%d-%04d", i, n%1000))), 11, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
		if got := totalAlloc() - a0; got < best {
			best = got
		}
	}
	return best
}

func TestCommitCostStaysFlat(t *testing.T) {
	if testing.Short() {
		t.Skip("builds 1k/10k/50k-file shares")
	}
	if raceDetector {
		t.Skip("allocation budget: the race detector adds its own, see raceDetector")
	}
	small := nthCommitAlloc(t, 1_000)
	mid := nthCommitAlloc(t, 10_000)
	big := nthCommitAlloc(t, 50_000)
	t.Logf("Nth-commit allocations: 1k=%d B, 10k=%d B, 50k=%d B", small, mid, big)
	// ~constant: generous margins, because the honest signal is enormous -
	// the replay path allocates ~733 B per share file per commit, so at 50k
	// it lands thousands of times over both ceilings.
	if big > small*3 {
		t.Errorf("Nth commit at 50k files allocates %d B vs %d B at 1k - commit cost scales with share size", big, small)
	}
	if big > 4<<20 {
		t.Errorf("Nth commit allocates %d B, ceiling 4 MiB", big)
	}
}
