package store

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

func sampleFiles() []FileEntry {
	return []FileEntry{
		{Path: "a.txt", Size: 100, Slug: "slug-a"},
		{Path: "b.txt", Size: 200, Slug: "slug-b"},
		{Path: "c.txt", Size: 50, Slug: "slug-c", Pending: true},
	}
}

func cacheFromFiles(files []FileEntry) *commitCache {
	c := &commitCache{paths: make(map[string]cacheEntry, len(files)), lastUsed: time.Now()}
	for _, f := range files {
		c.paths[f.Path] = cacheEntry{slug: f.Slug, size: f.Size, pending: f.Pending}
		if !f.Pending {
			c.committedBytes += f.Size
			c.committedCount++
		}
	}
	return c
}

func TestCommitTotalsAgreeAcrossSources(t *testing.T) {
	files := sampleFiles()
	c := cacheFromFiles(files)
	for _, rel := range []string{"a.txt", "b.txt", "c.txt", "new.txt"} {
		fromFiles := totalsFromFiles(files, rel)
		fromCache := c.totals(rel)
		if fromFiles != fromCache {
			t.Errorf("%s: totalsFromFiles %+v != cache totals %+v", rel, fromFiles, fromCache)
		}
	}
	base := totalsFromFiles(files, "a.txt")
	if base.bytes != 300 || base.committed != 2 || base.files != 3 {
		t.Fatalf("pre-commit aggregates wrong: %+v", base)
	}
	if !base.existed || base.old.slug != "slug-a" || base.old.size != 100 || base.old.pending {
		t.Fatalf("existing entry wrong: %+v", base.old)
	}
}

// touchCache builds (or returns) a share's cache the way the commit path
// does, under the lock the way the commit path holds it.
func touchCache(s *Store, id string) *commitCache {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cacheFor(id)
}

func writeTestShare(t *testing.T, s *Store, name string, files []FileEntry) Share {
	t.Helper()
	sh, err := s.CreateShare(CreateOptions{Name: name, Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	sh.Files = files
	s.mu.Lock()
	err = s.writeMeta(sh.ID, sh)
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	return sh
}

func TestCacheBuildsFromTheLog(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh := writeTestShare(t, s, "cached", sampleFiles())
	c := touchCache(s, sh.ID)
	if c == nil {
		t.Fatal("share not cached")
	}
	if c.committedBytes != 300 || c.committedCount != 2 || len(c.paths) != 3 {
		t.Fatalf("cache aggregates wrong: bytes %d, committed %d, paths %d",
			c.committedBytes, c.committedCount, len(c.paths))
	}
	if e := c.paths["c.txt"]; !e.pending || e.slug != "slug-c" {
		t.Fatalf("pending entry wrong: %+v", e)
	}
	// A share whose creation never wrote a log is empty, not an error.
	empty, err := s.CreateShare(CreateOptions{Name: "empty", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if c := touchCache(s, empty.ID); c == nil || len(c.paths) != 0 {
		t.Fatalf("fresh share should cache as empty, got %+v", c)
	}
}

func TestCacheBudgetEvictsTheIdlest(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.SetCommitCacheBudget(4)
	a := writeTestShare(t, s, "a", sampleFiles())
	b := writeTestShare(t, s, "b", sampleFiles())
	if touchCache(s, a.ID) == nil {
		t.Fatal("a should fit")
	}
	s.mu.Lock()
	s.commitCaches[a.ID].lastUsed = time.Now().Add(-time.Minute)
	s.mu.Unlock()
	if touchCache(s, b.ID) == nil {
		t.Fatal("b should fit after evicting a")
	}
	s.mu.Lock()
	_, aCached := s.commitCaches[a.ID]
	_, bCached := s.commitCaches[b.ID]
	count := s.cacheEntryCount
	s.mu.Unlock()
	if aCached || !bCached || count != 3 {
		t.Fatalf("eviction wrong: a cached %v, b cached %v, count %d", aCached, bCached, count)
	}
}

func TestShareBiggerThanTheBudgetIsNotCached(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.SetCommitCacheBudget(2)
	sh := writeTestShare(t, s, "big", sampleFiles()) // 3 entries > budget 2
	if c := touchCache(s, sh.ID); c != nil {
		t.Fatalf("3-entry share must not cache under a 2-entry budget, got %+v", c)
	}
	s.mu.Lock()
	count := s.cacheEntryCount
	s.mu.Unlock()
	if count != 0 {
		t.Fatalf("failed build leaked %d entries into the account", count)
	}
}

func TestBudgetZeroDisablesCaching(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.SetCommitCacheBudget(0)
	sh := writeTestShare(t, s, "z", sampleFiles())
	if c := touchCache(s, sh.ID); c != nil {
		t.Fatal("budget 0 must disable caching")
	}
}

func TestIdleSweepDropsCaches(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh := writeTestShare(t, s, "idle", sampleFiles())
	if touchCache(s, sh.ID) == nil {
		t.Fatal("not cached")
	}
	if n := s.SweepCommitCaches(); n != 0 {
		t.Fatalf("fresh cache swept: %d", n)
	}
	s.mu.Lock()
	s.commitCaches[sh.ID].lastUsed = time.Now().Add(-commitCacheIdle - time.Minute)
	s.mu.Unlock()
	if n := s.SweepCommitCaches(); n != 1 {
		t.Fatalf("idle cache not swept: %d", n)
	}
	s.mu.Lock()
	count := s.cacheEntryCount
	s.mu.Unlock()
	if count != 0 {
		t.Fatalf("sweep left %d entries accounted", count)
	}
	if touchCache(s, sh.ID) == nil {
		t.Fatal("swept share must rebuild on next touch")
	}
}

func TestRefreshReplacesAnExistingCacheOnly(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh := writeTestShare(t, s, "r", sampleFiles())
	// No cache yet: refresh must not create one.
	s.mu.Lock()
	s.refreshCacheLocked(sh.ID, sh.Files)
	_, cached := s.commitCaches[sh.ID]
	s.mu.Unlock()
	if cached {
		t.Fatal("refresh created a cache")
	}
	if touchCache(s, sh.ID) == nil {
		t.Fatal("not cached")
	}
	newSet := []FileEntry{{Path: "only.txt", Size: 42, Slug: "slug-only"}}
	s.mu.Lock()
	s.refreshCacheLocked(sh.ID, newSet)
	c := s.commitCaches[sh.ID]
	count := s.cacheEntryCount
	s.mu.Unlock()
	if len(c.paths) != 1 || c.committedBytes != 42 || c.committedCount != 1 || count != 1 {
		t.Fatalf("refresh wrong: %+v, account %d", c, count)
	}
}

func TestCommitCacheCostStaysUnderBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a 50k-file share")
	}
	const n = 50_000
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	files := make([]FileEntry, n)
	for i := range files {
		files[i] = FileEntry{
			Path: fmt.Sprintf("dir%02d/file%06d.bin", i%50, i), Size: int64(i) + 1,
			Slug: NewUUID(), SHA256: strings.Repeat("ab", 32),
			Mime: "application/octet-stream", CommittedAt: &now,
		}
	}
	sh := writeTestShare(t, s, "big", files)
	// Only the id may stay live across the measurement: the 50k-entry slice
	// (12+ MB, in `files` AND sh.Files) dying between the two samples would
	// otherwise swamp the cache's own footprint and read as negative.
	id := sh.ID
	files, sh = nil, Share{}
	before := liveHeap()
	c := touchCache(s, id)
	if c == nil {
		t.Fatal("not cached")
	}
	perEntry := float64(int64(liveHeap())-int64(before)) / n
	t.Logf("%d entries: %.0f B live per cached entry", n, perEntry)
	if perEntry > cacheBytesPerEntry {
		t.Errorf("cached entry costs %.0f B live, budgeted %d", perEntry, cacheBytesPerEntry)
	}
	runtime.KeepAlive(c)
}

func TestCommitTotalsAfter(t *testing.T) {
	files := sampleFiles()
	cases := []struct {
		rel       string
		size      int64
		bytes     int64
		committed int32
		count     int32
	}{
		{"new.txt", 40, 340, 3, 4}, // brand new path
		{"a.txt", 150, 350, 2, 3},  // replace a committed file
		{"c.txt", 60, 360, 3, 3},   // a pending manifest entry commits
	}
	for _, tc := range cases {
		gotBytes, gotCommitted, gotFiles := totalsFromFiles(files, tc.rel).after(tc.size)
		if gotBytes != tc.bytes || gotCommitted != tc.committed || gotFiles != tc.count {
			t.Errorf("%s size %d: got (%d, %d, %d), want (%d, %d, %d)",
				tc.rel, tc.size, gotBytes, gotCommitted, gotFiles, tc.bytes, tc.committed, tc.count)
		}
	}
}
