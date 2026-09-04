package store

import (
	"bytes"
	"errors"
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
func touchCache(s *Store, id string) *commitCache { return s.cacheFor(id) }

func writeTestShare(t *testing.T, s *Store, name string, files []FileEntry) Share {
	t.Helper()
	sh, err := s.CreateShare(CreateOptions{Name: name, Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	sh.Files = files
	unlock := s.lockShare(sh.ID)
	err = s.writeMeta(sh.ID, sh)
	unlock()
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
	s.cacheMu.Lock()
	s.commitCaches[a.ID].lastUsed = time.Now().Add(-time.Minute)
	s.cacheMu.Unlock()
	if touchCache(s, b.ID) == nil {
		t.Fatal("b should fit after evicting a")
	}
	s.cacheMu.Lock()
	_, aCached := s.commitCaches[a.ID]
	_, bCached := s.commitCaches[b.ID]
	count := s.cacheEntryCount
	s.cacheMu.Unlock()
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
	s.cacheMu.Lock()
	count := s.cacheEntryCount
	s.cacheMu.Unlock()
	if count != 0 {
		t.Fatalf("failed build leaked %d entries into the account", count)
	}
}

// The budget has to hold on every COMMIT, not only when a cache is admitted.
// A cache is built when the share is first touched - when a folder share has
// zero entries - and then grows one entry per commit, so a 765k-file share
// would hold 765k entries against a budget of a few hundred thousand: several
// times the ceiling, on exactly the huge-folder upload the cache exists for.
func TestACacheCannotGrowPastTheBudget(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.SetCommitCacheBudget(10)
	sh, err := s.CreateShare(CreateOptions{Name: "grower"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		if _, err := s.AddFile(sh.ID, fmt.Sprintf("f%02d.txt", i), strings.NewReader("x"), 1, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
	}
	s.cacheMu.Lock()
	count := s.cacheEntryCount
	s.cacheMu.Unlock()
	if count > 10 {
		t.Errorf("cacheEntryCount = %d after 40 commits, want <= the budget of 10", count)
	}
	// The share is still complete on disk: dropping a cache costs replay time,
	// never data.
	got, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 40 {
		t.Errorf("share holds %d files, want all 40", len(got.Files))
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
	s.cacheMu.Lock()
	s.commitCaches[sh.ID].lastUsed = time.Now().Add(-commitCacheIdle - time.Minute)
	s.cacheMu.Unlock()
	if n := s.SweepCommitCaches(); n != 1 {
		t.Fatalf("idle cache not swept: %d", n)
	}
	s.cacheMu.Lock()
	count := s.cacheEntryCount
	s.cacheMu.Unlock()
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
	s.cacheMu.Lock()
	s.refreshCacheLocked(sh.ID, sh.Files)
	_, cached := s.commitCaches[sh.ID]
	s.cacheMu.Unlock()
	if cached {
		t.Fatal("refresh created a cache")
	}
	if touchCache(s, sh.ID) == nil {
		t.Fatal("not cached")
	}
	newSet := []FileEntry{{Path: "only.txt", Size: 42, Slug: "slug-only"}}
	s.cacheMu.Lock()
	s.refreshCacheLocked(sh.ID, newSet)
	c := s.commitCaches[sh.ID]
	count := s.cacheEntryCount
	s.cacheMu.Unlock()
	if len(c.paths) != 1 || c.committedBytes != 42 || c.committedCount != 1 || count != 1 {
		t.Fatalf("refresh wrong: %+v, account %d", c, count)
	}
}

func TestSlugStableAcrossCacheDropAndRebuild(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, err := s.CreateShare(CreateOptions{Name: "slugs", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.AddFile(sh.ID, "a.txt", bytes.NewReader([]byte("v1")), 2, CommitMeta{})
	if err != nil {
		t.Fatal(err)
	}
	// Drop every cache, then re-upload: the slug must survive the rebuild.
	s.SetCommitCacheBudget(0)
	s.SetCommitCacheBudget(1 << 20)
	second, err := s.AddFile(sh.ID, "a.txt", bytes.NewReader([]byte("v2!!")), 4, CommitMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if second.Slug != first.Slug {
		t.Fatalf("slug changed across cache rebuild: %s -> %s", first.Slug, second.Slug)
	}
	got, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 1 || got.Files[0].Size != 4 || got.Files[0].Slug != first.Slug {
		t.Fatalf("share state wrong after rebuild: %+v", got.Files)
	}
}

func TestEditMidUploadKeepsTheCacheExact(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.Limits = func(owner string) (quota, maxShare int64) { return 250, 0 }
	sh, err := s.CreateShare(CreateOptions{Name: "edit", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile(sh.ID, "x.bin", bytes.NewReader(make([]byte, 100)), 100, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	// An edit rewrites the log via writeMeta; the warm cache must follow.
	if _, err := s.UpdateShare(sh.ID, UpdateOptions{SetPassword: true, PasswordHash: "h"}); err != nil {
		t.Fatal(err)
	}
	// Replace x.bin at 200 B: allowed (200 <= 250) only if the replace
	// credits the old 100 B correctly.
	if _, err := s.AddFile(sh.ID, "x.bin", bytes.NewReader(make([]byte, 200)), 200, CommitMeta{}); err != nil {
		t.Fatalf("replace within quota refused: %v", err)
	}
	// 200 + 100 > 250: must refuse.
	if _, err := s.AddFile(sh.ID, "y.bin", bytes.NewReader(make([]byte, 100)), 100, CommitMeta{}); !errors.Is(err, ErrQuota) {
		t.Fatalf("over-quota commit not refused: %v", err)
	}
	used, _ := s.OwnerUsage("alice")
	if used != 200 {
		t.Fatalf("owner usage %d, want 200", used)
	}
	got, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if count, size := got.Totals(); count != 1 || size != 200 {
		t.Fatalf("share totals (%d, %d), want (1, 200)", count, size)
	}
}

func TestManifestEntryCommitsThroughTheCache(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, err := s.CreateShare(CreateOptions{Name: "manifest", Owner: "alice",
		Files: []PendingFile{{Path: "one.txt", Size: 3}, {Path: "two.txt", Size: 3}}})
	if err != nil {
		t.Fatal(err)
	}
	preminted := sh.Files[0].Slug
	entry, err := s.AddFile(sh.ID, "one.txt", bytes.NewReader([]byte("abc")), 3, CommitMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if entry.Slug != preminted {
		t.Fatalf("pre-minted slug lost: %s -> %s", preminted, entry.Slug)
	}
	got, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Totals() sums declared sizes, pending included: 3 committed + 3 declared.
	if count, size := got.Totals(); count != 2 || size != 6 {
		t.Fatalf("totals (%d, %d), want (2 files, 6 declared bytes)", count, size)
	}
	if !got.AnyPending() {
		t.Fatal("two.txt should still be pending")
	}
	// Owner usage counts COMMITTED bytes only.
	if used, _ := s.OwnerUsage("alice"); used != 3 {
		t.Fatalf("owner usage %d, want 3", used)
	}
}

func TestUncachedCommitsMatchCachedOnes(t *testing.T) {
	run := func(budget int) []FileEntry {
		s, err := New(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		s.SetCommitCacheBudget(budget)
		sh, err := s.CreateShare(CreateOptions{Name: "seq", Owner: "alice"})
		if err != nil {
			t.Fatal(err)
		}
		mustAdd := func(rel, content string) FileEntry {
			e, err := s.AddFile(sh.ID, rel, bytes.NewReader([]byte(content)), int64(len(content)), CommitMeta{})
			if err != nil {
				t.Fatalf("%s: %v", rel, err)
			}
			return e
		}
		a1 := mustAdd("a.txt", "one")
		mustAdd("b.txt", "two2")
		a2 := mustAdd("a.txt", "three")
		if a2.Slug != a1.Slug {
			t.Fatalf("budget %d: slug not stable (%s -> %s)", budget, a1.Slug, a2.Slug)
		}
		got, err := s.Get(sh.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got.Files
	}
	cached, uncached := run(1<<20), run(0)
	if len(cached) != len(uncached) {
		t.Fatalf("entry counts differ: %d cached vs %d uncached", len(cached), len(uncached))
	}
	for i := range cached {
		c, u := cached[i], uncached[i]
		if c.Path != u.Path || c.Size != u.Size || c.Pending != u.Pending {
			t.Errorf("entry %d differs: cached %+v vs uncached %+v", i, c, u)
		}
	}
}

func TestGetMetaAppliesDueChanges(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, err := s.CreateShare(CreateOptions{Name: "due", Owner: "alice", PasswordHash: "h"})
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Minute)
	if _, err := s.SchedulePending(sh.ID, PendingAction{Kind: PendingPassword, ApplyAt: past, Clear: true}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetMeta(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.PasswordHash != "" || len(got.Pending) != 0 {
		t.Fatalf("due removal not applied: hash %q, pending %d", got.PasswordHash, len(got.Pending))
	}
	if got.Files != nil {
		t.Fatalf("GetMeta must not carry files, got %d", len(got.Files))
	}
	// And it persisted: a plain read agrees.
	full, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if full.PasswordHash != "" {
		t.Fatal("due removal not persisted")
	}
}

func TestAdmissionTotalsAgreeCachedAndUncached(t *testing.T) {
	build := func(budget int) (*Store, Share) {
		s, err := New(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		s.SetCommitCacheBudget(budget)
		sh, err := s.CreateShare(CreateOptions{Name: "adm", Owner: "alice",
			Files: []PendingFile{{Path: "pend.txt", Size: 9}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddFile(sh.ID, "a.txt", bytes.NewReader([]byte("aaa")), 3, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddFile(sh.ID, "b.txt", bytes.NewReader([]byte("bbbb")), 4, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
		return s, sh
	}
	for _, budget := range []int{1 << 20, 0} {
		s, sh := build(budget)
		cases := []struct {
			rel               string
			committed, credit int64
		}{
			{"a.txt", 4, 3},    // replacing a: b stays, a credited
			{"new.txt", 7, 0},  // new path: both stay
			{"pend.txt", 7, 0}, // pending: no credit, not in committed
		}
		for _, tc := range cases {
			committed, credit, err := s.admissionTotals(sh.ID, tc.rel)
			if err != nil {
				t.Fatal(err)
			}
			if committed != tc.committed || credit != tc.credit {
				t.Errorf("budget %d, %s: got (%d, %d), want (%d, %d)",
					budget, tc.rel, committed, credit, tc.committed, tc.credit)
			}
		}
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
	before := streamHeap()
	c := touchCache(s, id)
	if c == nil {
		t.Fatal("not cached")
	}
	perEntry := float64(int64(streamHeap())-int64(before)) / n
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
