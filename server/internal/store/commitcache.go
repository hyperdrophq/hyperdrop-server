package store

// The per-share commit cache: the in-memory state a file commit needs -
// the existing entry for ONE path (slug stability, replace detection) and
// the share's committed aggregates - so committing the Nth file costs the
// same as the 1st instead of replaying the whole entries log per commit
// (measured collapsing to ~1.3 files/s by 13.7k files on the live box).
//
// Guarded by cacheMu, which is held for map work only: the commit path's
// fsync runs under the per-share lock instead, which is what lets two shares
// commit at once. Formerly guarded by the global lock that serialized every
// commit and every
// meta read-modify-write. Built by ONE replay on first touch, maintained at
// the same choke points as the owner index (recordFile, writeMeta, Delete),
// dropped on any doubt: the log stays the only truth. Serves the WRITE path
// only - nothing user-visible is ever answered from it.

import (
	"errors"
	"io/fs"
	"time"
)

const (
	// cacheBytesPerEntry is the budgeted live-heap cost of one cached entry
	// (map slot + path key + slug). Measured ~150 B typical; the budget
	// arithmetic uses this conservative ceiling, and
	// TestCommitCacheCostStaysUnderBudget pins the measurement under it.
	cacheBytesPerEntry = 256
	// commitCacheBudgetFraction is the share of the process memory limit all
	// commit caches together may hold: ~61 MB (~240k entries) on the
	// smallest real box (614 MiB GOMEMLIMIT).
	commitCacheBudgetFraction = 0.10
	// commitCacheDefaultEntries is the budget when no memory limit is
	// knowable (dev machines).
	commitCacheDefaultEntries = 1 << 20
	// commitCacheIdle matches the reservation idle window: an upload that
	// has gone this long without touching its cache is over or dead.
	commitCacheIdle = 15 * time.Minute
)

// commitCacheBudget computes the max total cached entries for this process.
func commitCacheBudget() int {
	lim := MemoryLimit()
	if lim <= 0 {
		return commitCacheDefaultEntries
	}
	n := int(float64(lim) * commitCacheBudgetFraction / cacheBytesPerEntry)
	if n < 1 {
		n = 1
	}
	return n
}

// cacheEntry is the commit-relevant view of one live file entry.
type cacheEntry struct {
	slug    string
	size    int64
	pending bool
}

// commitCache is one share's live entry set plus committed aggregates.
type commitCache struct {
	paths          map[string]cacheEntry
	committedBytes int64 // non-pending bytes
	committedCount int32 // non-pending entries
	lastUsed       time.Time
}

// fill replaces the cache's content from a full live entry set, rebuilding
// the paths map and the committed aggregates together so they cannot drift.
func (c *commitCache) fill(files []FileEntry) {
	c.paths = make(map[string]cacheEntry, len(files))
	c.committedBytes, c.committedCount = 0, 0
	for _, f := range files {
		c.paths[f.Path] = cacheEntry{slug: f.Slug, size: f.Size, pending: f.Pending}
		if !f.Pending {
			c.committedBytes += f.Size
			c.committedCount++
		}
	}
}

// commitTotals is what recordFile needs to know before committing one path:
// the entry it supersedes and the pre-commit aggregates.
type commitTotals struct {
	old       cacheEntry // zero when !existed
	existed   bool
	bytes     int64 // committed bytes before this commit
	committed int32 // committed entries before this commit
	files     int32 // live paths before this commit, pending included
}

// totalsFromFiles computes commitTotals from a replayed entry set - the
// uncached fallback. Must agree exactly with commitCache.totals.
func totalsFromFiles(files []FileEntry, relPath string) commitTotals {
	t := commitTotals{files: int32(len(files))}
	for _, f := range files {
		if f.Path == relPath {
			t.old = cacheEntry{slug: f.Slug, size: f.Size, pending: f.Pending}
			t.existed = true
		}
		if !f.Pending {
			t.bytes += f.Size
			t.committed++
		}
	}
	return t
}

// totals is the cached counterpart of totalsFromFiles.
func (c *commitCache) totals(relPath string) commitTotals {
	old, ok := c.paths[relPath]
	return commitTotals{old: old, existed: ok, bytes: c.committedBytes,
		committed: c.committedCount, files: int32(len(c.paths))}
}

// after applies one committed entry of the given size to the totals,
// returning the post-commit aggregates (what the quota recheck and the
// index row consume).
func (t commitTotals) after(size int64) (bytes int64, committed, files int32) {
	bytes, committed, files = t.bytes+size, t.committed+1, t.files
	if !t.existed {
		files++
	} else if !t.old.pending {
		bytes -= t.old.size
		committed--
	}
	return bytes, committed, files
}

// cacheFor returns the share's commit cache, building it with ONE replay of
// the entries log on first touch. nil means the share is not cached (budget
// 0 - including the zero-value Store - or the share alone exceeds it):
// callers fall back to the replay they always paid.
//
// Takes cacheMu itself, and the one replay it may need happens OUTSIDE it: a
// log replay is I/O, and no I/O runs under the cross-share lock.
func (s *Store) cacheFor(id string) *commitCache {
	s.cacheMu.Lock()
	if s.cacheBudget <= 0 {
		s.cacheMu.Unlock()
		return nil
	}
	if c, ok := s.commitCaches[id]; ok {
		c.lastUsed = time.Now()
		s.cacheMu.Unlock()
		return c
	}
	s.cacheMu.Unlock()

	files, err := s.readEntries(id)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil // unreadable log: the fallback replay will say why
	}
	return s.installCache(id, files)
}

// installCache admits a cache built from an already-read entry set. Another
// caller may have installed one while this replay ran, in which case theirs
// wins: two replays of the same log produce the same content, so the only
// thing that matters is that the count is not added twice.
func (s *Store) installCache(id string, files []FileEntry) *commitCache {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if s.cacheBudget <= 0 {
		return nil
	}
	if c, ok := s.commitCaches[id]; ok {
		c.lastUsed = time.Now()
		return c
	}
	c := &commitCache{lastUsed: time.Now()}
	c.fill(files)
	if !s.makeRoomLocked(len(c.paths)) {
		return nil
	}
	if s.commitCaches == nil {
		s.commitCaches = map[string]*commitCache{}
	}
	s.commitCaches[id] = c
	s.cacheEntryCount += len(c.paths)
	return c
}

// makeRoomLocked evicts the idlest caches until n more entries fit the
// budget; false when n alone can never fit. Caller must hold cacheMu.
func (s *Store) makeRoomLocked(n int) bool {
	if n > s.cacheBudget {
		return false
	}
	for s.cacheEntryCount+n > s.cacheBudget && len(s.commitCaches) > 0 {
		oldest, at := "", time.Time{}
		for id, c := range s.commitCaches {
			if oldest == "" || c.lastUsed.Before(at) {
				oldest, at = id, c.lastUsed
			}
		}
		s.dropCacheLocked(oldest)
	}
	return s.cacheEntryCount+n <= s.cacheBudget
}

// dropCacheLocked removes one share's cache. Caller must hold cacheMu.
func (s *Store) dropCacheLocked(id string) {
	if c, ok := s.commitCaches[id]; ok {
		s.cacheEntryCount -= len(c.paths)
		delete(s.commitCaches, id)
	}
}

// refreshCacheLocked replaces an EXISTING cache's content from the full
// live set writeMeta just rewrote the log from. Never creates a cache.
// Caller must hold cacheMu.
func (s *Store) refreshCacheLocked(id string, files []FileEntry) {
	c, ok := s.commitCaches[id]
	if !ok {
		return
	}
	s.cacheEntryCount -= len(c.paths)
	c.paths = make(map[string]cacheEntry, len(files))
	c.committedBytes, c.committedCount = 0, 0
	for _, f := range files {
		c.paths[f.Path] = cacheEntry{slug: f.Slug, size: f.Size, pending: f.Pending}
		if !f.Pending {
			c.committedBytes += f.Size
			c.committedCount++
		}
	}
	s.cacheEntryCount += len(c.paths)
	c.lastUsed = time.Now()
	// The refresh may have grown the share past the budget; the just-touched
	// cache is the newest, so the eviction loop takes others first.
	s.makeRoomLocked(0)
}

// SweepCommitCaches drops caches idle past commitCacheIdle, returning how
// many went. Housekeeping calls it so a finished upload's cache does not
// pin memory until the next upload.
func (s *Store) SweepCommitCaches() int {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	n := 0
	for id, c := range s.commitCaches {
		if time.Since(c.lastUsed) > commitCacheIdle {
			s.dropCacheLocked(id)
			n++
		}
	}
	return n
}

// SetCommitCacheBudget overrides the computed budget: total cached entries
// across all shares, 0 = caching disabled (NOT unbounded - refusing to
// cache is always safe, which is also why the zero-value Store never
// caches). Tests use it; nothing on the request path does.
func (s *Store) SetCommitCacheBudget(n int) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	s.cacheBudget = n
	s.makeRoomLocked(0)
}

// dropCache is dropCacheLocked for a caller that does not already hold
// cacheMu.
func (s *Store) dropCache(id string) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	s.dropCacheLocked(id)
}

// refreshCache is refreshCacheLocked for a caller that does not already hold
// cacheMu.
func (s *Store) refreshCache(id string, files []FileEntry) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	s.refreshCacheLocked(id, files)
}

// cacheTotals reads one path's totals from the share's cache, or nil when the
// share is not cached and the caller must replay the log instead.
//
// Returns a VALUE rather than the cache: recordFile fsyncs between reading the
// totals and recording the result, and a sweep may drop the cache in between,
// so nothing may hold the pointer across that.
func (s *Store) cacheTotals(id, relPath string) *commitTotals {
	c := s.cacheFor(id)
	if c == nil {
		return nil
	}
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	t := c.totals(relPath)
	return &t
}

// noteCachedCommit records a committed file in the share's cache, if it still
// has one. A cache dropped while the commit was fsyncing is not an error: the
// next commit replays the log, which is the documented fallback.
func (s *Store) noteCachedCommit(id, relPath string, e cacheEntry,
	bytes int64, committed int32, isNew bool) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	c, ok := s.commitCaches[id]
	if !ok {
		return
	}
	if isNew {
		s.cacheEntryCount++
	}
	c.paths[relPath] = e
	c.committedBytes, c.committedCount = bytes, committed
	c.lastUsed = time.Now()
	// The budget is a ceiling on the process, not a one-time admission test:
	// a cache admitted when its share was empty grows an entry per commit, and
	// a 765k-file share would sail past it. This share was just touched, so it
	// is the newest and the eviction takes other shares first; if it alone no
	// longer fits, it drops itself and the next commit pays the replay, which
	// is the documented trade.
	s.makeRoomLocked(0)
}
