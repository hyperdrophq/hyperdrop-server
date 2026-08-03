package store

// The per-share commit cache: the in-memory state a file commit needs -
// the existing entry for ONE path (slug stability, replace detection) and
// the share's committed aggregates - so committing the Nth file costs the
// same as the 1st instead of replaying the whole entries log per commit
// (measured collapsing to ~1.3 files/s by 13.7k files on the live box).
//
// Guarded by s.mu, the lock that already serializes every commit and every
// meta read-modify-write. Built by ONE replay on first touch, maintained at
// the same choke points as the owner index (recordFile, writeMeta, Delete),
// dropped on any doubt: the log stays the only truth. Serves the WRITE path
// only - nothing user-visible is ever answered from it.

import "time"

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
