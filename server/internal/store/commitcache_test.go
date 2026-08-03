package store

import (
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
