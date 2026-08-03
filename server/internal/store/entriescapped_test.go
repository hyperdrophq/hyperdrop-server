package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// metaOnDisk decodes a share's meta.json as raw bytes, so tests assert what
// is PERSISTED rather than what a read path computed.
func metaOnDisk(t *testing.T, s *Store, id string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(s.shareDir(id), "meta.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A fresh share's log is written from the live set, so its meta records the
// compact invariant from birth.
func TestFreshShareMetaSaysCompact(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, err := s.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(metaOnDisk(t, s, sh.ID), `"entriesCompact": true`) {
		t.Fatal("fresh share's meta.json does not record entriesCompact: true")
	}
}

// Any share-level write compacts the log, so it also restores the flag,
// whatever the in-memory record claimed.
func TestWriteMetaForcesCompactTrue(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, err := s.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	sh.EntriesCompact = false
	if err := s.writeMeta(sh.ID, sh); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(metaOnDisk(t, s, sh.ID), `"entriesCompact": true`) {
		t.Fatal("writeMeta did not force entriesCompact back to true")
	}
}
