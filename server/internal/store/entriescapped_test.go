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

// Committing only NEW paths never touches meta.json: the log stays compact
// and the commit path stays one append.
func TestAppendOnlyCommitsKeepCompact(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := s.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	for _, rel := range []string{"a.txt", "b.txt", "c.txt"} {
		if _, err := s.AddFile(sh.ID, rel, strings.NewReader("x"), 1); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(metaOnDisk(t, s, sh.ID), `"entriesCompact": true`) {
		t.Fatal("append-only commits lost the compact flag")
	}
}

// A commit that supersedes an existing path breaks the prefix property, and
// the meta on disk must say so.
func TestSupersedingCommitMarksDirty(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := s.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("v1"), 2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("v2"), 2); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(metaOnDisk(t, s, sh.ID), `"entriesCompact": true`) {
		t.Fatal("superseding commit left the compact flag set")
	}
}

// Committing a manifest entry is a put on an existing path (the pending
// record), so it dirties the log like any replace.
func TestManifestCommitMarksDirty(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, err := s.CreateShare(CreateOptions{Name: "x", Owner: "alice",
		Files: []PendingFile{{Path: "a.txt", Size: 1}, {Path: "b.txt", Size: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("x"), 1); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(metaOnDisk(t, s, sh.ID), `"entriesCompact": true`) {
		t.Fatal("manifest commit left the compact flag set")
	}
}

// The flag flip is persisted BEFORE the superseding record is appended: if
// the meta write fails, the append must not happen. The order is the safety
// argument. A crash between the two leaves a false flag over a compact log
// (slow, correct), never a true flag over a dirty one (serves stale data).
func TestDirtyFlagWriteFailureAbortsTheCommit(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := s.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("v1"), 2); err != nil {
		t.Fatal(err)
	}
	logBefore, err := os.ReadFile(s.entriesPath(sh.ID))
	if err != nil {
		t.Fatal(err)
	}
	// Make the meta-only write fail while meta READS still work: writeFileSync
	// stages at meta.json.tmp, and opening that path fails if it is a directory.
	tmp := filepath.Join(s.shareDir(sh.ID), "meta.json.tmp")
	if err := os.Mkdir(tmp, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("v2"), 2); err == nil {
		t.Fatal("superseding commit succeeded although the flag could not be persisted")
	}
	logAfter, err := os.ReadFile(s.entriesPath(sh.ID))
	if err != nil {
		t.Fatal(err)
	}
	if string(logAfter) != string(logBefore) {
		t.Fatal("the superseding record was appended before the flag write, wrong order")
	}
	if !strings.Contains(metaOnDisk(t, s, sh.ID), `"entriesCompact": true`) {
		t.Fatal("flag changed although the write failed")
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
