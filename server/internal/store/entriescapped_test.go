package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeLog replaces a share's entries.jsonl with exactly these lines.
func writeLog(t *testing.T, s *Store, id string, lines ...string) {
	t.Helper()
	if err := os.WriteFile(s.entriesPath(id), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCappedStreamReturnsPrefixAndWholeShareTotals(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := s.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	writeLog(t, s, sh.ID,
		`{"op":"put","path":"a.txt","size":1,"slug":"s-a"}`,
		`{"op":"put","path":"b.txt","size":2,"slug":"s-b"}`,
		`{"op":"put","path":"c.txt","size":4,"slug":"s-c"}`,
		`{"op":"put","path":"d.txt","size":8,"slug":"s-d"}`,
	)
	ce, ok, err := s.readEntriesCapped(sh.ID, 2)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v, want a trusted stream", ok, err)
	}
	if len(ce.files) != 2 || ce.files[0].Path != "a.txt" || ce.files[1].Path != "b.txt" {
		t.Fatalf("window = %+v, want the first two records", ce.files)
	}
	if ce.count != 4 || ce.bytes != 15 || !ce.truncated {
		t.Fatalf("count/bytes/truncated = %d/%d/%v, want 4/15/true", ce.count, ce.bytes, ce.truncated)
	}
}

func TestCappedStreamCapAtOrPastEndIsNotTruncated(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := s.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	writeLog(t, s, sh.ID,
		`{"op":"put","path":"a.txt","size":1,"slug":"s-a"}`,
		`{"op":"put","path":"b.txt","size":2,"slug":"s-b"}`,
	)
	for _, limit := range []int{2, 3} {
		ce, ok, err := s.readEntriesCapped(sh.ID, limit)
		if err != nil || !ok {
			t.Fatalf("cap %d: ok=%v err=%v", limit, ok, err)
		}
		if len(ce.files) != 2 || ce.truncated {
			t.Fatalf("cap %d: %d files truncated=%v, want 2/false", limit, len(ce.files), ce.truncated)
		}
	}
}

// A del under a true flag means the flag lies (live code never writes one):
// the stream must hand the read back to the full replay.
func TestCappedStreamBailsOnDel(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := s.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	writeLog(t, s, sh.ID,
		`{"op":"put","path":"a.txt","size":1,"slug":"s-a"}`,
		`{"op":"put","path":"b.txt","size":2,"slug":"s-b"}`,
		`{"op":"del","path":"a.txt"}`,
	)
	if _, ok, err := s.readEntriesCapped(sh.ID, 1); ok || err != nil {
		t.Fatalf("ok=%v err=%v, want a bail on the del", ok, err)
	}
}

// A record whose path was already seen in the window, wherever it sits in
// the log, would make the prefix differ from the replay: bail.
func TestCappedStreamBailsOnWindowCollision(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := s.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	// Collision INSIDE the window.
	writeLog(t, s, sh.ID,
		`{"op":"put","path":"a.txt","size":1,"slug":"s-a"}`,
		`{"op":"put","path":"a.txt","size":9,"slug":"s-a"}`,
	)
	if _, ok, err := s.readEntriesCapped(sh.ID, 5); ok || err != nil {
		t.Fatalf("in-window dup: ok=%v err=%v, want bail", ok, err)
	}
	// Collision from the TAIL onto a windowed path.
	writeLog(t, s, sh.ID,
		`{"op":"put","path":"a.txt","size":1,"slug":"s-a"}`,
		`{"op":"put","path":"b.txt","size":2,"slug":"s-b"}`,
		`{"op":"put","path":"a.txt","size":9,"slug":"s-a"}`,
	)
	if _, ok, err := s.readEntriesCapped(sh.ID, 1); ok || err != nil {
		t.Fatalf("tail-on-window dup: ok=%v err=%v, want bail", ok, err)
	}
}

// The stream stops at a torn trailing line exactly like the replay, in both
// the window and the tail.
func TestCappedStreamStopsAtTornLine(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := s.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	writeLog(t, s, sh.ID,
		`{"op":"put","path":"a.txt","size":1,"slug":"s-a"}`,
		`{"op":"put","path":"b.txt","size":2,"slug":"s-b"}`,
		`{"op":"put","path":"c.txt","siz`,
	)
	ce, ok, err := s.readEntriesCapped(sh.ID, 1)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if ce.count != 2 || ce.bytes != 3 {
		t.Fatalf("count/bytes = %d/%d, want the 2 intact records", ce.count, ce.bytes)
	}
}

// Invalid paths are skipped, not counted. The same rule the replay applies.
func TestCappedStreamSkipsInvalidPaths(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := s.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	writeLog(t, s, sh.ID,
		`{"op":"put","path":"../evil","size":1,"slug":"s-e"}`,
		`{"op":"put","path":"a.txt","size":2,"slug":"s-a"}`,
	)
	ce, ok, err := s.readEntriesCapped(sh.ID, 5)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if ce.count != 1 || len(ce.files) != 1 || ce.files[0].Path != "a.txt" {
		t.Fatalf("got %+v count %d, want only a.txt", ce.files, ce.count)
	}
}

func TestCappedStreamMissingLogIsErrNotExist(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := s.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	if err := os.Remove(s.entriesPath(sh.ID)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.readEntriesCapped(sh.ID, 5); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err = %v, want fs.ErrNotExist", err)
	}
}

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
