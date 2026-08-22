package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// entriesMatch compares the fields a listing serves. CommittedAt via Equal:
// two decodes of the same record are equal times, not the same pointer.
func entriesMatch(a, b FileEntry) bool {
	if a.Path != b.Path || a.Size != b.Size || a.Slug != b.Slug ||
		a.SHA256 != b.SHA256 || a.Mime != b.Mime || a.Pending != b.Pending {
		return false
	}
	switch {
	case a.CommittedAt == nil && b.CommittedAt == nil:
		return true
	case a.CommittedAt == nil || b.CommittedAt == nil:
		return false
	}
	return a.CommittedAt.Equal(*b.CommittedAt)
}

// assertCappedMatchesFull is the contract: for every cap, GetCapped returns
// exactly the full read's first N files and the full read's totals.
func assertCappedMatchesFull(t *testing.T, s *Store, id string) {
	t.Helper()
	full, err := s.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	fullCount, fullBytes := full.Totals()
	for _, c := range []int{1, len(full.Files) - 1, len(full.Files), len(full.Files) + 1} {
		if c < 1 {
			continue
		}
		got, err := s.GetCapped(id, c)
		if err != nil {
			t.Fatalf("GetCapped(%d): %v", c, err)
		}
		want := full.Files
		if len(want) > c {
			want = want[:c]
		}
		if len(got.Files) != len(want) {
			t.Fatalf("cap %d: %d files, want %d", c, len(got.Files), len(want))
		}
		for i := range want {
			if !entriesMatch(got.Files[i], want[i]) {
				t.Fatalf("cap %d entry %d: %+v != %+v", c, i, got.Files[i], want[i])
			}
		}
		gc, gb := got.Totals()
		if gc != fullCount || gb != fullBytes {
			t.Fatalf("cap %d: totals %d/%d, want %d/%d", c, gc, gb, fullCount, fullBytes)
		}
		if wantTrunc := len(full.Files) > c; got.Truncated != wantTrunc {
			t.Fatalf("cap %d: Truncated=%v, want %v", c, got.Truncated, wantTrunc)
		}
	}
}

func TestCappedEqualsFullAcrossShareShapes(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	t.Run("appends only", func(t *testing.T) {
		sh, _ := s.CreateShare(CreateOptions{Name: "plain", Owner: "alice"})
		for i := 0; i < 5; i++ {
			if _, err := s.AddFile(sh.ID, fmt.Sprintf("f%d.bin", i), strings.NewReader("data"), 4, CommitMeta{}); err != nil {
				t.Fatal(err)
			}
		}
		assertCappedMatchesFull(t, s, sh.ID)
	})

	t.Run("replace", func(t *testing.T) {
		sh, _ := s.CreateShare(CreateOptions{Name: "repl", Owner: "alice"})
		for _, rel := range []string{"a.txt", "b.txt", "c.txt"} {
			if _, err := s.AddFile(sh.ID, rel, strings.NewReader("v1"), 2, CommitMeta{}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.AddFile(sh.ID, "b.txt", strings.NewReader("v2!"), 3, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
		assertCappedMatchesFull(t, s, sh.ID)
	})

	t.Run("manifest partially committed", func(t *testing.T) {
		sh, err := s.CreateShare(CreateOptions{Name: "mani", Owner: "alice",
			Files: []PendingFile{{Path: "a.txt", Size: 3}, {Path: "b.txt", Size: 3}, {Path: "c.txt", Size: 3}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddFile(sh.ID, "b.txt", strings.NewReader("abc"), 3, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
		assertCappedMatchesFull(t, s, sh.ID)
	})

	t.Run("delete then re-add via hand-written log", func(t *testing.T) {
		sh, _ := s.CreateShare(CreateOptions{Name: "del", Owner: "alice"})
		for _, rel := range []string{"a.txt", "b.txt", "c.txt"} {
			if _, err := s.AddFile(sh.ID, rel, strings.NewReader("v1"), 2, CommitMeta{}); err != nil {
				t.Fatal(err)
			}
		}
		// Dirty the flag the way live code does, then append replay-only ops.
		if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("v2"), 2, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(s.entriesPath(sh.ID), os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(`{"op":"del","path":"b.txt"}` + "\n" +
			`{"op":"put","path":"b.txt","size":9,"slug":"s-b2"}` + "\n"); err != nil {
			t.Fatal(err)
		}
		f.Close()
		assertCappedMatchesFull(t, s, sh.ID)
	})

	t.Run("torn trailing line", func(t *testing.T) {
		sh, _ := s.CreateShare(CreateOptions{Name: "torn", Owner: "alice"})
		for _, rel := range []string{"a.txt", "b.txt", "c.txt"} {
			if _, err := s.AddFile(sh.ID, rel, strings.NewReader("v1"), 2, CommitMeta{}); err != nil {
				t.Fatal(err)
			}
		}
		f, err := os.OpenFile(s.entriesPath(sh.ID), os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(`{"op":"put","path":"d.txt","siz`); err != nil {
			t.Fatal(err)
		}
		f.Close()
		assertCappedMatchesFull(t, s, sh.ID)
	})

	t.Run("lying compact flag", func(t *testing.T) {
		sh, _ := s.CreateShare(CreateOptions{Name: "liar", Owner: "alice"})
		for _, rel := range []string{"a.txt", "b.txt", "c.txt"} {
			if _, err := s.AddFile(sh.ID, rel, strings.NewReader("v1"), 2, CommitMeta{}); err != nil {
				t.Fatal(err)
			}
		}
		// Append a superseding record by hand: the meta still says compact.
		f, err := os.OpenFile(s.entriesPath(sh.ID), os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(`{"op":"put","path":"a.txt","size":7,"slug":"s-a2"}` + "\n"); err != nil {
			t.Fatal(err)
		}
		f.Close()
		if !strings.Contains(metaOnDisk(t, s, sh.ID), `"entriesCompact": true`) {
			t.Fatal("fixture broken: flag should still claim compact")
		}
		assertCappedMatchesFull(t, s, sh.ID)
	})
}

func TestGetCappedZeroIsUncapped(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := s.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("v1"), 2, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCapped(sh.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got.Truncated || len(got.Files) != 1 {
		t.Fatalf("GetCapped(0) = %d files truncated=%v, want the full share", len(got.Files), got.Truncated)
	}
}

// The gate only charges big logs, and always releases.
func TestGateBigReplayOnlyGatesBigLogs(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := s.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	release := s.gateBigReplay(sh.ID)
	if len(s.replayGate) != 0 {
		t.Fatal("a small log took a replay slot")
	}
	release()
	var lines []string
	for i, total := 0, 0; total <= bigReplayBytes; i++ {
		line := fmt.Sprintf(`{"op":"put","path":"f%07d.bin","size":1,"slug":"s%07d"}`, i, i)
		lines = append(lines, line)
		total += len(line) + 1
	}
	writeLog(t, s, sh.ID, lines...)
	release = s.gateBigReplay(sh.ID)
	if len(s.replayGate) != 1 {
		t.Fatal("a big log did not take a replay slot")
	}
	release()
	if len(s.replayGate) != 0 {
		t.Fatal("the replay slot was not released")
	}
}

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
	ce, ok, err := s.readEntriesCapped(sh.ID, 2, false)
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
		ce, ok, err := s.readEntriesCapped(sh.ID, limit, false)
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
	if _, ok, err := s.readEntriesCapped(sh.ID, 1, false); ok || err != nil {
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
	if _, ok, err := s.readEntriesCapped(sh.ID, 5, false); ok || err != nil {
		t.Fatalf("in-window dup: ok=%v err=%v, want bail", ok, err)
	}
	// Collision from the TAIL onto a windowed path.
	writeLog(t, s, sh.ID,
		`{"op":"put","path":"a.txt","size":1,"slug":"s-a"}`,
		`{"op":"put","path":"b.txt","size":2,"slug":"s-b"}`,
		`{"op":"put","path":"a.txt","size":9,"slug":"s-a"}`,
	)
	if _, ok, err := s.readEntriesCapped(sh.ID, 1, false); ok || err != nil {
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
	ce, ok, err := s.readEntriesCapped(sh.ID, 1, false)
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
	ce, ok, err := s.readEntriesCapped(sh.ID, 5, false)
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
	if _, _, err := s.readEntriesCapped(sh.ID, 5, false); !errors.Is(err, fs.ErrNotExist) {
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
		if _, err := s.AddFile(sh.ID, rel, strings.NewReader("x"), 1, CommitMeta{}); err != nil {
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
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("v1"), 2, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("v2"), 2, CommitMeta{}); err != nil {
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
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("x"), 1, CommitMeta{}); err != nil {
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
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("v1"), 2, CommitMeta{}); err != nil {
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
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("v2"), 2, CommitMeta{}); err == nil {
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

// The newest window is the tail of the log, and its aggregates still cover
// the whole share. This is what a receive link reads with: its owner is
// watching for what just arrived.
func TestReadEntriesCappedNewestKeepsTheTail(t *testing.T) {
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
	ce, ok, err := s.readEntriesCapped(sh.ID, 2, true)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v, want a trusted stream", ok, err)
	}
	if len(ce.files) != 2 || ce.files[0].Path != "c.txt" || ce.files[1].Path != "d.txt" {
		t.Fatalf("window = %+v, want the last two records", ce.files)
	}
	if ce.count != 4 || ce.bytes != 15 || !ce.truncated {
		t.Fatalf("count/bytes/truncated = %d/%d/%v, want 4/15/true", ce.count, ce.bytes, ce.truncated)
	}
}

// A log shorter than the window is not truncated, and keeps its order.
func TestReadEntriesCappedNewestUnderTheWindow(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := s.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	writeLog(t, s, sh.ID,
		`{"op":"put","path":"a.txt","size":1,"slug":"s-a"}`,
		`{"op":"put","path":"b.txt","size":2,"slug":"s-b"}`,
	)
	ce, ok, err := s.readEntriesCapped(sh.ID, 10, true)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if len(ce.files) != 2 || ce.files[0].Path != "a.txt" || ce.truncated {
		t.Fatalf("window = %+v truncated=%v", ce.files, ce.truncated)
	}
}

// The trust checks hold on the tail window too: a del record or a duplicate
// path inside the window sends the caller back to the full replay.
func TestReadEntriesCappedNewestRefusesDelAndDup(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	del, _ := s.CreateShare(CreateOptions{Name: "d", Owner: "alice"})
	writeLog(t, s, del.ID,
		`{"op":"put","path":"a.txt","size":1,"slug":"s-a"}`,
		`{"op":"del","path":"a.txt"}`,
	)
	if _, ok, err := s.readEntriesCapped(del.ID, 5, true); ok || err != nil {
		t.Fatalf("a del record was trusted: ok=%v err=%v", ok, err)
	}
	dup, _ := s.CreateShare(CreateOptions{Name: "u", Owner: "alice"})
	writeLog(t, s, dup.ID,
		`{"op":"put","path":"a.txt","size":1,"slug":"s-a"}`,
		`{"op":"put","path":"a.txt","size":2,"slug":"s-a2"}`,
	)
	if _, ok, err := s.readEntriesCapped(dup.ID, 5, true); ok || err != nil {
		t.Fatalf("a duplicate path was trusted: ok=%v err=%v", ok, err)
	}
}
