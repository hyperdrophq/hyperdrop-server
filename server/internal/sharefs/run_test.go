package sharefs

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// The rows a run's record refuses take their bytes back out: a path that
// held a file serves it again, a new path is left with nothing and its
// emptied folders pruned, and the entries before the refusal stay.
func TestARunsRefusedRowsTakeTheirBytesBack(t *testing.T) {
	f := openTest(t)
	store(t, f, "b.txt", "old b")
	entries := stageRun(t, f, [][2]string{{"a.txt", "new a"}, {"b.txt", "new b"}, {"d/c.txt", "new c"}})
	refused := errors.New("over quota")
	cs, err := f.CommitRun(testID, entries, records(func(cs []Committed) (int, error) {
		if len(cs) != 3 {
			t.Errorf("record was handed %d entries", len(cs))
		}
		return 1, refused
	}))
	if !errors.Is(err, refused) || len(cs) != 1 || cs[0].SHA256 != sha256Hex("new a") {
		t.Fatalf("CommitRun = %+v, %v", cs, err)
	}
	if got := storedBytes(t, f, "a.txt"); string(got) != "new a" {
		t.Fatalf("a.txt = %q", got)
	}
	if got := storedBytes(t, f, "b.txt"); string(got) != "old b" {
		t.Fatalf("b.txt = %q, want the file it held back", got)
	}
	if exists(filepath.Join(shareDir(f, testID), fileRel("d"))) {
		t.Fatal("the refused d/c.txt left its folder")
	}
	for _, rel := range []string{"a.txt", "b.txt", "d/c.txt"} {
		for _, ext := range []string{"", partPrevExt, partHashExt} {
			if exists(filepath.Join(shareDir(f, testID), partRel(rel)+ext)) {
				t.Fatalf("%s%s is left in parts/", rel, ext)
			}
		}
	}
}

// A step that refuses an entry stops the run there: the entries before it
// commit, its error is the answer, and the entries from it on lose the
// parts the run staged and are told to Drop, the refused one with its error.
func TestARunStopsAtTheFirstEntryAStepRefuses(t *testing.T) {
	f := openTest(t)
	entries := stageRun(t, f, [][2]string{{"a.txt", "a"}, {"c.txt", "c"}})
	entries = []RunEntry{entries[0], {Rel: "missing.txt", Expect: 1}, entries[1]}
	var recorded int
	dropped := map[string]error{}
	hooks := records(func(cs []Committed) (int, error) {
		recorded = len(cs)
		return len(cs), nil
	})
	hooks.Drop = func(e RunEntry, own error) { dropped[e.Rel] = own }
	cs, err := f.CommitRun(testID, entries, hooks)
	if !errors.Is(err, ErrNotFound) || len(cs) != 1 || recorded != 1 {
		t.Fatalf("CommitRun = %+v, %v (recorded %d)", cs, err, recorded)
	}
	if len(dropped) != 2 || !errors.Is(dropped["missing.txt"], ErrNotFound) || dropped["c.txt"] != nil {
		t.Fatalf("dropped %v", dropped)
	}
	if exists(filepath.Join(shareDir(f, testID), partRel("c.txt"))) {
		t.Fatal("the entry after the refusal kept the part the run staged")
	}
	if exists(filepath.Join(shareDir(f, testID), fileRel("c.txt"))) {
		t.Fatal("the entry after the refusal was placed")
	}

	// A path a file of the run stands in the way of is refused as Commit
	// refuses it, after the file before it is placed.
	g := openTest(t)
	entries = stageRun(t, g, [][2]string{{"x", "file"}, {"x/y", "under a file"}})
	cs, err = g.CommitRun(testID, entries, records(func(cs []Committed) (int, error) { return len(cs), nil }))
	if !errors.Is(err, ErrBadPath) || len(cs) != 1 {
		t.Fatalf("CommitRun = %+v, %v", cs, err)
	}
	if got := storedBytes(t, g, "x"); string(got) != "file" {
		t.Fatalf("x = %q", got)
	}

	// A run naming one path twice, or a part of the wrong size, stops the
	// same way.
	h := openTest(t)
	entries = stageRun(t, h, [][2]string{{"p.txt", "p"}, {"q.txt", "q"}})
	cs, err = h.CommitRun(testID, []RunEntry{entries[0], entries[0], entries[1]}, records(func(cs []Committed) (int, error) { return len(cs), nil }))
	if !errors.Is(err, ErrBadRequest) || len(cs) != 1 {
		t.Fatalf("a path twice: %+v, %v", cs, err)
	}
	cs, err = h.CommitRun(testID, []RunEntry{{Rel: "q.txt", Expect: 5}}, records(func(cs []Committed) (int, error) { return len(cs), nil }))
	if !errors.Is(err, ErrBadRequest) || len(cs) != 0 {
		t.Fatalf("a short part: %+v, %v", cs, err)
	}
}

// A run takes no lock it does not give back, however it ends.
func TestARunReleasesEveryLock(t *testing.T) {
	f := openTest(t)
	entries := stageRun(t, f, [][2]string{{"a", "1"}, {"b", "2"}, {"c/d", "3"}})
	if _, err := f.CommitRun(testID, entries, records(func(cs []Committed) (int, error) { return 1, errors.New("no") })); err == nil {
		t.Fatal("a refused run answered nil")
	}
	if n := f.pathLocks.len(); n != 0 {
		t.Fatalf("%d path locks held", n)
	}
	if n := f.shareLocks.len(); n != 0 {
		t.Fatalf("%d share locks held", n)
	}
}

// A part staged over the one WriteUnsynced wrote, by another upload of the
// same path, is not the run's to commit: the run stops at it with
// ErrPartChanged, the entries before it commit, the other upload's part
// stays staged as it wrote it, and the run's own later parts go.
func TestARunRefusesAPartAnotherUploadStagedOverItsOwn(t *testing.T) {
	f := openTest(t)
	entries := stageRun(t, f, [][2]string{{"a.txt", "a"}, {"x.txt", "one"}, {"b.txt", "b"}})
	stage(t, f, testID, "x.txt", "two")
	var recorded []Committed
	cs, err := f.CommitRun(testID, entries, records(func(cs []Committed) (int, error) {
		recorded = append(recorded, cs...)
		return len(cs), nil
	}))
	if !errors.Is(err, ErrPartChanged) || len(cs) != 1 || len(recorded) != 1 || recorded[0].SHA256 != sha256Hex("a") {
		t.Fatalf("CommitRun = %+v, %v (recorded %+v)", cs, err, recorded)
	}
	if exists(filepath.Join(shareDir(f, testID), fileRel("x.txt"))) {
		t.Fatal("x.txt was committed from another upload's part")
	}
	root, rerr := f.root(testID)
	if rerr != nil {
		t.Fatal(rerr)
	}
	defer root.Close()
	if c, err := checkPart(root, "x.txt", -1); err != nil || c.SHA256 != sha256Hex("two") {
		t.Fatalf("the other upload's part: %+v, %v", c, err)
	}
	if exists(filepath.Join(shareDir(f, testID), partRel("b.txt"))) {
		t.Fatal("the run left its own part for b.txt staged")
	}
}

// A run entry naming no description reads its part as Commit does.
func TestARunReadsAPartItHasNoDescriptionOf(t *testing.T) {
	f := openTest(t)
	entries := stageRun(t, f, [][2]string{{"b.html", "<p>b</p>"}})
	entries[0].Written = Written{}
	cs, err := f.CommitRun(testID, entries, records(func(cs []Committed) (int, error) { return len(cs), nil }))
	if err != nil || len(cs) != 1 || cs[0].SHA256 != sha256Hex("<p>b</p>") || !strings.HasPrefix(cs[0].Mime, "text/html") {
		t.Fatalf("CommitRun = %+v, %v", cs, err)
	}
}

// What WriteUnsynced describes is what a read of the part finds.
func TestWriteUnsyncedDescribesWhatItStaged(t *testing.T) {
	f := openTest(t)
	body := strings.Repeat("{\"k\": 1}\n", 200)
	w, err := f.WriteUnsynced(testID, "d/data.json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	root, err := f.root(testID)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	c, err := checkPart(root, "d/data.json", -1)
	if err != nil || c.Size != w.Size || c.SHA256 != w.SHA256 || c.Mime != w.Mime || !w.owns(root, partRel("d/data.json")) {
		t.Fatalf("WriteUnsynced described %+v, the part reads %+v (%v)", w, c, err)
	}
}

// records is RunHooks writing rows with fn alone.
func records(fn func(cs []Committed) (int, error)) RunHooks {
	return RunHooks{Record: func(_ []RunEntry, cs []Committed) (int, error) { return fn(cs) }}
}

// An entry whose path holds a committed file when the run takes its locks
// commits in a segment of its own: the entries before it have their rows
// first, and the ones after it are synced and renamed only after its row.
func TestARunCommitsAHeldPathOnItsOwn(t *testing.T) {
	f := openTest(t)
	store(t, f, "x.txt", "old")
	entries := stageRun(t, f, [][2]string{{"a.txt", "a"}, {"b.txt", "b"}, {"x.txt", "new"}, {"c.txt", "c"}})
	var rows [][]string
	hooks := RunHooks{
		Committed: func(es []RunEntry) ([]bool, error) {
			out := make([]bool, len(es))
			for i, e := range es {
				out[i] = e.Rel == "x.txt"
			}
			return out, nil
		},
		Record: func(es []RunEntry, cs []Committed) (int, error) {
			var names []string
			for _, e := range es {
				names = append(names, e.Rel)
			}
			rows = append(rows, names)
			return len(cs), nil
		},
	}
	cs, err := f.CommitRun(testID, entries, hooks)
	if err != nil || len(cs) != 4 {
		t.Fatalf("CommitRun = %+v, %v", cs, err)
	}
	if fmt.Sprint(rows) != "[[a.txt b.txt] [x.txt] [c.txt]]" {
		t.Fatalf("rows written as %v", rows)
	}
	if got := storedBytes(t, f, "x.txt"); string(got) != "new" {
		t.Fatalf("x.txt = %q", got)
	}
}

// A part another upload staged over the run's is not the run's, whatever
// file identity, size and modification time it shares with the one written
// (an inode reused at once, on a volume whose times are coarse): the run
// refuses it rather than record its cached hash for those bytes, and its
// cleanup leaves it.
func TestARunTellsAReplacementFromItsPartWhateverTheirIdentity(t *testing.T) {
	for _, cleanup := range []bool{false, true} {
		f := openTest(t)
		entries := stageRun(t, f, [][2]string{{"a.txt", "a"}, {"x.txt", "one"}})
		// The replacement is the same size; whether it also reuses the
		// part's inode and time, the run goes by its write's token alone.
		stage(t, f, testID, "x.txt", "two")
		if cleanup {
			entries = []RunEntry{{Rel: "missing.txt", Expect: 1}, entries[1]}
		}
		cs, err := f.CommitRun(testID, entries, records(func(cs []Committed) (int, error) { return len(cs), nil }))
		for _, c := range cs {
			if c.SHA256 == sha256Hex("one") {
				t.Fatalf("cleanup %v: the run recorded its own hash for the replacement's bytes", cleanup)
			}
		}
		if err == nil {
			t.Fatalf("cleanup %v: the run committed %+v", cleanup, cs)
		}
		if !exists(filepath.Join(shareDir(f, testID), partRel("x.txt"))) {
			t.Fatalf("cleanup %v: the run removed the replacement's part", cleanup)
		}
	}
}

// DiscardWritten removes a part only by its write's token: a description
// with none (a write that failed) removes nothing, whatever stands there.
func TestDiscardWrittenNeedsItsWritesToken(t *testing.T) {
	f := openTest(t)
	stage(t, f, testID, "a.txt", "another upload's")
	f.DiscardWritten(testID, "a.txt", Written{})
	if n, err := f.PartSize(testID, "a.txt"); err != nil || n != 16 {
		t.Fatalf("the part: %d bytes, %v", n, err)
	}
	w, err := f.WriteOwned(testID, "a.txt", strings.NewReader("mine"))
	if err != nil {
		t.Fatal(err)
	}
	f.DiscardWritten(testID, "a.txt", w)
	if n, _ := f.PartSize(testID, "a.txt"); n != 0 {
		t.Fatalf("the write's own part stayed: %d bytes", n)
	}
}
