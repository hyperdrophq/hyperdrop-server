package sharefs

import (
	"errors"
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
	cs, err := f.CommitRun(testID, entries, func(cs []Committed) (int, error) {
		if len(cs) != 3 {
			t.Errorf("record was handed %d entries", len(cs))
		}
		return 1, refused
	})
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
// commit, its error is the answer, and the entries from it on are left as
// they were, a part not yet renamed still staged.
func TestARunStopsAtTheFirstEntryAStepRefuses(t *testing.T) {
	f := openTest(t)
	entries := stageRun(t, f, [][2]string{{"a.txt", "a"}, {"c.txt", "c"}})
	entries = []RunEntry{entries[0], {Rel: "missing.txt", Expect: 1}, entries[1]}
	var recorded int
	cs, err := f.CommitRun(testID, entries, func(cs []Committed) (int, error) {
		recorded = len(cs)
		return len(cs), nil
	})
	if !errors.Is(err, ErrNotFound) || len(cs) != 1 || recorded != 1 {
		t.Fatalf("CommitRun = %+v, %v (recorded %d)", cs, err, recorded)
	}
	if !exists(filepath.Join(shareDir(f, testID), partRel("c.txt"))) {
		t.Fatal("the entry after the refusal lost its staged part")
	}
	if exists(filepath.Join(shareDir(f, testID), fileRel("c.txt"))) {
		t.Fatal("the entry after the refusal was placed")
	}

	// A path a file of the run stands in the way of is refused as Commit
	// refuses it, after the file before it is placed.
	g := openTest(t)
	entries = stageRun(t, g, [][2]string{{"x", "file"}, {"x/y", "under a file"}})
	cs, err = g.CommitRun(testID, entries, func(cs []Committed) (int, error) { return len(cs), nil })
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
	cs, err = h.CommitRun(testID, []RunEntry{entries[0], entries[0], entries[1]}, func(cs []Committed) (int, error) { return len(cs), nil })
	if !errors.Is(err, ErrBadRequest) || len(cs) != 1 {
		t.Fatalf("a path twice: %+v, %v", cs, err)
	}
	cs, err = h.CommitRun(testID, []RunEntry{{Rel: "q.txt", Expect: 5}}, func(cs []Committed) (int, error) { return len(cs), nil })
	if !errors.Is(err, ErrBadRequest) || len(cs) != 0 {
		t.Fatalf("a short part: %+v, %v", cs, err)
	}
}

// A run takes no lock it does not give back, however it ends.
func TestARunReleasesEveryLock(t *testing.T) {
	f := openTest(t)
	entries := stageRun(t, f, [][2]string{{"a", "1"}, {"b", "2"}, {"c/d", "3"}})
	if _, err := f.CommitRun(testID, entries, func(cs []Committed) (int, error) { return 1, errors.New("no") }); err == nil {
		t.Fatal("a refused run answered nil")
	}
	if n := f.pathLocks.len(); n != 0 {
		t.Fatalf("%d path locks held", n)
	}
	if n := f.shareLocks.len(); n != 0 {
		t.Fatalf("%d share locks held", n)
	}
}

// A part WriteUnsynced described is taken as described only while it is
// still that file: one staged over it since is hashed and sniffed again,
// and a run entry naming no description reads its part as Commit does.
func TestARunReadsAPartThatIsNoLongerTheOneWritten(t *testing.T) {
	f := openTest(t)
	entries := stageRun(t, f, [][2]string{{"a.txt", "one"}, {"b.html", "<p>b</p>"}})
	stage(t, f, testID, "a.txt", "two")
	entries[1].Written = Written{}
	cs, err := f.CommitRun(testID, entries, func(cs []Committed) (int, error) { return len(cs), nil })
	if err != nil || len(cs) != 2 {
		t.Fatalf("CommitRun = %+v, %v", cs, err)
	}
	if cs[0].SHA256 != sha256Hex("two") || cs[1].SHA256 != sha256Hex("<p>b</p>") || !strings.HasPrefix(cs[1].Mime, "text/html") {
		t.Fatalf("committed %+v", cs)
	}
	if got := storedBytes(t, f, "a.txt"); string(got) != "two" {
		t.Fatalf("a.txt = %q", got)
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
	if err != nil || c.Size != w.Size || c.SHA256 != w.SHA256 || c.Mime != w.Mime || w.part == nil {
		t.Fatalf("WriteUnsynced described %+v, the part reads %+v (%v)", w, c, err)
	}
}
