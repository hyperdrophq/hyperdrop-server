package linked

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// composeFixture builds one volume holding a share with a folder and a file
// in it, and answers the roots over that volume: the sources are then
// "share/photos" and "share/doc.txt".
func composeFixture(t *testing.T) *Roots {
	t.Helper()
	vol := t.TempDir()
	mk := func(p, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(vol, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(vol, p), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk("share/photos/a.jpg", "a")
	mk("share/photos/b.jpg", "bb")
	mk("share/photos/sub/c.jpg", "ccc")
	mk("share/photos/#recycle/x", "xxxx")
	mk("share/doc.txt", "ddddd")
	r, err := NewRoots(nil, []string{vol})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func rels(entries []Entry) string {
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Rel)
	}
	return strings.Join(names, ",")
}

func TestComposeListsOneSourceBareAndSeveralUnderTheirBaseNames(t *testing.T) {
	roots := composeFixture(t)

	l, readable := Compose(roots, []SourceSpec{{Path: "share/photos"}}, MaxWalk)
	if !readable || l.Truncated {
		t.Fatalf("readable=%v truncated=%v", readable, l.Truncated)
	}
	if got := rels(l.Entries); got != "a.jpg,b.jpg,sub/c.jpg" {
		t.Errorf("one source = %q", got)
	}
	if l.Entries[1].Size != 2 || l.Entries[1].ModTime.IsZero() {
		t.Errorf("size and mtime not filled: %+v", l.Entries[1])
	}
	if len(l.State) != 0 {
		t.Errorf("an unfiltered source reported state: %+v", l.State)
	}

	l, readable = Compose(roots, []SourceSpec{{Path: "share/photos"}, {Path: "share/doc.txt"}}, MaxWalk)
	if !readable || l.Truncated {
		t.Fatalf("readable=%v truncated=%v", readable, l.Truncated)
	}
	if got := rels(l.Entries); got != "photos/a.jpg,photos/b.jpg,photos/sub/c.jpg,doc.txt" {
		t.Errorf("two sources = %q", got)
	}
	if l.Entries[3].Size != 5 {
		t.Errorf("file source size = %d", l.Entries[3].Size)
	}
}

func TestComposeAppliesFixedAndHiddenPerSourceAndReportsState(t *testing.T) {
	roots := composeFixture(t)
	fixed := []string{"a.jpg", "sub/c.jpg"}
	specs := []SourceSpec{{Path: "share/photos", Fixed: &fixed, Hidden: []string{"sub"}}}

	l, readable := Compose(roots, specs, MaxWalk)
	if !readable {
		t.Fatal("unreadable")
	}
	if got := rels(l.Entries); got != "a.jpg" {
		t.Errorf("entries = %q", got)
	}
	if len(l.State) != 1 {
		t.Fatalf("state = %+v", l.State)
	}
	if st := l.State["share/photos"]; !st.Fixed || st.Hidden != 2 {
		t.Errorf("state = %+v", st)
	}
}

func TestComposeSkipsAnUnreadableSourceAndIsUnreadableOnlyWhenAllAre(t *testing.T) {
	roots := composeFixture(t)

	l, readable := Compose(roots, []SourceSpec{{Path: "share/photos"}, {Path: "share/missing"}}, MaxWalk)
	if !readable {
		t.Fatal("one unreadable source made the whole share unreadable")
	}
	if got := rels(l.Entries); got != "photos/a.jpg,photos/b.jpg,photos/sub/c.jpg" {
		t.Errorf("entries = %q", got)
	}

	l, readable = Compose(roots, []SourceSpec{{Path: "share/missing"}}, MaxWalk)
	if readable || len(l.Entries) != 0 {
		t.Errorf("readable=%v entries=%q", readable, rels(l.Entries))
	}
}

func TestComposeHonoursTheBudget(t *testing.T) {
	roots := composeFixture(t)
	l, readable := Compose(roots, []SourceSpec{{Path: "share/photos"}}, 2)
	if !readable || !l.Truncated || len(l.Entries) != 2 {
		t.Fatalf("readable=%v truncated=%v entries=%q", readable, l.Truncated, rels(l.Entries))
	}
}

// An upload is refused only where it would list on top of, or beneath, an
// entry a source serves. A folder the source holds is taken under its own
// name and open inside: an upload below it lists beside the folder's own
// files. A file is taken along with everything below it, a file holding
// nothing.
func TestCollidesFollowsTheUploadRule(t *testing.T) {
	roots := composeFixture(t)

	single := []SourceSpec{{Path: "share/photos"}}
	for rel, want := range map[string]bool{
		"a.jpg": true, "sub": true, "sub/c.jpg": true, "a.jpg/x": true,
		"sub/new.txt": false, "new.txt": false, ".hidden/x": false, "": false,
	} {
		if got := Collides(roots, single, false, rel); got != want {
			t.Errorf("single %q = %v, want %v", rel, got, want)
		}
	}

	prefixed := []SourceSpec{{Path: "share/photos"}, {Path: "share/doc.txt"}}
	for rel, want := range map[string]bool{
		"photos": true, "photos/a.jpg": true, "doc.txt": true, "doc.txt/x": true,
		"photos/new.txt": false, "other/x": false,
	} {
		if got := Collides(roots, prefixed, true, rel); got != want {
			t.Errorf("prefixed %q = %v, want %v", rel, got, want)
		}
	}

	if Collides(roots, nil, false, "a.jpg") {
		t.Error("a share with no source collided with something")
	}
}

func TestOpenEntryServesRegularFilesInsideTheSource(t *testing.T) {
	roots := composeFixture(t)

	single := []SourceSpec{{Path: "share/photos"}}
	root, f, fi, err := OpenEntry(roots, single, false, "a.jpg")
	if err != nil {
		t.Fatalf("a.jpg: %v", err)
	}
	if fi.Size() != 1 {
		t.Errorf("a.jpg size = %d", fi.Size())
	}
	f.Close()
	root.Close()
	for _, rel := range []string{"sub", "#recycle/x", "../doc.txt", "nope.jpg", ""} {
		if root, f, _, err := OpenEntry(roots, single, false, rel); err == nil {
			f.Close()
			root.Close()
			t.Errorf("single %q opened", rel)
		}
	}

	prefixed := []SourceSpec{{Path: "share/photos"}, {Path: "share/doc.txt"}}
	for rel, size := range map[string]int64{"photos/a.jpg": 1, "doc.txt": 5} {
		root, f, fi, err := OpenEntry(roots, prefixed, true, rel)
		if err != nil {
			t.Fatalf("prefixed %q: %v", rel, err)
		}
		if fi.Size() != size {
			t.Errorf("prefixed %q size = %d, want %d", rel, fi.Size(), size)
		}
		f.Close()
		root.Close()
	}
	for _, rel := range []string{"nope/x", "photos", "doc.txt/x", "photos/#recycle/x"} {
		if root, f, _, err := OpenEntry(roots, prefixed, true, rel); err == nil {
			f.Close()
			root.Close()
			t.Errorf("prefixed %q opened", rel)
		}
	}
}

func TestSkippedMatchesOnASegmentBoundary(t *testing.T) {
	hidden := []string{"a"}
	for rel, want := range map[string]bool{"a": true, "a/b.txt": true, "ab.txt": false, "b/a": false} {
		if got := Skipped(hidden, rel); got != want {
			t.Errorf("Skipped(%q) = %v, want %v", rel, got, want)
		}
	}
	if Skipped(nil, "a") {
		t.Error("nothing hidden hid something")
	}
}

func TestFilteredKeepsWalkOrderAndPassesAnUnfilteredSource(t *testing.T) {
	entries := []Entry{{Rel: "a.jpg"}, {Rel: "b.jpg"}, {Rel: "sub/c.jpg"}}
	if got := rels(Filtered(SourceSpec{}, entries)); got != "a.jpg,b.jpg,sub/c.jpg" {
		t.Errorf("no filter = %q", got)
	}
	fixed := []string{"sub/c.jpg", "b.jpg"}
	if got := rels(Filtered(SourceSpec{Fixed: &fixed}, entries)); got != "b.jpg,sub/c.jpg" {
		t.Errorf("fixed = %q", got)
	}
	if got := rels(Filtered(SourceSpec{Hidden: []string{"sub"}}, entries)); got != "a.jpg,b.jpg" {
		t.Errorf("hidden = %q", got)
	}
	empty := []string{}
	if got := Filtered(SourceSpec{Fixed: &empty}, entries); len(got) != 0 {
		t.Errorf("an empty fixed list showed %q", rels(got))
	}
}
