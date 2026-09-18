package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func linkedPaths(sh Drop) []string {
	out := []string{}
	for _, f := range sh.Files {
		if f.Linked {
			out = append(out, f.Path)
		}
	}
	return out
}

func slugOf(sh Drop, rel string) string {
	for _, f := range sh.Files {
		if f.Path == rel {
			return f.Slug
		}
	}
	return ""
}

// A folder shared live grows with the folder; one shared fixed shows what it
// held when it was fixed, whatever arrives afterwards.
func TestAFixedSourceDoesNotGrowAndALiveOneDoes(t *testing.T) {
	s, vol := linkedFixture(t)
	live, _ := s.CreateDrop(CreateOptions{Name: "live", Source: "photo/2024", Folder: true})
	fixed, _ := s.CreateDrop(CreateOptions{Name: "fixed", Source: "photo/2024", Folder: true})
	if _, err := s.EditLinkedFilter(fixed.ID, []LinkedFilterEdit{
		{Source: "photo/2024", SetFixed: true, Fixed: true}}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(vol, "photo/2024/c.jpg"), []byte("c"), 0o644)

	got, _ := s.Get(live.ID)
	if p := linkedPaths(got); len(p) != 3 {
		t.Fatalf("live lists %v, want the new file too", p)
	}
	got, _ = s.Get(fixed.ID)
	if p := linkedPaths(got); len(p) != 2 {
		t.Fatalf("fixed lists %v, want only what it was fixed with", p)
	}
	if !got.LinkedState["photo/2024"].Fixed {
		t.Fatalf("state = %+v, want fixed", got.LinkedState)
	}
}

// Hiding a file of a live folder takes it out of the list, and its link dies
// with it: the slug is not handed to anything else and the file resolves to
// nothing.
func TestHidingAFileOfALiveSourceRemovesItAndKeepsTheOthersSlugs(t *testing.T) {
	s, _ := linkedFixture(t)
	sh, _ := s.CreateDrop(CreateOptions{Name: "trip", Source: "photo/2024", Folder: true})
	before, _ := s.Get(sh.ID)
	slugB := slugOf(before, "b.jpg")
	got, err := s.EditLinkedFilter(sh.ID, []LinkedFilterEdit{
		{Source: "photo/2024", Hide: []string{"a.jpg"}}})
	if err != nil {
		t.Fatal(err)
	}
	if p := linkedPaths(got); len(p) != 1 || p[0] != "b.jpg" {
		t.Fatalf("lists %v, want b.jpg alone", p)
	}
	if slugOf(got, "b.jpg") != slugB {
		t.Fatal("the file that stayed lost its slug")
	}
	if got.LinkedState["photo/2024"].Hidden != 1 {
		t.Fatalf("state = %+v, want one hidden", got.LinkedState)
	}
	// Showing it again is the undo, and the same slug comes back: the slug
	// map keeps the relpath's slug for the life of the drop.
	slugA := slugOf(before, "a.jpg")
	got, _ = s.EditLinkedFilter(sh.ID, []LinkedFilterEdit{
		{Source: "photo/2024", Show: []string{"a.jpg"}}})
	if slugOf(got, "a.jpg") != slugA {
		t.Fatalf("a.jpg came back as %q, want %q", slugOf(got, "a.jpg"), slugA)
	}
	if _, err := os.Stat(s.linkedFilterPath(sh.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("an emptied filter should remove its sidecar")
	}
}

// Hiding an entry of a FIXED source takes it off the fixed list rather than
// onto a skip list, so the sidecar holds one answer per source.
func TestHidingOnAFixedSourceEditsTheFixedList(t *testing.T) {
	s, _ := linkedFixture(t)
	sh, _ := s.CreateDrop(CreateOptions{Name: "trip", Source: "photo/2024", Folder: true})
	got, err := s.EditLinkedFilter(sh.ID, []LinkedFilterEdit{
		{Source: "photo/2024", SetFixed: true, Fixed: true, Hide: []string{"a.jpg"}}})
	if err != nil {
		t.Fatal(err)
	}
	if p := linkedPaths(got); len(p) != 1 || p[0] != "b.jpg" {
		t.Fatalf("lists %v", p)
	}
	f := s.readLinkedFilter(sh.ID)
	sf := f.Sources["photo/2024"]
	if sf.Fixed == nil || len(*sf.Fixed) != 1 || len(sf.Skip) != 0 {
		t.Fatalf("filter = %+v, want a one-entry fixed list and no skip", sf)
	}
}

// Skipping a folder hides what is under it, on a segment boundary: "a"
// hides "a/b.txt" and never "ab.txt".
func TestSkipMatchesOnASegmentBoundary(t *testing.T) {
	skip := []string{"a"}
	for rel, want := range map[string]bool{"a": true, "a/b.txt": true, "ab.txt": false, "b/a": false} {
		if got := relSkipped(skip, rel); got != want {
			t.Errorf("relSkipped(%q) = %v, want %v", rel, got, want)
		}
	}
}

// Each source of a drop filters by its own entry.
func TestTwoSourcesFilterIndependently(t *testing.T) {
	s, vol := linkedFixture(t)
	os.MkdirAll(filepath.Join(vol, "docs"), 0o755)
	os.WriteFile(filepath.Join(vol, "docs/x.txt"), []byte("x"), 0o644)
	sh, err := s.CreateDrop(CreateOptions{Name: "two", Sources: []string{"photo/2024", "docs"}, Folder: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.EditLinkedFilter(sh.ID, []LinkedFilterEdit{
		{Source: "docs", SetFixed: true, Fixed: true},
		{Source: "photo/2024", Hide: []string{"a.jpg"}},
	}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(vol, "docs/y.txt"), []byte("y"), 0o644)
	os.WriteFile(filepath.Join(vol, "photo/2024/c.jpg"), []byte("c"), 0o644)
	got, _ := s.Get(sh.ID)
	want := map[string]bool{"2024/b.jpg": true, "2024/c.jpg": true, "docs/x.txt": true}
	paths := linkedPaths(got)
	if len(paths) != len(want) {
		t.Fatalf("lists %v, want %v", paths, want)
	}
	for _, p := range paths {
		if !want[p] {
			t.Fatalf("lists %v, want %v", paths, want)
		}
	}
}

// Naming a source the drop does not have is refused, and so is a filter past
// the cap: refused rather than truncated, because a truncated list would
// claim to be the folder.
func TestLinkedFilterRefusals(t *testing.T) {
	s, _ := linkedFixture(t)
	sh, _ := s.CreateDrop(CreateOptions{Name: "trip", Source: "photo/2024", Folder: true})
	if _, err := s.EditLinkedFilter(sh.ID, []LinkedFilterEdit{{Source: "photo", Hide: []string{"one.txt"}}}); !errors.Is(err, ErrNotASource) {
		t.Fatalf("err = %v, want ErrNotASource", err)
	}
	hide := make([]string, LinkedFilterMaxPaths+1)
	for i := range hide {
		hide[i] = "gone-" + string(rune('a'+i%26)) + "/" + string(rune('0'+i%10)) + "/" + itoa(i)
	}
	if _, err := s.EditLinkedFilter(sh.ID, []LinkedFilterEdit{{Source: "photo/2024", Hide: hide}}); !errors.Is(err, ErrLinkedFilterTooBig) {
		t.Fatalf("err = %v, want ErrLinkedFilterTooBig", err)
	}
}

// A source that leaves the drop takes its filter with it, so a path added
// back later starts live.
func TestReplacingSourcesForgetsTheirFilters(t *testing.T) {
	s, _ := linkedFixture(t)
	sh, _ := s.CreateDrop(CreateOptions{Name: "trip", Source: "photo/2024", Folder: true})
	s.EditLinkedFilter(sh.ID, []LinkedFilterEdit{{Source: "photo/2024", Hide: []string{"a.jpg"}}})
	if _, err := s.UpdateDrop(sh.ID, UpdateOptions{SetSources: true, Sources: []string{"photo/one.txt"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateDrop(sh.ID, UpdateOptions{SetSources: true, Sources: []string{"photo/2024"}, SourcesFolder: true}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Get(sh.ID)
	if p := linkedPaths(got); len(p) != 2 {
		t.Fatalf("lists %v, want the folder live again", p)
	}
}

// The sidecar is one of the names backup and migration carry.
func TestTheLinkedFilterIsASidecar(t *testing.T) {
	if !validSidecarName(linkedFilterFileName) {
		t.Fatal("linkedfilter.json is not carried as a sidecar")
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
