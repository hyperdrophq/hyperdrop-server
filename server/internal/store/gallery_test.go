package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGalleryRoundTrips(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateDrop(CreateOptions{Name: "Trip", Media: true})
	if err != nil {
		t.Fatal(err)
	}
	taken := time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)
	slug := NewUUID()
	want := map[string]GalleryItem{
		slug: {Width: 4032, Height: 3024, TakenAt: &taken},
	}
	if err := s.SetGallery(sh.ID, want); err != nil {
		t.Fatal(err)
	}
	got, err := s.Gallery(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	it, ok := got[slug]
	if !ok {
		t.Fatalf("Gallery = %v, missing %s", got, slug)
	}
	if it.Width != 4032 || it.Height != 3024 {
		t.Fatalf("Gallery item = %+v", it)
	}
	if it.TakenAt == nil || !it.TakenAt.Equal(taken) {
		t.Fatalf("takenAt = %v, want %v", it.TakenAt, taken)
	}
}

func TestGalleryMissingIsEmptyNotAnError(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateDrop(CreateOptions{Name: "Trip", Media: true})
	got, err := s.Gallery(sh.ID)
	if err != nil {
		t.Fatalf("Gallery on a bare drop: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("Gallery = %v, want empty", got)
	}
}

// A sidecar that will not parse must degrade to "no metadata": the gallery
// still renders, with square tiles and name ordering.
func TestGalleryCorruptSidecarReadsAsEmpty(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateDrop(CreateOptions{Name: "Trip", Media: true})
	path := filepath.Join(s.dropDir(sh.ID), "gallery.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := s.Gallery(sh.ID)
	if err != nil {
		t.Fatalf("Gallery on a corrupt sidecar: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("Gallery = %v, want empty", got)
	}
}

func TestSetGalleryRefusesAnUnknownDrop(t *testing.T) {
	s := newTestStore(t)
	if err := s.SetGallery("zzzzzzzzzz", map[string]GalleryItem{}); err == nil {
		t.Error("SetGallery accepted an unknown drop")
	}
	if _, err := s.Gallery("../../etc"); err == nil {
		t.Error("Gallery accepted a bad drop id")
	}
}

// Files join a gallery a batch at a time and a client knows only the batch it
// just measured: a second write must not cost the first batch its dimensions.
func TestSetGalleryMergesBySlug(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateDrop(CreateOptions{Name: "Trip", Media: true})
	a, b := NewUUID(), NewUUID()
	s.SetGallery(sh.ID, map[string]GalleryItem{a: {Width: 1, Height: 1}})
	s.SetGallery(sh.ID, map[string]GalleryItem{b: {Width: 2, Height: 2}})
	got, _ := s.Gallery(sh.ID)
	if got[a].Width != 1 {
		t.Fatalf("Gallery lost the first write: %v", got)
	}
	if got[b].Width != 2 {
		t.Fatalf("Gallery = %v, want the second write too", got)
	}
}

// The same slug written twice is the LAST answer, not both merged field by
// field: a replaced picture's numbers must not keep the old one's height.
func TestSetGalleryOverwritesASlugItAlreadyHolds(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateDrop(CreateOptions{Name: "Trip", Media: true})
	a := NewUUID()
	taken := time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)
	s.SetGallery(sh.ID, map[string]GalleryItem{a: {Width: 1, Height: 1, TakenAt: &taken}})
	s.SetGallery(sh.ID, map[string]GalleryItem{a: {Width: 9, Height: 16}})
	got, _ := s.Gallery(sh.ID)
	if got[a].Width != 9 || got[a].Height != 16 || got[a].TakenAt != nil {
		t.Fatalf("Gallery = %+v, want the second write alone", got[a])
	}
}

// Merging means nothing else clears a row, so the path that retires a slug
// owes both sidecars. A file removed from the drop must take its metadata with
// it, or the map grows forever and a donated slug lays new bytes out in the
// old picture's shape.
func TestRemovingAFileForgetsItsGalleryRow(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateDrop(CreateOptions{Name: "Trip", Media: true})
	addFile(t, s, sh.ID, "a.jpg", "a")
	addFile(t, s, sh.ID, "b.jpg", "b")
	full, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	slug := map[string]string{}
	for _, f := range full.Files {
		slug[f.Path] = f.Slug
	}
	s.SetGallery(sh.ID, map[string]GalleryItem{
		slug["a.jpg"]: {Width: 1, Height: 1}, slug["b.jpg"]: {Width: 2, Height: 2},
	})
	if _, err := s.RemoveFiles(sh.ID, []string{"a.jpg"}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Gallery(sh.ID)
	if _, still := got[slug["a.jpg"]]; still {
		t.Fatalf("Gallery still holds the removed file: %v", got)
	}
	if got[slug["b.jpg"]].Width != 2 {
		t.Fatalf("Gallery lost the file that stayed: %v", got)
	}
}
