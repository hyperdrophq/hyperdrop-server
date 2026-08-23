package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGalleryRoundTrips(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "Trip", Media: true})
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
	sh, _ := s.CreateShare(CreateOptions{Name: "Trip", Media: true})
	got, err := s.Gallery(sh.ID)
	if err != nil {
		t.Fatalf("Gallery on a bare share: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("Gallery = %v, want empty", got)
	}
}

// A sidecar that will not parse must degrade to "no metadata": the gallery
// still renders, with square tiles and name ordering.
func TestGalleryCorruptSidecarReadsAsEmpty(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "Trip", Media: true})
	path := filepath.Join(s.shareDir(sh.ID), "gallery.json")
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

func TestSetGalleryRefusesAnUnknownShare(t *testing.T) {
	s := newTestStore(t)
	if err := s.SetGallery("zzzzzzzzzz", map[string]GalleryItem{}); err == nil {
		t.Error("SetGallery accepted an unknown share")
	}
	if _, err := s.Gallery("../../etc"); err == nil {
		t.Error("Gallery accepted a bad share id")
	}
}

func TestSetGalleryReplacesWholesale(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "Trip", Media: true})
	a, b := NewUUID(), NewUUID()
	s.SetGallery(sh.ID, map[string]GalleryItem{a: {Width: 1, Height: 1}})
	s.SetGallery(sh.ID, map[string]GalleryItem{b: {Width: 2, Height: 2}})
	got, _ := s.Gallery(sh.ID)
	if _, still := got[a]; still {
		t.Fatalf("Gallery still holds the first write: %v", got)
	}
	if got[b].Width != 2 {
		t.Fatalf("Gallery = %v, want the second write", got)
	}
}
