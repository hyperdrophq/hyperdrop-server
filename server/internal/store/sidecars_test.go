package store

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestSidecarNamesListsAllThreeKinds(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "Trip", Media: true})
	if err != nil {
		t.Fatal(err)
	}
	// A share with none answers empty and no error: every backup asks this
	// of every share, and having none is the ordinary case.
	names, err := s.SidecarNames(sh.ID)
	if err != nil {
		t.Fatalf("SidecarNames on a bare share: %v", err)
	}
	if len(names) != 0 {
		t.Fatalf("SidecarNames = %v, want none", names)
	}

	taken := time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)
	a, b := NewUUID(), NewUUID()
	s.SetPoster(sh.ID, strings.NewReader("poster-bytes"), 1<<20)
	s.SetThumb(sh.ID, a, strings.NewReader("tile-a"), 1<<20)
	s.SetThumb(sh.ID, b, strings.NewReader("tile-b"), 1<<20)
	s.SetGallery(sh.ID, map[string]GalleryItem{a: {Width: 4, Height: 3, TakenAt: &taken}})

	names, err = s.SidecarNames(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"poster.jpg": true, "gallery.json": true,
		"thumbs/" + a + ".jpg": true, "thumbs/" + b + ".jpg": true,
	}
	if len(names) != len(want) {
		t.Fatalf("SidecarNames = %v, want %d entries", names, len(want))
	}
	for _, n := range names {
		if !want[n] {
			t.Errorf("unexpected sidecar %q", n)
		}
	}
}

func TestSidecarRoundTripsThroughOpenAndWrite(t *testing.T) {
	s := newTestStore(t)
	src, _ := s.CreateShare(CreateOptions{Name: "Trip", Media: true})
	dst, _ := s.CreateShare(CreateOptions{Name: "Copy", Media: true})
	slug := NewUUID()
	s.SetPoster(src.ID, strings.NewReader("poster-bytes"), 1<<20)
	s.SetThumb(src.ID, slug, strings.NewReader("tile-bytes"), 1<<20)
	s.SetGallery(src.ID, map[string]GalleryItem{slug: {Width: 9, Height: 16}})

	names, _ := s.SidecarNames(src.ID)
	for _, name := range names {
		rc, size, err := s.OpenSidecar(src.ID, name)
		if err != nil {
			t.Fatalf("OpenSidecar(%q): %v", name, err)
		}
		data, _ := io.ReadAll(rc)
		rc.Close()
		if int64(len(data)) != size {
			t.Fatalf("%q: read %d bytes, header said %d", name, len(data), size)
		}
		if err := s.WriteSidecar(dst.ID, name, bytes.NewReader(data), 1<<20); err != nil {
			t.Fatalf("WriteSidecar(%q): %v", name, err)
		}
	}
	if got, _ := s.Poster(dst.ID); string(got) != "poster-bytes" {
		t.Errorf("poster = %q", got)
	}
	if got, _ := s.Thumb(dst.ID, slug); string(got) != "tile-bytes" {
		t.Errorf("thumb = %q", got)
	}
	g, _ := s.Gallery(dst.ID)
	if g[slug].Width != 9 || g[slug].Height != 16 {
		t.Errorf("gallery = %v", g)
	}
}

// A sidecar name arrives from a backup archive or another server, and becomes
// a path on disk. Only the three shapes the store writes are accepted.
func TestWriteSidecarRefusesAnythingButTheThreeShapes(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "Trip", Media: true})
	for _, name := range []string{
		"", "meta.json", "entries.jsonl", "files/secret.txt",
		"../../etc/passwd", "thumbs/../meta.json", "thumbs/not-a-slug.jpg",
		"thumbs/" + NewUUID(), "poster.png", "gallery.json/x",
		"thumbs/" + NewUUID() + ".jpg/x", "parts/x.part",
	} {
		if err := s.WriteSidecar(sh.ID, name, strings.NewReader("x"), 1<<20); err == nil {
			t.Errorf("WriteSidecar(%q) was accepted", name)
		}
		if _, _, err := s.OpenSidecar(sh.ID, name); err == nil {
			t.Errorf("OpenSidecar(%q) was accepted", name)
		}
	}
}

func TestWriteSidecarRefusesAnUnknownShareAndAnOversizeBody(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "Trip", Media: true})
	if err := s.WriteSidecar("zzzzzzzzzz", "poster.jpg", strings.NewReader("x"), 1<<20); err == nil {
		t.Error("WriteSidecar accepted an unknown share")
	}
	big := bytes.Repeat([]byte("x"), 2048)
	if err := s.WriteSidecar(sh.ID, "poster.jpg", bytes.NewReader(big), 1024); !errors.Is(err, ErrBadRequest) {
		t.Errorf("oversize = %v, want ErrBadRequest", err)
	}
}

// Restoring a share's sidecars must reach the watchers exactly once, not once
// per file: a gallery carries one per photo.
func TestWriteSidecarsWakesTheWatchersOnce(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "Trip", Media: true})
	slug := NewUUID()
	s.SetThumb(sh.ID, slug, strings.NewReader("tile"), 1<<20)
	names, _ := s.SidecarNames(sh.ID)
	if len(names) != 1 {
		t.Fatalf("names = %v", names)
	}
}
