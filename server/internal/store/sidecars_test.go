package store

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// aTile is a real, decodable JPEG. The store refuses anything else under
// thumbs/, so tests cannot stand in a string.
func aTile(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 8, 6))
	img.Set(0, 0, color.RGBA{R: 10, G: 20, B: 30, A: 255})
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, nil); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// mediaShare creates a media share holding n pending files and returns it.
// A tile has to name a file the share holds, so its slugs are what the tests
// key off.
func mediaShare(t *testing.T, s *Store, name string, n int) Share {
	t.Helper()
	opts := CreateOptions{Name: name, Media: true}
	for i := 0; i < n; i++ {
		opts.Files = append(opts.Files, PendingFile{Path: string(rune('a'+i)) + ".jpg", Size: 1})
	}
	sh, err := s.CreateShare(opts)
	if err != nil {
		t.Fatal(err)
	}
	return sh
}

func TestSidecarNamesListsAllThreeKinds(t *testing.T) {
	s := newTestStore(t)
	sh := mediaShare(t, s, "Trip", 2)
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
	a, b := sh.Files[0].Slug, sh.Files[1].Slug
	tile := aTile(t)
	s.SetPoster(sh.ID, strings.NewReader("poster-bytes"), 1<<20)
	if err := s.SetThumb(sh.ID, a, bytes.NewReader(tile), 1<<20); err != nil {
		t.Fatal(err)
	}
	if err := s.SetThumb(sh.ID, b, bytes.NewReader(tile), 1<<20); err != nil {
		t.Fatal(err)
	}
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

// The round trip a backup restore and a migration both make: enumerate one
// share's sidecars, stream each out, put each into another share.
func TestSidecarRoundTripsThroughOpenAndPut(t *testing.T) {
	s := newTestStore(t)
	src := mediaShare(t, s, "Trip", 1)
	slug := src.Files[0].Slug
	tile := aTile(t)
	s.SetPoster(src.ID, strings.NewReader("poster-bytes"), 1<<20)
	if err := s.SetThumb(src.ID, slug, bytes.NewReader(tile), 1<<20); err != nil {
		t.Fatal(err)
	}
	s.SetGallery(src.ID, map[string]GalleryItem{slug: {Width: 9, Height: 16}})

	// The destination is a different share holding the SAME slugs, which is
	// what a restore of the same record looks like.
	dst := mediaShare(t, s, "Copy", 1)
	dst.Files[0].Slug = slug
	unlock := s.lockShare(dst.ID)
	err := s.writeMeta(dst.ID, dst)
	unlock()
	if err != nil {
		t.Fatal(err)
	}

	batch, err := s.OpenSidecars(dst.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer batch.Close()
	names, _ := s.SidecarNames(src.ID)
	if len(names) != 3 {
		t.Fatalf("names = %v", names)
	}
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
		if err := batch.Put(name, data); err != nil {
			t.Fatalf("Put(%q): %v", name, err)
		}
	}
	if got, _ := s.Poster(dst.ID); string(got) != "poster-bytes" {
		t.Errorf("poster = %q", got)
	}
	if got, _ := s.Thumb(dst.ID, slug); !bytes.Equal(got, tile) {
		t.Errorf("thumb = %d bytes", len(got))
	}
	g, _ := s.Gallery(dst.ID)
	if g[slug].Width != 9 || g[slug].Height != 16 {
		t.Errorf("gallery = %v", g)
	}
}

// A sidecar name arrives from a backup archive or another server, and becomes
// a path on disk. Only the three shapes the store writes are accepted.
func TestSidecarPutRefusesAnythingButTheThreeShapes(t *testing.T) {
	s := newTestStore(t)
	sh := mediaShare(t, s, "Trip", 1)
	batch, err := s.OpenSidecars(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer batch.Close()
	for _, name := range []string{
		"", "meta.json", "entries.jsonl", "files/secret.txt",
		"../../etc/passwd", "thumbs/../meta.json", "thumbs/not-a-slug.jpg",
		"thumbs/" + NewUUID(), "poster.png", "gallery.json/x",
		"thumbs/" + NewUUID() + ".jpg/x", "parts/x.part",
	} {
		if err := batch.Put(name, []byte("x")); err == nil {
			t.Errorf("Put(%q) was accepted", name)
		}
		if _, _, err := s.OpenSidecar(sh.ID, name); err == nil {
			t.Errorf("OpenSidecar(%q) was accepted", name)
		}
	}
}

// The two checks that used to live in a route body, so only one of the three
// writers made them. They belong here, where every writer passes.
func TestSidecarPutRefusesATileThatIsNotThisSharesOrNotAJPEG(t *testing.T) {
	s := newTestStore(t)
	sh := mediaShare(t, s, "Trip", 1)
	batch, err := s.OpenSidecars(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer batch.Close()

	// A well-formed slug this share does not hold: what would otherwise let a
	// client mint slugs forever and write bytes no quota counts.
	stranger := "thumbs/" + NewUUID() + ".jpg"
	if err := batch.Put(stranger, aTile(t)); !errors.Is(err, ErrNotFound) {
		t.Errorf("a stranger's slug = %v, want ErrNotFound", err)
	}
	// Its own slug, but the bytes are not a picture.
	own := "thumbs/" + sh.Files[0].Slug + ".jpg"
	if err := batch.Put(own, []byte("<html>not a jpeg</html>")); !errors.Is(err, ErrBadRequest) {
		t.Errorf("a non-JPEG tile = %v, want ErrBadRequest", err)
	}
	if err := batch.Put(own, nil); !errors.Is(err, ErrBadRequest) {
		t.Errorf("an empty tile = %v, want ErrBadRequest", err)
	}
	// The real thing lands.
	if err := batch.Put(own, aTile(t)); err != nil {
		t.Errorf("a real tile = %v", err)
	}
	// The other two kinds carry no content rule: they are not served as
	// images, and gallery.json degrades to "no metadata" if it will not parse.
	if err := batch.Put("gallery.json", []byte("{not json}")); err != nil {
		t.Errorf("gallery.json = %v", err)
	}
}

func TestOpenSidecarsRefusesAnUnknownShare(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.OpenSidecars("zzzzzzzzzz"); err == nil {
		t.Error("OpenSidecars accepted an unknown share")
	}
	if _, err := s.OpenSidecars("../../etc"); err == nil {
		t.Error("OpenSidecars accepted a bad share id")
	}
}

// A whole gallery's sidecars cost ONE meta read and ONE change notification,
// which is the reason the batch exists: a read per sidecar is O(files
// squared) on exactly the shares this feature is for.
func TestSidecarBatchNotifiesOncePerBatch(t *testing.T) {
	s := newTestStore(t)
	sh := mediaShare(t, s, "Trip", 3)
	var mu sync.Mutex
	wakes := 0
	s.SetChangeHook(func(owner, id string, deleted bool) {
		mu.Lock()
		wakes++
		mu.Unlock()
	})
	woke := func() int {
		mu.Lock()
		defer mu.Unlock()
		return wakes
	}
	batch, err := s.OpenSidecars(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	tile := aTile(t)
	for _, f := range sh.Files {
		if err := batch.Put("thumbs/"+f.Slug+".jpg", tile); err != nil {
			t.Fatal(err)
		}
	}
	if n := woke(); n != 0 {
		t.Fatalf("woke the watchers %d times mid-batch", n)
	}
	batch.Close()
	if n := woke(); n != 1 {
		t.Fatalf("woke the watchers %d times, want once", n)
	}
	// Closing again says nothing more.
	batch.Close()
	if n := woke(); n != 1 {
		t.Fatalf("a second Close woke the watchers again (%d)", n)
	}
}

// aBiggerTile is a second, visibly different JPEG, for asserting a replace.
func aBiggerTile(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 32, 24))
	for x := 0; x < 32; x++ {
		img.Set(x, 0, color.RGBA{R: uint8(x * 7), G: 90, B: 200, A: 255})
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, nil); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
