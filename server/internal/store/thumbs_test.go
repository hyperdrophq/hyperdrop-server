package store

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestThumbRoundTrips(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "Trip", Media: true})
	if err != nil {
		t.Fatal(err)
	}
	slug := NewUUID()
	want := []byte("not really a jpeg, the store does not decode")
	if err := s.SetThumb(sh.ID, slug, bytes.NewReader(want), 1<<20); err != nil {
		t.Fatal(err)
	}
	got, err := s.Thumb(sh.ID, slug)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Thumb = %q, want %q", got, want)
	}
}

func TestThumbReplacesInPlace(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "Trip", Media: true})
	slug := NewUUID()
	if err := s.SetThumb(sh.ID, slug, strings.NewReader("first"), 1<<20); err != nil {
		t.Fatal(err)
	}
	if err := s.SetThumb(sh.ID, slug, strings.NewReader("second-and-longer"), 1<<20); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Thumb(sh.ID, slug)
	if string(got) != "second-and-longer" {
		t.Fatalf("Thumb = %q after replace", got)
	}
}

func TestThumbMissingIsErrNoThumb(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "Trip", Media: true})
	if _, err := s.Thumb(sh.ID, NewUUID()); !errors.Is(err, ErrNoThumb) {
		t.Fatalf("Thumb = %v, want ErrNoThumb", err)
	}
}

func TestSetThumbRefusesOversizeAndEmpty(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "Trip", Media: true})
	big := bytes.Repeat([]byte("x"), 2048)
	if err := s.SetThumb(sh.ID, NewUUID(), bytes.NewReader(big), 1024); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("oversize = %v, want ErrBadRequest", err)
	}
	if err := s.SetThumb(sh.ID, NewUUID(), strings.NewReader(""), 1<<20); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("empty = %v, want ErrBadRequest", err)
	}
}

// A slug becomes a filename, so anything that is not what NewUUID mints is
// refused before it can name a path.
func TestSetThumbRefusesABadSlug(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "Trip", Media: true})
	for _, slug := range []string{
		"", "..", "../../etc/passwd", "a/b", "not-a-uuid",
		"0192b3c4-5678-4abc-8def-0123456789ab/x",
		"0192b3c4-5678-4abc-8def-0123456789ab.jpg",
	} {
		if err := s.SetThumb(sh.ID, slug, strings.NewReader("x"), 1<<20); err == nil {
			t.Errorf("SetThumb(%q) was accepted", slug)
		}
		if _, err := s.Thumb(sh.ID, slug); err == nil {
			t.Errorf("Thumb(%q) was accepted", slug)
		}
	}
}

func TestSetThumbRefusesAnUnknownShare(t *testing.T) {
	s := newTestStore(t)
	if err := s.SetThumb("zzzzzzzzzz", NewUUID(), strings.NewReader("x"), 1<<20); err == nil {
		t.Error("SetThumb accepted an unknown share")
	}
	if err := s.SetThumb("../../etc", NewUUID(), strings.NewReader("x"), 1<<20); err == nil {
		t.Error("SetThumb accepted a bad share id")
	}
}

func TestThumbSlugsListsWhatWasWritten(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "Trip", Media: true})
	// A share that never held one answers an empty set, not an error: the
	// gallery asks this on every render.
	got, err := s.ThumbSlugs(sh.ID)
	if err != nil {
		t.Fatalf("ThumbSlugs on a bare share: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("ThumbSlugs = %v, want empty", got)
	}
	a, b := NewUUID(), NewUUID()
	s.SetThumb(sh.ID, a, strings.NewReader("x"), 1<<20)
	s.SetThumb(sh.ID, b, strings.NewReader("y"), 1<<20)
	got, err = s.ThumbSlugs(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[a] || !got[b] {
		t.Fatalf("ThumbSlugs = %v, want %s and %s", got, a, b)
	}
}
