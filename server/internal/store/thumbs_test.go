package store

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestThumbRoundTrips(t *testing.T) {
	s := newTestStore(t)
	sh := mediaShare(t, s, "Trip", 1)
	slug := sh.Files[0].Slug
	want := aTile(t)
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
	sh := mediaShare(t, s, "Trip", 1)
	slug := sh.Files[0].Slug
	first, second := aTile(t), aBiggerTile(t)
	if err := s.SetThumb(sh.ID, slug, bytes.NewReader(first), 1<<20); err != nil {
		t.Fatal(err)
	}
	if err := s.SetThumb(sh.ID, slug, bytes.NewReader(second), 1<<20); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Thumb(sh.ID, slug)
	if !bytes.Equal(got, second) {
		t.Fatalf("Thumb = %d bytes after replace, want the second (%d)", len(got), len(second))
	}
}

func TestThumbMissingIsErrNoThumb(t *testing.T) {
	s := newTestStore(t)
	sh := mediaShare(t, s, "Trip", 1)
	if _, err := s.Thumb(sh.ID, sh.Files[0].Slug); !errors.Is(err, ErrNoThumb) {
		t.Fatalf("Thumb = %v, want ErrNoThumb", err)
	}
}

func TestSetThumbRefusesOversizeAndEmpty(t *testing.T) {
	s := newTestStore(t)
	sh := mediaShare(t, s, "Trip", 1)
	slug := sh.Files[0].Slug
	big := bytes.Repeat([]byte("x"), 2048)
	if err := s.SetThumb(sh.ID, slug, bytes.NewReader(big), 1024); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("oversize = %v, want ErrBadRequest", err)
	}
	if err := s.SetThumb(sh.ID, slug, strings.NewReader(""), 1<<20); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("empty = %v, want ErrBadRequest", err)
	}
}

// A slug becomes a filename, so anything that is not what NewUUID mints is
// refused before it can name a path.
func TestSetThumbRefusesABadSlug(t *testing.T) {
	s := newTestStore(t)
	sh := mediaShare(t, s, "Trip", 1)
	for _, slug := range []string{
		"", "..", "../../etc/passwd", "a/b", "not-a-uuid",
		"0192b3c4-5678-4abc-8def-0123456789ab/x",
		"0192b3c4-5678-4abc-8def-0123456789ab.jpg",
	} {
		if err := s.SetThumb(sh.ID, slug, bytes.NewReader(aTile(t)), 1<<20); err == nil {
			t.Errorf("SetThumb(%q) was accepted", slug)
		}
		if _, err := s.Thumb(sh.ID, slug); err == nil {
			t.Errorf("Thumb(%q) was accepted", slug)
		}
	}
}

func TestSetThumbRefusesAnUnknownShare(t *testing.T) {
	s := newTestStore(t)
	if err := s.SetThumb("zzzzzzzzzz", NewUUID(), bytes.NewReader(aTile(t)), 1<<20); err == nil {
		t.Error("SetThumb accepted an unknown share")
	}
	if err := s.SetThumb("../../etc", NewUUID(), bytes.NewReader(aTile(t)), 1<<20); err == nil {
		t.Error("SetThumb accepted a bad share id")
	}
}

func TestThumbSlugsListsWhatWasWritten(t *testing.T) {
	s := newTestStore(t)
	sh := mediaShare(t, s, "Trip", 2)
	// A share that never held one answers an empty set, not an error: the
	// gallery asks this on every render.
	got, err := s.ThumbSlugs(sh.ID)
	if err != nil {
		t.Fatalf("ThumbSlugs on a bare share: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("ThumbSlugs = %v, want empty", got)
	}
	a, b := sh.Files[0].Slug, sh.Files[1].Slug
	tile := aTile(t)
	if err := s.SetThumb(sh.ID, a, bytes.NewReader(tile), 1<<20); err != nil {
		t.Fatal(err)
	}
	if err := s.SetThumb(sh.ID, b, bytes.NewReader(tile), 1<<20); err != nil {
		t.Fatal(err)
	}
	got, err = s.ThumbSlugs(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[a] || !got[b] {
		t.Fatalf("ThumbSlugs = %v, want %s and %s", got, a, b)
	}
}

// Every path that drops or re-points a file entry owes the tile behind it.
// A slug DONATED to new bytes is the one that bites: it survives, so a stale
// tile keeps serving a picture of content the share replaced.
func TestReplacingContentDropsTheTileBehindIt(t *testing.T) {
	for _, tc := range []struct {
		what    string
		replace func(s *Store, sh Share) error
	}{
		{"ReplaceEntry", func(s *Store, sh Share) error {
			_, err := s.ReplaceEntry(sh.ID, "b.jpg", "a.jpg")
			return err
		}},
		{"ReplaceAll", func(s *Store, sh Share) error {
			_, err := s.ReplaceAll(sh.ID, "b.jpg")
			return err
		}},
		{"RemoveFiles", func(s *Store, sh Share) error {
			_, err := s.RemoveFiles(sh.ID, []string{"a.jpg"})
			return err
		}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			s := newTestStore(t)
			sh := mediaShare(t, s, "Trip", 2)
			tile := aTile(t)
			for _, f := range sh.Files {
				if err := s.SetThumb(sh.ID, f.Slug, bytes.NewReader(tile), 1<<20); err != nil {
					t.Fatal(err)
				}
			}
			if err := tc.replace(s, sh); err != nil {
				t.Fatalf("%s: %v", tc.what, err)
			}
			// a.jpg is the entry that leaves; its slug either goes with it or
			// is donated to b.jpg's new bytes. Either way the tile must not.
			if _, err := s.Thumb(sh.ID, sh.Files[0].Slug); !errors.Is(err, ErrNoThumb) {
				t.Errorf("the replaced entry's tile survived: %v", err)
			}
		})
	}
}
