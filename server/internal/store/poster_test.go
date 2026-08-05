package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPosterRoundTrip(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "clip", Owner: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if s.HasPoster(sh.ID) {
		t.Fatal("a fresh share must have no poster")
	}
	if _, err := s.Poster(sh.ID); !errors.Is(err, ErrNoPoster) {
		t.Fatalf("Poster = %v, want ErrNoPoster", err)
	}
	want := []byte("\xff\xd8\xff\xe0 jpeg-ish bytes")
	if err := s.SetPoster(sh.ID, bytes.NewReader(want), 1<<20); err != nil {
		t.Fatal(err)
	}
	if !s.HasPoster(sh.ID) {
		t.Fatal("HasPoster false after SetPoster")
	}
	got, err := s.Poster(sh.ID)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("Poster = %q, %v", got, err)
	}
}

// The poster is a sidecar, NOT a file entry: an entry would show up in the
// listing page, the zip, list --json, the Finder mount and the file count,
// and would take a public slug. It is not one of the user's files.
func TestPosterIsNotAFileEntry(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "clip", Owner: "admin"})
	if err := s.SetPoster(sh.ID, strings.NewReader("img"), 1<<20); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 0 {
		t.Errorf("poster leaked into Files: %+v", got.Files)
	}
	// It sits beside meta.json, not under files/.
	if _, err := os.Stat(filepath.Join(s.shareDir(sh.ID), posterFileName)); err != nil {
		t.Errorf("poster not stored as a sidecar: %v", err)
	}
}

// A poster is invisible to the usage index, so nothing else bounds its size.
func TestPosterRefusesOversize(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "clip", Owner: "admin"})
	big := bytes.Repeat([]byte("x"), 2048)
	if err := s.SetPoster(sh.ID, bytes.NewReader(big), 1024); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("SetPoster = %v, want ErrBadRequest", err)
	}
	if s.HasPoster(sh.ID) {
		t.Error("an oversize poster was stored anyway")
	}
}

func TestPosterRefusesEmptyAndUnknownShare(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "clip", Owner: "admin"})
	if err := s.SetPoster(sh.ID, strings.NewReader(""), 1<<20); !errors.Is(err, ErrBadRequest) {
		t.Errorf("empty poster = %v, want ErrBadRequest", err)
	}
	if err := s.SetPoster("nosuchshare", strings.NewReader("img"), 1<<20); err == nil {
		t.Error("SetPoster accepted an unknown share")
	}
	_ = sh
}

// A traversing id must never reach outside the share directory: posterPath is
// a second place an id becomes a filesystem path.
func TestPosterRejectsAnInvalidID(t *testing.T) {
	s := newTestStore(t)
	for _, id := range []string{"../etc", "a/b", ".", ""} {
		if err := s.SetPoster(id, strings.NewReader("x"), 1<<20); err == nil {
			t.Errorf("SetPoster(%q) was accepted", id)
		}
		if s.HasPoster(id) {
			t.Errorf("HasPoster(%q) true", id)
		}
	}
}

// Replacing is atomic, so a card fetched mid-replace sees the old image
// rather than a truncated one.
func TestPosterReplaceKeepsAWholeImage(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "clip", Owner: "admin"})
	if err := s.SetPoster(sh.ID, strings.NewReader("first"), 1<<20); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPoster(sh.ID, strings.NewReader("second-and-longer"), 1<<20); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Poster(sh.ID)
	if string(got) != "second-and-longer" {
		t.Errorf("Poster = %q", got)
	}
}
