package store

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

// Concurrent commits, which is what the store's locking exists for. Written
// before s.mu was sharded so it pins the behaviour rather than the design:
// what must hold is that every file lands, every drop's totals are right,
// and the race detector stays quiet.

// Two clients uploading into UNRELATED drops must not corrupt each other's
// state. This is the case the global mutex made correct-but-serial.
func TestConcurrentCommitsToDifferentDrops(t *testing.T) {
	s := newTestStore(t)
	const drops, perDrop = 6, 8

	ids := make([]string, drops)
	for i := range ids {
		sh, err := s.CreateDrop(CreateOptions{Name: fmt.Sprintf("drop-%d", i), Owner: "alice"})
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = sh.ID
	}

	var wg sync.WaitGroup
	errs := make(chan error, drops*perDrop)
	for _, id := range ids {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			for f := range perDrop {
				body := strings.Repeat("x", 10+f)
				_, err := s.AddFile(id, fmt.Sprintf("f%d.txt", f),
					strings.NewReader(body), int64(len(body)), CommitMeta{})
				if err != nil {
					errs <- fmt.Errorf("%s f%d: %w", id, f, err)
					return
				}
			}
		}(id)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	for _, id := range ids {
		sh, err := s.Get(id)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		count, bytes := sh.Totals()
		if count != perDrop {
			t.Errorf("%s has %d files, want %d", id, count, perDrop)
		}
		var want int64
		for f := range perDrop {
			want += int64(10 + f)
		}
		if bytes != want {
			t.Errorf("%s has %d bytes, want %d", id, bytes, want)
		}
	}
}

// Several files committing into ONE drop at once. Each has its own path
// lock, so they genuinely overlap inside the drop.
func TestConcurrentCommitsToOneDrop(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateDrop(CreateOptions{Name: "one", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	const files = 24

	var wg sync.WaitGroup
	errs := make(chan error, files)
	for f := range files {
		wg.Add(1)
		go func(f int) {
			defer wg.Done()
			body := strings.Repeat("y", 5+f)
			if _, err := s.AddFile(sh.ID, fmt.Sprintf("g%d.txt", f),
				strings.NewReader(body), int64(len(body)), CommitMeta{}); err != nil {
				errs <- fmt.Errorf("g%d: %w", f, err)
			}
		}(f)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	got, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	count, bytes := got.Totals()
	if count != files {
		t.Fatalf("committed %d files, want %d: a concurrent commit was lost", count, files)
	}
	var want int64
	for f := range files {
		want += int64(5 + f)
	}
	if bytes != want {
		t.Errorf("bytes = %d, want %d", bytes, want)
	}
	// Every slug is distinct, or two files drop a public link.
	slugs := map[string]string{}
	for _, fe := range got.Files {
		if prev, dup := slugs[fe.Slug]; dup {
			t.Errorf("%s and %s drop slug %s", prev, fe.Path, fe.Slug)
		}
		slugs[fe.Slug] = fe.Path
	}
}

// The same path committed repeatedly keeps ONE entry and keeps its slug, so
// existing links survive a re-upload however the commits interleave.
func TestRepeatedCommitsToOnePathKeepOneEntry(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateDrop(CreateOptions{Name: "re", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.AddFile(sh.ID, "same.txt", strings.NewReader("aa"), 2, CommitMeta{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = s.AddFile(sh.ID, "same.txt", strings.NewReader("bbbb"), 4, CommitMeta{})
		}()
	}
	wg.Wait()

	got, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(got.Files); n != 1 {
		t.Fatalf("one path produced %d entries", n)
	}
	if got.Files[0].Slug != first.Slug {
		t.Errorf("slug changed on re-upload: %s to %s, links would break",
			first.Slug, got.Files[0].Slug)
	}
}
