package store

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestReplaceAllSingleFileInheritsSlug(t *testing.T) {
	st := newTestStore(t)
	sh, _ := st.CreateShare(CreateOptions{Name: "my stuff"})
	st.AddFile(sh.ID, "old.txt", strings.NewReader("old"), -1, CommitMeta{})
	oldSlug := fileBySuffix(t, st, sh.ID, "old.txt").Slug
	st.AddFile(sh.ID, "fresh.png", strings.NewReader("img"), -1, CommitMeta{})

	got, err := st.ReplaceAll(sh.ID, "fresh.png")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 1 || got.Files[0].Path != "fresh.png" {
		t.Fatalf("files = %+v, want just fresh.png", got.Files)
	}
	if got.Files[0].Slug != oldSlug {
		t.Fatalf("slug = %s, want inherited %s", got.Files[0].Slug, oldSlug)
	}
	if got.Name != "my stuff" {
		t.Fatalf("custom name clobbered: %q", got.Name)
	}
	p, _ := st.FilePath(sh.ID, "old.txt")
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old file still on disk: %v", err)
	}
}

func TestReplaceAllRenamesAutoNamedShare(t *testing.T) {
	st := newTestStore(t)
	// Name derived from the single file — replacing the content renames the
	// share so the list doesn't keep advertising vanished content.
	sh, _ := st.CreateShare(CreateOptions{Name: "old.txt"})
	st.AddFile(sh.ID, "old.txt", strings.NewReader("old"), -1, CommitMeta{})
	st.AddFile(sh.ID, "fresh.png", strings.NewReader("img"), -1, CommitMeta{})

	got, err := st.ReplaceAll(sh.ID, "fresh.png")
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "fresh.png" {
		t.Fatalf("name = %q, want fresh.png", got.Name)
	}
}

func TestReplaceAllMultiFileNoMatch(t *testing.T) {
	st := newTestStore(t)
	sh, _ := st.CreateShare(CreateOptions{Name: "batch"})
	st.AddFile(sh.ID, "a.txt", strings.NewReader("a"), -1, CommitMeta{})
	st.AddFile(sh.ID, "b.txt", strings.NewReader("b"), -1, CommitMeta{})
	st.AddFile(sh.ID, "fresh.png", strings.NewReader("img"), -1, CommitMeta{})
	freshSlug := fileBySuffix(t, st, sh.ID, "fresh.png").Slug

	got, err := st.ReplaceAll(sh.ID, "fresh.png")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 1 || got.Files[0].Path != "fresh.png" {
		t.Fatalf("files = %+v, want just fresh.png", got.Files)
	}
	// No basename match in a multi-file share: the fresh slug stands.
	if got.Files[0].Slug != freshSlug {
		t.Fatalf("slug = %s, want fresh %s", got.Files[0].Slug, freshSlug)
	}
	if got.Name != "batch" {
		t.Fatalf("multi-file name changed: %q", got.Name)
	}
	for _, old := range []string{"a.txt", "b.txt"} {
		p, _ := st.FilePath(sh.ID, old)
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s still on disk: %v", old, err)
		}
	}
}

func TestReplaceAllMultiFileBasenameMatch(t *testing.T) {
	st := newTestStore(t)
	sh, _ := st.CreateShare(CreateOptions{Name: "batch"})
	st.AddFile(sh.ID, "docs/report.pdf", strings.NewReader("v1"), -1, CommitMeta{})
	st.AddFile(sh.ID, "readme.txt", strings.NewReader("r"), -1, CommitMeta{})
	matchSlug := fileBySuffix(t, st, sh.ID, "docs/report.pdf").Slug
	st.AddFile(sh.ID, "report.pdf", strings.NewReader("v2"), -1, CommitMeta{})

	got, err := st.ReplaceAll(sh.ID, "report.pdf")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 1 || got.Files[0].Slug != matchSlug {
		t.Fatalf("basename match should inherit %s: %+v", matchSlug, got.Files)
	}
}

func TestReplaceAllAmbiguousBasenameKeepsFreshSlug(t *testing.T) {
	st := newTestStore(t)
	sh, _ := st.CreateShare(CreateOptions{Name: "batch"})
	st.AddFile(sh.ID, "one/a.txt", strings.NewReader("1"), -1, CommitMeta{})
	st.AddFile(sh.ID, "two/a.txt", strings.NewReader("2"), -1, CommitMeta{})
	st.AddFile(sh.ID, "a.txt", strings.NewReader("3"), -1, CommitMeta{})
	freshSlug := fileBySuffix(t, st, sh.ID, "a.txt").Slug

	got, err := st.ReplaceAll(sh.ID, "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 1 || got.Files[0].Slug != freshSlug {
		t.Fatalf("ambiguous match must keep the fresh slug %s: %+v", freshSlug, got.Files)
	}
}

func TestReplaceAllSamePathOverwrite(t *testing.T) {
	st := newTestStore(t)
	// Re-uploading the same path already preserved the slug in AddFile;
	// ReplaceAll on a now-single share must not disturb it.
	sh, _ := st.CreateShare(CreateOptions{Name: "a.txt"})
	st.AddFile(sh.ID, "a.txt", strings.NewReader("v1"), -1, CommitMeta{})
	slug := fileBySuffix(t, st, sh.ID, "a.txt").Slug
	st.AddFile(sh.ID, "a.txt", strings.NewReader("v2"), -1, CommitMeta{})

	got, err := st.ReplaceAll(sh.ID, "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 1 || got.Files[0].Slug != slug {
		t.Fatalf("same-path replace changed things: %+v", got.Files)
	}
}

func TestReplaceAllRejects(t *testing.T) {
	st := newTestStore(t)
	sh, _ := st.CreateShare(CreateOptions{Name: "x"})
	st.AddFile(sh.ID, "a.txt", strings.NewReader("a"), -1, CommitMeta{})

	if _, err := st.ReplaceAll(sh.ID, "ghost.txt"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing newPath: err = %v, want ErrNotFound", err)
	}
	if _, err := st.ReplaceAll(sh.ID, "../evil"); !errors.Is(err, ErrBadPath) {
		t.Fatalf("bad path: err = %v, want ErrBadPath", err)
	}

	note, _ := st.CreateShare(CreateOptions{Name: "n", Kind: "note"})
	st.AddFile(note.ID, "note.json", strings.NewReader("{}"), -1, CommitMeta{})
	if _, err := st.ReplaceAll(note.ID, "note.json"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("note replace: err = %v, want ErrBadRequest", err)
	}
}
