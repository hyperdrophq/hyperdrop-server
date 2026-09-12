package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func fileByPath(t *testing.T, sh Share, rel string) FileEntry {
	t.Helper()
	for _, f := range sh.Files {
		if f.Path == rel {
			return f
		}
	}
	t.Fatalf("no entry %q in %v", rel, sh.Files)
	return FileEntry{}
}

func readStored(t *testing.T, s *Store, id, rel string) string {
	t.Helper()
	p, err := s.FilePath(id, rel)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

// A moved file keeps its slug, its hash and its bytes; only where it is
// listed changes. The old path is gone from meta and disk.
func TestMoveEntriesKeepsTheSlugAndMovesTheBytes(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "docs"})
	if err != nil {
		t.Fatal(err)
	}
	addFile(t, s, sh.ID, "a.txt", "aaa")
	addFile(t, s, sh.ID, "docs/b.txt", "bbb")
	before, _ := s.Get(sh.ID)
	a := fileByPath(t, before, "a.txt")

	moved, err := s.MoveEntries(sh.ID, "a.txt", "docs/a.txt")
	if err != nil {
		t.Fatal(err)
	}
	got := fileByPath(t, moved, "docs/a.txt")
	if got.Slug != a.Slug || got.SHA256 != a.SHA256 || got.Size != a.Size || got.Mime != a.Mime {
		t.Fatalf("moved entry lost its identity: %+v vs %+v", got, a)
	}
	if got.AddedAt == nil || !got.AddedAt.Equal(*a.AddedAt) {
		t.Fatalf("moved entry lost its added date: %+v", got)
	}
	for _, f := range moved.Files {
		if f.Path == "a.txt" {
			t.Fatal("old path still listed")
		}
	}
	if readStored(t, s, sh.ID, "docs/a.txt") != "aaa" {
		t.Fatal("bytes did not follow the entry")
	}
	if p, _ := s.FilePath(sh.ID, "a.txt"); fileExists(p) {
		t.Fatal("old dirent survived the move")
	}
	if !moved.ModifiedAt.After(*before.ModifiedAt) && !moved.ModifiedAt.Equal(*before.ModifiedAt) {
		t.Fatal("move did not stamp the share")
	}
	// Persisted, not just in memory.
	reopened, err := New(s.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	again, err := reopened.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if fileByPath(t, again, "docs/a.txt").Slug != a.Slug {
		t.Fatal("restart lost the move")
	}
}

// A folder moves as a whole: every entry beneath it is re-rooted, the
// entry page follows, and the emptied folders leave the disk.
func TestMoveEntriesMovesAFolderAndItsEntryPage(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "site", Entry: "site/index.html"})
	if err != nil {
		t.Fatal(err)
	}
	addFile(t, s, sh.ID, "site/index.html", "<html>")
	addFile(t, s, sh.ID, "site/css/style.css", "body{}")
	addFile(t, s, sh.ID, "readme.txt", "hi")
	addFile(t, s, sh.ID, "sites/other.txt", "not the same folder")

	moved, err := s.MoveEntries(sh.ID, "site", "archive/site")
	if err != nil {
		t.Fatal(err)
	}
	fileByPath(t, moved, "archive/site/index.html")
	fileByPath(t, moved, "archive/site/css/style.css")
	fileByPath(t, moved, "readme.txt")
	fileByPath(t, moved, "sites/other.txt")
	if moved.Entry != "archive/site/index.html" {
		t.Fatalf("entry = %q, want it to follow the folder", moved.Entry)
	}
	if readStored(t, s, sh.ID, "archive/site/css/style.css") != "body{}" {
		t.Fatal("nested bytes did not follow")
	}
	oldDir, _ := s.FilePath(sh.ID, "site")
	if fileExists(oldDir) {
		t.Fatal("emptied folder was not pruned")
	}
	if !fileExists(filepath.Join(s.shareDir(sh.ID), "files")) {
		t.Fatal("the files directory itself was pruned")
	}
}

func TestMoveEntriesRefusals(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "docs",
		Files: []PendingFile{{Path: "later.bin", Size: 9}}})
	if err != nil {
		t.Fatal(err)
	}
	addFile(t, s, sh.ID, "a.txt", "aaa")
	addFile(t, s, sh.ID, "docs/a.txt", "already here")
	addFile(t, s, sh.ID, "docs/sub/c.txt", "ccc")

	for _, tc := range []struct {
		name, from, to string
		want           error
	}{
		{"into itself", "docs", "docs/sub", ErrIntoItself},
		{"onto itself", "docs", "docs", ErrIntoItself},
		{"unknown source", "nope.txt", "docs/nope.txt", ErrNotFound},
		{"destination exists", "a.txt", "docs/a.txt", ErrPathTaken},
		{"destination is a folder that exists", "docs/sub", "docs", ErrPathTaken},
		{"destination sits under a file", "docs/sub/c.txt", "a.txt/c.txt", ErrPathTaken},
		{"a pending entry", "later.bin", "docs/later.bin", ErrMovePending},
		{"bad source path", "../x", "y", ErrBadPath},
		{"bad destination path", "a.txt", "docs/../a.txt", ErrBadPath},
	} {
		_, err := s.MoveEntries(sh.ID, tc.from, tc.to)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
	// Nothing moved on a refusal.
	after, _ := s.Get(sh.ID)
	fileByPath(t, after, "a.txt")
	fileByPath(t, after, "docs/a.txt")
	fileByPath(t, after, "docs/sub/c.txt")
	if readStored(t, s, sh.ID, "a.txt") != "aaa" {
		t.Fatal("bytes moved on a refused call")
	}
}

// A stray dirent at the destination (a leftover of an earlier interrupted
// move) is replaced, never adopted.
func TestMoveEntriesReplacesAStaleDestinationDirent(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "docs"})
	if err != nil {
		t.Fatal(err)
	}
	addFile(t, s, sh.ID, "a.txt", "aaa")
	stale, _ := s.FilePath(sh.ID, "docs/a.txt")
	if err := os.MkdirAll(filepath.Dir(stale), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MoveEntries(sh.ID, "a.txt", "docs/a.txt"); err != nil {
		t.Fatal(err)
	}
	if readStored(t, s, sh.ID, "docs/a.txt") != "aaa" {
		t.Fatal("the entry adopted the stale bytes")
	}
}

func fileExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// An explicit folder moves as a record: empty, with nothing stored beneath
// it, it still moves; records beneath a moved folder re-root with it; a
// record standing at the destination refuses the move.
func TestMoveEntriesCarriesFolderRecords(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "docs"})
	if err != nil {
		t.Fatal(err)
	}
	id := sh.ID
	addFile(t, s, id, "docs/b.txt", "b")
	for _, rel := range []string{"empty", "docs/drafts", "taken"} {
		if _, err := s.AddFolder(id, rel); err != nil {
			t.Fatal(err)
		}
	}
	moved, err := s.MoveEntries(id, "empty", "renamed")
	if err != nil {
		t.Fatalf("moving an empty folder: %v", err)
	}
	if got := moved.Folders; len(got) != 3 || got[0] != "docs/drafts" || got[1] != "renamed" || got[2] != "taken" {
		t.Fatalf("folders = %v", got)
	}
	moved, err = s.MoveEntries(id, "docs", "archive/docs")
	if err != nil {
		t.Fatal(err)
	}
	if got := moved.Folders; got[0] != "archive/docs/drafts" {
		t.Fatalf("record beneath a moved folder did not re-root: %v", got)
	}
	if _, err := s.MoveEntries(id, "renamed", "taken"); !errors.Is(err, ErrPathTaken) {
		t.Errorf("onto an explicit folder: %v, want ErrPathTaken", err)
	}
	if _, err := s.MoveEntries(id, "archive/docs/b.txt", "taken"); !errors.Is(err, ErrPathTaken) {
		t.Errorf("a file onto an explicit folder: %v, want ErrPathTaken", err)
	}
	// A file INTO an explicit folder is the ordinary case.
	if _, err := s.MoveEntries(id, "archive/docs/b.txt", "taken/b.txt"); err != nil {
		t.Errorf("a file into an explicit folder: %v", err)
	}
}
