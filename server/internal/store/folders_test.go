package store

import (
	"errors"
	"strconv"
	"testing"
)

func newShareWithFiles(t *testing.T, s *Store, files map[string]string) string {
	t.Helper()
	sh, err := s.CreateShare(CreateOptions{Name: "docs"})
	if err != nil {
		t.Fatal(err)
	}
	for rel, content := range files {
		addFile(t, s, sh.ID, rel, content)
	}
	return sh.ID
}

// An explicit folder is a record: it lists with nothing in it, sorted among
// its siblings, and a second create of the same name is refused.
func TestAddFolderRecordsAnEmptyFolder(t *testing.T) {
	s := newTestStore(t)
	id := newShareWithFiles(t, s, map[string]string{"a.txt": "a"})
	if _, err := s.AddFolder(id, "zeta"); err != nil {
		t.Fatal(err)
	}
	sh, err := s.AddFolder(id, "alpha/inner")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := sh.Folders, []string{"alpha/inner", "zeta"}; len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("folders = %v, want %v", got, want)
	}
	again, err := s.Get(id)
	if err != nil || len(again.Folders) != 2 {
		t.Fatalf("folders did not persist: %v %v", again.Folders, err)
	}
	if _, err := s.AddFolder(id, "zeta"); !errors.Is(err, ErrPathTaken) {
		t.Fatalf("second create = %v, want ErrPathTaken", err)
	}
}

func TestAddFolderRefusals(t *testing.T) {
	s := newTestStore(t)
	id := newShareWithFiles(t, s, map[string]string{"a.txt": "a", "docs/b.txt": "b"})
	for _, tc := range []struct {
		name, rel string
		want      error
	}{
		{"a stored file's path", "a.txt", ErrPathTaken},
		{"beneath a stored file", "a.txt/sub", ErrPathTaken},
		{"a folder a file implies", "docs", ErrPathTaken},
		{"an unclean path", "../x", ErrBadPath},
		{"the root", ".", ErrBadPath},
	} {
		if _, err := s.AddFolder(id, tc.rel); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	// A folder an explicit subfolder implies is taken too.
	if _, err := s.AddFolder(id, "x/y"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFolder(id, "x"); !errors.Is(err, ErrPathTaken) {
		t.Errorf("parent of an explicit folder: %v, want ErrPathTaken", err)
	}
	// Beneath an explicit folder is fine.
	if _, err := s.AddFolder(id, "x/y/z"); err != nil {
		t.Errorf("child of an explicit folder: %v", err)
	}
	if _, err := s.AddFolder("nope", "a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown share: %v", err)
	}
}

func TestAddFolderIsCapped(t *testing.T) {
	s := newTestStore(t)
	id := newShareWithFiles(t, s, map[string]string{"a.txt": "a"})
	sh, err := s.getRaw(id)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxFolders; i++ {
		sh.Folders = append(sh.Folders, "f"+strconv.Itoa(i))
	}
	if err := s.writeMeta(id, sh); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFolder(id, "one-more"); !errors.Is(err, ErrTooManyFolders) {
		t.Fatalf("over the cap = %v, want ErrTooManyFolders", err)
	}
	sh.Folders = append(sh.Folders, "over")
	if err := s.writeMeta(id, sh); err == nil {
		t.Fatal("writeMeta accepted a record over the folder cap")
	}
}

// Removing a folder removes its record and every record beneath it, and
// refuses while a stored file still sits inside.
func TestRemoveFolder(t *testing.T) {
	s := newTestStore(t)
	id := newShareWithFiles(t, s, map[string]string{"a.txt": "a", "docs/b.txt": "b"})
	for _, rel := range []string{"empty", "empty/deeper", "keep", "docs/drafts"} {
		if _, err := s.AddFolder(id, rel); err != nil {
			t.Fatal(err)
		}
	}
	sh, err := s.RemoveFolder(id, "empty")
	if err != nil {
		t.Fatal(err)
	}
	if len(sh.Folders) != 2 || sh.Folders[0] != "docs/drafts" || sh.Folders[1] != "keep" {
		t.Fatalf("folders after remove = %v", sh.Folders)
	}
	if _, err := s.RemoveFolder(id, "docs"); !errors.Is(err, ErrFolderNotEmpty) {
		t.Errorf("folder holding a file: %v, want ErrFolderNotEmpty", err)
	}
	if _, err := s.RemoveFolder(id, "docs/drafts"); err != nil {
		t.Errorf("empty explicit folder beside a file: %v", err)
	}
	if _, err := s.RemoveFolder(id, "docs"); !errors.Is(err, ErrFolderNotEmpty) {
		t.Errorf("a folder files imply is not a record: %v, want ErrFolderNotEmpty", err)
	}
	if _, err := s.RemoveFolder(id, "never"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown folder: %v, want ErrNotFound", err)
	}
	if _, err := s.RemoveFolder(id, "../x"); !errors.Is(err, ErrBadPath) {
		t.Errorf("unclean path: %v", err)
	}
}

// A file deleted out of an explicit folder leaves the folder; a file
// uploaded into one adds no record.
func TestExplicitFoldersSurviveFileChanges(t *testing.T) {
	s := newTestStore(t)
	id := newShareWithFiles(t, s, map[string]string{"a.txt": "a"})
	if _, err := s.AddFolder(id, "drafts"); err != nil {
		t.Fatal(err)
	}
	addFile(t, s, id, "drafts/note.txt", "n")
	sh, _ := s.Get(id)
	if len(sh.Folders) != 1 || sh.Folders[0] != "drafts" {
		t.Fatalf("upload changed the records: %v", sh.Folders)
	}
	if _, err := s.RemoveFiles(id, []string{"drafts/note.txt"}); err != nil {
		t.Fatal(err)
	}
	sh, _ = s.Get(id)
	if len(sh.Folders) != 1 || sh.Folders[0] != "drafts" {
		t.Fatalf("delete removed the record: %v", sh.Folders)
	}
}

// A share whose only content is explicit folders is a share being built,
// not an abandoned one.
func TestSweepKeepsAFoldersOnlyShare(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "later"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFolder(sh.ID, "drafts"); err != nil {
		t.Fatal(err)
	}
	if n, err := s.SweepEmpty(0); err != nil || n != 0 {
		t.Fatalf("sweep removed %d shares (%v), want 0", n, err)
	}
	if _, err := s.Get(sh.ID); err != nil {
		t.Fatalf("folders-only share was swept: %v", err)
	}
}
