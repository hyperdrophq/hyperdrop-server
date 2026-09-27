package metadb

import (
	"errors"
	"testing"
)

func TestFoldersAreRecordsWithACapAndAnEmptinessRule(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice"})
	commit(t, db, d.ID, "docs/a.txt", 1)
	got, err := db.AddFolder(d.ID, "empty")
	if err != nil || len(got.Folders) != 1 {
		t.Fatalf("add: %v, %v", got.Folders, err)
	}
	if _, err := db.AddFolder(d.ID, "empty"); !errors.Is(err, ErrPathTaken) {
		t.Fatalf("re-adding: %v", err)
	}
	if _, err := db.AddFolder(d.ID, "docs/a.txt"); !errors.Is(err, ErrPathTaken) {
		t.Fatalf("folder at a file: %v", err)
	}
	if _, err := db.AddFolder(d.ID, "docs/a.txt/under"); !errors.Is(err, ErrPathTaken) {
		t.Fatalf("folder beneath a file: %v", err)
	}
	if _, err := db.AddFolder(d.ID, "../x"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("bad path: %v", err)
	}
	if _, err := db.AddFolder(d.ID, "docs"); !errors.Is(err, ErrPathTaken) {
		t.Fatalf("a folder over an existing tree: %v", err)
	}
	if _, err := db.AddFolder(d.ID, "kept/inner"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddFolder(d.ID, "kept"); !errors.Is(err, ErrPathTaken) {
		t.Fatalf("a folder over a folder record beneath it: %v", err)
	}
	if _, err := db.RemoveFolder(d.ID, "docs"); !errors.Is(err, ErrFolderNotEmpty) {
		t.Fatalf("remove non-empty: %v", err)
	}
	if got, err = db.RemoveFolder(d.ID, "empty"); err != nil || len(got.Folders) != 1 {
		t.Fatalf("remove: %v, %v", got.Folders, err)
	}
	if _, err := db.RemoveFolder(d.ID, "empty"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("remove absent: %v", err)
	}
	for i := 0; i < MaxFolders-1; i++ {
		if _, err := db.AddFolder(d.ID, "f/"+string(rune('a'+i%26))+string(rune('a'+(i/26)%26))+string(rune('a'+(i/676)%26))); err != nil {
			t.Fatalf("folder %d: %v", i, err)
		}
	}
	if _, err := db.AddFolder(d.ID, "one-too-many"); !errors.Is(err, ErrTooManyFolders) {
		t.Fatalf("cap: %v", err)
	}
}

// TestRemoveFolderTakesTheWholeSubtree pins that a folder is removable
// whether it has a record of its own or exists only through its children.
func TestRemoveFolderTakesTheWholeSubtree(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	d := mustShare(t, db, CreateOptions{Name: "x", Owner: "alice"})
	if _, err := db.AddFolder(d.ID, "a/b"); err != nil {
		t.Fatal(err)
	}
	got, err := db.RemoveFolder(d.ID, "a")
	if err != nil || len(got.Folders) != 0 {
		t.Fatalf("child only: %v, %v", got.Folders, err)
	}
	for _, rel := range []string{"a", "a/b", "a/b/c", "ab"} {
		if _, err := db.AddFolder(d.ID, rel); err != nil {
			t.Fatal(err)
		}
	}
	got, err = db.RemoveFolder(d.ID, "a")
	if err != nil || len(got.Folders) != 1 || got.Folders[0] != "ab" {
		t.Fatalf("subtree: %v, %v", got.Folders, err)
	}
	if _, err := db.RemoveFolder(d.ID, "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("nothing left: %v", err)
	}
}
