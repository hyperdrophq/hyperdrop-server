package metadb

import (
	"errors"
	"strings"
	"testing"
)

func paths(t *testing.T, db *DB, id string) string {
	t.Helper()
	d, err := db.Share(id)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range d.Files {
		out = append(out, f.Path)
	}
	for _, p := range d.Folders {
		out = append(out, p+"/")
	}
	return strings.Join(out, ",")
}

// On a volume that folds case, a relpath takes the spelling the share
// already holds for every prefix it folds onto, so two rows never name one
// file and a folder is spelled one way.
func TestAFoldingStoreSpellsAPathTheWayTheShareHoldsIt(t *testing.T) {
	db := openTest(t)
	db.SetFoldCase(true)
	mustUser(t, db, "alice")
	sh := mustShare(t, db, CreateOptions{Name: "s", Owner: "alice", Files: []PendingFile{{Path: "Docs/Report.pdf", Size: 1}}})
	for rel, want := range map[string]string{
		"docs/report.PDF": "Docs/Report.pdf",
		"DOCS/new.txt":    "Docs/new.txt",
		"other/a.txt":     "other/a.txt",
	} {
		got, err := db.Spelling(sh.ID, rel, "")
		if err != nil || got != want {
			t.Errorf("Spelling(%q) = %q, %v, want %q", rel, got, err, want)
		}
	}
	if f, err := db.DeclareFile(sh.ID, "docs/REPORT.pdf", 1); err != nil || f.Path != "Docs/Report.pdf" {
		t.Fatalf("declare = %+v, %v", f, err)
	}
	if f, err := db.CommitFile(CommitInput{ShareID: sh.ID, Path: "DOCS/report.pdf", Size: 1}); err != nil || f.Path != "Docs/Report.pdf" {
		t.Fatalf("commit = %+v, %v", f, err)
	}
	if f, err := db.CommitFile(CommitInput{ShareID: sh.ID, Path: "docs/new.txt", Size: 1}); err != nil || f.Path != "Docs/new.txt" {
		t.Fatalf("commit new = %+v, %v", f, err)
	}
	if _, err := db.CommitFile(CommitInput{ShareID: sh.ID, Path: "docs/NEW.txt", Size: 1, Anonymous: true}); err == nil {
		t.Fatal("an anonymous commit replaced a file by case")
	}
	if got := paths(t, db, sh.ID); got != "Docs/Report.pdf,Docs/new.txt" {
		t.Fatalf("paths = %s", got)
	}
	if _, err := db.AddFolder(sh.ID, "DOCS"); !errors.Is(err, ErrPathTaken) {
		t.Fatalf("folder DOCS = %v, want ErrPathTaken", err)
	}
	if _, err := db.MoveEntries(sh.ID, "Docs/new.txt", "docs/report.pdf"); !errors.Is(err, ErrPathTaken) {
		t.Fatalf("move onto a file by case = %v, want ErrPathTaken", err)
	}
	if _, err := db.MoveEntries(sh.ID, "Docs", "docs/Sub"); !errors.Is(err, ErrIntoItself) {
		t.Fatalf("move into itself by case = %v, want ErrIntoItself", err)
	}
	if _, err := db.MoveEntries(sh.ID, "Docs/new.txt", "Docs/NEW.txt"); err != nil {
		t.Fatalf("a case-only rename = %v", err)
	}
	if got := paths(t, db, sh.ID); got != "Docs/NEW.txt,Docs/Report.pdf" {
		t.Fatalf("paths after the rename = %s", got)
	}
	if _, err := db.CreateShare(CreateOptions{Name: "t", Owner: "alice",
		Files: []PendingFile{{Path: "a.txt", Size: 1}, {Path: "A.TXT", Size: 1}}}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("a manifest of a.txt and A.TXT = %v, want ErrBadRequest", err)
	}
}

// PathsHeld answers which candidates a row holds, folded on a volume that
// folds case and exact on one that does not.
func TestPathsHeldFoldsWhenTheStoreDoes(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	sh := mustShare(t, db, CreateOptions{Name: "in", Owner: "alice", Inbox: true})
	for _, p := range []string{"report.pdf", "Report 2.pdf"} {
		if _, err := db.DeclareFile(sh.ID, p, 1); err != nil {
			t.Fatal(err)
		}
	}
	candidates := []string{"REPORT.pdf", "report 2.pdf", "report 3.pdf"}
	for _, folds := range []bool{false, true} {
		db.SetFoldCase(folds)
		got, err := db.PathsHeld(sh.ID, candidates)
		if err != nil {
			t.Fatal(err)
		}
		if got["REPORT.pdf"] != folds || got["report 2.pdf"] != folds || got["report 3.pdf"] {
			t.Errorf("folds=%v: held %v", folds, got)
		}
		one, err := db.PathsHeld(sh.ID, []string{"Report.PDF"})
		if err != nil || one["Report.PDF"] != folds {
			t.Errorf("folds=%v: one candidate held %v, %v", folds, one, err)
		}
		exact, err := db.PathsHeld(sh.ID, []string{"report.pdf", "Report 2.pdf"})
		if err != nil || !exact["report.pdf"] || !exact["Report 2.pdf"] {
			t.Errorf("folds=%v: exact names held %v, %v", folds, exact, err)
		}
	}
}

// A store that does not fold keeps names that differ only in case apart.
func TestAStoreThatDoesNotFoldKeepsCaseApart(t *testing.T) {
	db := openTest(t)
	mustUser(t, db, "alice")
	sh := mustShare(t, db, CreateOptions{Name: "s", Owner: "alice",
		Files: []PendingFile{{Path: "a.txt", Size: 1}, {Path: "A.txt", Size: 1}}})
	if _, err := db.AddFolder(sh.ID, "Docs"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddFolder(sh.ID, "docs"); err != nil {
		t.Fatal(err)
	}
	if got, err := db.Spelling(sh.ID, "A.TXT", ""); err != nil || got != "A.TXT" {
		t.Fatalf("Spelling = %q, %v", got, err)
	}
	if got := paths(t, db, sh.ID); got != "A.txt,a.txt,Docs/,docs/" {
		t.Fatalf("paths = %s", got)
	}
}
