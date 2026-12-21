package metadb

import (
	"errors"
	"testing"
)

// A replace-all removes every other file, so it is held to Edit as the
// grant stands when it runs: Edit taken away while the upload was in flight
// leaves a holder of Add alone refused, at the commit and at the replace.
func TestAReplaceAllIsHeldToEditWhenItRuns(t *testing.T) {
	db, s := sharingServer(t)
	for _, p := range []string{"one.txt", "two.txt"} {
		if _, err := db.CommitFile(CommitInput{ShareID: s.ID, Path: p, Size: 1}); err != nil {
			t.Fatal(err)
		}
	}
	put(t, db, s.ID, by("alice"), person("bob", Rights{Add: true}))
	// What the request read at its start, before Edit was taken away.
	held := Rights{Add: true, Edit: true}.HeldBy("bob")
	if _, err := db.DeclareFileAs(s.ID, "new.txt", 1, &held); err != nil {
		t.Fatalf("declare: %v", err)
	}
	if _, err := db.CommitFile(CommitInput{ShareID: s.ID, Path: "new.txt", Size: 1, ReplaceAll: true, Rights: &held}); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("a replace-all commit by a holder of Add alone = %v, want not allowed", err)
	}
	if _, err := db.CommitFile(CommitInput{ShareID: s.ID, Path: "new.txt", Size: 1, Rights: &held}); err != nil {
		t.Fatalf("the plain commit of a new file by a holder of Add: %v", err)
	}
	if _, err := db.ReplaceAllAs(s.ID, "new.txt", &held, true); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("a replace-all by a holder of Add alone = %v, want not allowed", err)
	}
	if d, err := db.Share(s.ID); err != nil || len(d.Files) != 3 {
		t.Fatalf("%d files left, %v; want the two there before and the new one", len(d.Files), err)
	}
	// With Edit, and for the owner, it goes through.
	put(t, db, s.ID, by("alice"), person("bob", Rights{Add: true, Edit: true}))
	if d, err := db.ReplaceAllAs(s.ID, "new.txt", &held, true); err != nil || len(d.Files) != 1 {
		t.Fatalf("a replace-all by a holder of Edit: %d files, %v", len(d.Files), err)
	}
}
