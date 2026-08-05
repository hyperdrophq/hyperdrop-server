package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A share ID becomes a directory name. Go's ServeMux hands a route wildcard
// its percent-DECODED value, so `{id}` can arrive holding a slash or a dot
// segment — which is why every one of these must be refused at the store,
// not merely at whichever handler happened to remember.

func TestGetRejectsTraversalID(t *testing.T) {
	s := newTestStore(t)
	for _, id := range []string{"../../etc", "..", "a/b", "../secret", ""} {
		if _, err := s.Get(id); !errors.Is(err, ErrNotFound) {
			t.Errorf("Get(%q) error = %v, want ErrNotFound", id, err)
		}
	}
}

// The attack this closes: an authenticated user uploads a meta.json into
// their OWN share's files/ directory, then addresses `<id>/files` as a
// share. Every ownership and password check downstream then reads the
// attacker's own JSON.
func TestGetRejectsForgedMetaPlantedInFilesDir(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "mine"})
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	forged := `{"id":"VICTIMSHR1","name":"pwned","owner":"attacker","passwordGen":0}`
	if _, err := s.AddFile(sh.ID, "meta.json", strings.NewReader(forged), int64(len(forged)), CommitMeta{}); err != nil {
		t.Fatalf("AddFile: %v", err)
	}
	if _, err := s.Get(sh.ID + "/files"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(%q) error = %v, want ErrNotFound", sh.ID+"/files", err)
	}
}

// Defence in depth for the same attack: even reached by some other route, a
// meta.json may never name a share other than the directory holding it —
// otherwise writeMeta, the access cookie and serveStoredFile all act on the
// ID the file claims rather than the one the caller asked for.
func TestGetRejectsMetaNamingAnotherShare(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "mine"})
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	meta := filepath.Join(s.dataDir, "shares", sh.ID, "meta.json")
	if err := os.WriteFile(meta, []byte(`{"id":"VICTIMSHR1","name":"pwned"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(sh.ID); err == nil {
		t.Error("Get accepted a meta.json naming a different share")
	}
}

func TestFilePathRejectsTraversalID(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.FilePath("../../etc", "passwd"); err == nil {
		t.Error("FilePath accepted a traversing share ID")
	}
}
