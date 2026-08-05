package store

import (
	"strings"
	"testing"
)

func TestCreateShareWithManifest(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "docs", Files: []PendingFile{
		{Path: "report.pdf", Size: 1234},
		{Path: "img/photo.jpg", Size: 99},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(sh.Files) != 2 {
		t.Fatalf("want 2 pending entries, got %d", len(sh.Files))
	}
	for _, f := range sh.Files {
		if !f.Pending {
			t.Errorf("%s: want Pending=true", f.Path)
		}
		if f.Slug == "" || len(f.Slug) != 36 {
			t.Errorf("%s: want minted UUID slug, got %q", f.Path, f.Slug)
		}
		if f.SHA256 != "" {
			t.Errorf("%s: pending entry must have no hash", f.Path)
		}
	}
	if sh.Files[0].Size != 1234 {
		t.Errorf("declared size not recorded: %d", sh.Files[0].Size)
	}
	if !strings.HasPrefix(sh.Files[0].Mime, "application/pdf") {
		t.Errorf("extension mime guess missing: %q", sh.Files[0].Mime)
	}
	if sh.HasCommitted() {
		t.Error("nothing committed yet")
	}
	if !sh.AnyPending() {
		t.Error("AnyPending must be true")
	}
}

func TestCreateShareManifestValidation(t *testing.T) {
	s := newTestStore(t)
	for _, bad := range []CreateOptions{
		{Files: []PendingFile{{Path: "../evil", Size: 1}}},
		{Files: []PendingFile{{Path: ".", Size: 1}}},
		{Files: []PendingFile{{Path: "a.txt", Size: -1}}},
		{Files: []PendingFile{{Path: "a.txt", Size: 1}, {Path: "a.txt", Size: 2}}}, // duplicate
	} {
		if _, err := s.CreateShare(bad); err == nil {
			t.Errorf("CreateShare(%+v): want error, got nil", bad)
		}
	}
	// A failed create must not leave a share behind.
	shares, _ := s.List()
	if len(shares) != 0 {
		t.Fatalf("failed creates left %d shares", len(shares))
	}
}

func TestCommitClearsPendingKeepsSlug(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Files: []PendingFile{{Path: "a.txt", Size: 5}}})
	if err != nil {
		t.Fatal(err)
	}
	preSlug := sh.Files[0].Slug
	entry, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("hello"), 5, CommitMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if entry.Slug != preSlug {
		t.Fatalf("slug changed on commit: %q → %q", preSlug, entry.Slug)
	}
	if entry.Pending {
		t.Error("committed entry still pending")
	}
	got, _ := s.Get(sh.ID)
	if len(got.Files) != 1 || got.Files[0].Pending || got.Files[0].SHA256 == "" {
		t.Fatalf("meta not updated: %+v", got.Files)
	}
	if !got.HasCommitted() || got.AnyPending() {
		t.Error("helpers disagree after commit")
	}
}
