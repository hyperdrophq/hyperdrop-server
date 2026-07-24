package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func backdate(t *testing.T, s *Store, id string, age time.Duration) {
	t.Helper()
	sh, err := s.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	sh.CreatedAt = time.Now().Add(-age).UTC().Truncate(time.Second)
	if err := s.writeMeta(sh); err != nil {
		t.Fatal(err)
	}
}

func TestSweepEmptyMatrix(t *testing.T) {
	s, _ := New(t.TempDir())
	grace := time.Hour

	oldEmpty, _ := s.CreateShare(CreateOptions{Name: "old-empty"})
	backdate(t, s, oldEmpty.ID, 2*time.Hour)

	freshEmpty, _ := s.CreateShare(CreateOptions{Name: "fresh-empty"}) // inside grace

	withFile, _ := s.CreateShare(CreateOptions{Name: "has-file"})
	s.AddFile(withFile.ID, "f.txt", strings.NewReader("x"), -1)
	backdate(t, s, withFile.ID, 2*time.Hour)

	activePart, _ := s.CreateShare(CreateOptions{Name: "uploading"})
	backdate(t, s, activePart.ID, 2*time.Hour)
	part := filepath.Join(s.shareDir(activePart.ID), "files", "big.bin.part")
	os.WriteFile(part, []byte("partial"), 0o644) // fresh mtime = in-flight

	stalePart, _ := s.CreateShare(CreateOptions{Name: "stale-upload"})
	backdate(t, s, stalePart.ID, 3*time.Hour)
	part2 := filepath.Join(s.shareDir(stalePart.ID), "files", "dead.bin.part")
	os.WriteFile(part2, []byte("partial"), 0o644)
	old := time.Now().Add(-2 * time.Hour)
	os.Chtimes(part2, old, old)

	n, err := s.SweepEmpty(grace)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("swept %d, want 2 (oldEmpty + stalePart)", n)
	}
	for id, want := range map[string]bool{
		oldEmpty.ID: false, freshEmpty.ID: true, withFile.ID: true,
		activePart.ID: true, stalePart.ID: false,
	} {
		_, err := s.Get(id)
		if exists := err == nil; exists != want {
			t.Errorf("share %s exists=%v, want %v", id, exists, want)
		}
	}
}

func TestSweepEmptyIgnoresPendingOnlyManifest(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Files: []PendingFile{{Path: "a.txt", Size: 5}}})
	if err != nil {
		t.Fatal(err)
	}
	// Backdate creation past the grace window (same technique as the
	// existing sweep tests — rewrite meta.json's CreatedAt).
	sh.CreatedAt = sh.CreatedAt.Add(-2 * time.Hour)
	if err := s.writeMeta(sh); err != nil {
		t.Fatal(err)
	}
	n, err := s.SweepEmpty(time.Hour)
	if err != nil || n != 1 {
		t.Fatalf("pending-only share must be swept: n=%d err=%v", n, err)
	}
}
