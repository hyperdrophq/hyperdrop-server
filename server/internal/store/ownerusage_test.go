package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newOwnerStore(t *testing.T) *Store {
	t.Helper()
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func addFile(t *testing.T, s *Store, id, rel, content string) {
	t.Helper()
	if _, err := s.AddFile(id, rel, strings.NewReader(content), int64(len(content))); err != nil {
		t.Fatal(err)
	}
}

func TestOwnerPersistsAndDefaults(t *testing.T) {
	s := newOwnerStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(sh.ID)
	if err != nil || got.Owner != "alice" {
		t.Fatalf("owner: %v %q", err, got.Owner)
	}
	// No owner at create → admin.
	sh2, _ := s.CreateShare(CreateOptions{Name: "y"})
	if got, _ := s.Get(sh2.ID); got.Owner != "admin" {
		t.Fatalf("default owner: %q", got.Owner)
	}
}

func TestLegacyMetaWithoutOwnerReadsAdmin(t *testing.T) {
	s := newOwnerStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	// Simulate a pre-1.6 meta.json: strip the owner field.
	metaPath := filepath.Join(s.shareDir(sh.ID), "meta.json")
	data, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	stripped := strings.Replace(string(data), `"owner": "alice",`, "", 1)
	if stripped == string(data) {
		t.Fatalf("test setup: owner field not found in %s", data)
	}
	if err := os.WriteFile(metaPath, []byte(stripped), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Get(sh.ID); got.Owner != "admin" {
		t.Fatalf("legacy meta owner: %q", got.Owner)
	}
}

func TestOwnerUsageLifecycle(t *testing.T) {
	s := newOwnerStore(t)
	a, _ := s.CreateShare(CreateOptions{Name: "a", Owner: "alice"})
	b, _ := s.CreateShare(CreateOptions{Name: "b", Owner: "bob"})

	addFile(t, s, a.ID, "one.txt", "12345")     // alice 5
	addFile(t, s, a.ID, "two.txt", "1234567")   // alice 12
	addFile(t, s, b.ID, "big.bin", "0123456789") // bob 10

	if used, n := s.OwnerUsage("alice"); used != 12 || n != 1 {
		t.Fatalf("alice: used=%d shares=%d", used, n)
	}
	if used, n := s.OwnerUsage("bob"); used != 10 || n != 1 {
		t.Fatalf("bob: used=%d shares=%d", used, n)
	}

	// Re-upload replaces, not adds.
	addFile(t, s, a.ID, "one.txt", "123")
	if used, _ := s.OwnerUsage("alice"); used != 10 {
		t.Fatalf("after replace: used=%d, want 10", used)
	}

	a2, _ := s.CreateShare(CreateOptions{Name: "a2", Owner: "alice"})
	addFile(t, s, a2.ID, "x", "1")
	if used, n := s.OwnerUsage("alice"); used != 11 || n != 2 {
		t.Fatalf("two shares: used=%d shares=%d", used, n)
	}

	if err := s.Delete(a.ID); err != nil {
		t.Fatal(err)
	}
	if used, n := s.OwnerUsage("alice"); used != 1 || n != 1 {
		t.Fatalf("after delete: used=%d shares=%d", used, n)
	}
	if used, n := s.OwnerUsage("nobody"); used != 0 || n != 0 {
		t.Fatalf("unknown owner: used=%d shares=%d", used, n)
	}
}

func TestPendingManifestNotCounted(t *testing.T) {
	s := newOwnerStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "m", Owner: "alice",
		Files: []PendingFile{{Path: "doc.pdf", Size: 1000}}})
	if err != nil {
		t.Fatal(err)
	}
	if used, _ := s.OwnerUsage("alice"); used != 0 {
		t.Fatalf("pending counted: %d", used)
	}
	addFile(t, s, sh.ID, "doc.pdf", "abc")
	if used, _ := s.OwnerUsage("alice"); used != 3 {
		t.Fatalf("committed: %d", used)
	}
}

func TestBuildOwnerIndex(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.CreateShare(CreateOptions{Name: "a", Owner: "alice"})
	addFile(t, s, a.ID, "one.txt", "12345")
	b, _ := s.CreateShare(CreateOptions{Name: "b", Owner: "bob"})
	addFile(t, s, b.ID, "two.txt", "1234")

	// A fresh Store over the same data knows nothing until the index builds.
	s2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if used, _ := s2.OwnerUsage("alice"); used != 0 {
		t.Fatalf("index pre-populated? %d", used)
	}
	if err := s2.BuildOwnerIndex(); err != nil {
		t.Fatal(err)
	}
	if used, n := s2.OwnerUsage("alice"); used != 5 || n != 1 {
		t.Fatalf("alice after build: %d/%d", used, n)
	}
	if used, n := s2.OwnerUsage("bob"); used != 4 || n != 1 {
		t.Fatalf("bob after build: %d/%d", used, n)
	}
}
