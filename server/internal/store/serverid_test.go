package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestServerIDStableForAVolume(t *testing.T) {
	dir := t.TempDir()
	s1, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	id := s1.ServerID()
	if id == "" {
		t.Fatal("ServerID is empty")
	}
	if s1.ServerID() != id {
		t.Fatal("ServerID not stable across calls on one store")
	}
	// Reopening the same data volume yields the same identity (it survives
	// restarts/redeploys, like the secret it derives from).
	s2, err := New(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if s2.ServerID() != id {
		t.Fatalf("ServerID changed on reopen: %q != %q", s2.ServerID(), id)
	}
}

func TestServerIDDiffersPerVolume(t *testing.T) {
	a, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	b, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if a.ServerID() == b.ServerID() {
		t.Fatal("distinct data volumes produced the same ServerID")
	}
}

// The ID is derived from the secret but must not leak it verbatim.
func TestServerIDIsNotTheSecret(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	secret, err := os.ReadFile(filepath.Join(dir, "secret"))
	if err != nil {
		t.Fatalf("read secret: %v", err)
	}
	if s.ServerID() == string(secret) {
		t.Fatal("ServerID equals the raw secret")
	}
}
