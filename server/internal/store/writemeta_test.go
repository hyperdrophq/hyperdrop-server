package store

import (
	"os"
	"path/filepath"
	"testing"
)

// writeMeta used to derive its destination from sh.ID — a value that arrives
// from the CONTENT of a meta.json rather than from the caller's validated
// request. Anything that could bend sh.ID therefore chose which share (or
// which directory on the disk) got overwritten.
func TestWriteMetaRefusesAShareNamingAnotherID(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "mine"})
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	victim, err := s.CreateShare(CreateOptions{Name: "victim"})
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}

	forged := sh
	forged.ID = victim.ID
	forged.Name = "pwned"
	if err := s.writeMeta(sh.ID, forged); err == nil {
		t.Fatal("writeMeta accepted a share whose ID differs from the target")
	}

	got, err := s.Get(victim.ID)
	if err != nil {
		t.Fatalf("Get(victim): %v", err)
	}
	if got.Name != "victim" {
		t.Errorf("victim share name = %q, want victim — it was overwritten", got.Name)
	}
}

func TestWriteMetaRefusesATraversingID(t *testing.T) {
	s := newTestStore(t)
	// The destination must already exist, or writeFileSync fails for the
	// mundane reason and the test would pass without the ID guard doing
	// anything — it has to be the guard that refuses, not ENOENT.
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(filepath.Join(s.dataDir, "shares"), outside)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.writeMeta(rel, Share{ID: rel, Name: "pwned"}); err == nil {
		t.Fatal("writeMeta accepted a traversing share ID")
	}
	if _, err := os.Stat(filepath.Join(outside, "meta.json")); err == nil {
		t.Error("writeMeta wrote meta.json outside the data directory")
	}
}
