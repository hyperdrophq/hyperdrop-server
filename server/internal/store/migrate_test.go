package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadOnlyFlag(t *testing.T) {
	s := newTestStore(t)
	if s.ReadOnly() {
		t.Fatal("a fresh store must not be read-only")
	}
	s.SetReadOnly(true)
	if !s.ReadOnly() {
		t.Fatal("SetReadOnly(true) did not take")
	}
	s.SetReadOnly(false)
	if s.ReadOnly() {
		t.Fatal("SetReadOnly(false) did not take")
	}
}

func TestImportingSuspendsEmptySweep(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "empty", Owner: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	// Age it past the grace period so the sweeper would otherwise take it.
	sh.CreatedAt = time.Now().Add(-2 * time.Hour)
	if err := s.writeMeta(sh.ID, sh); err != nil {
		t.Fatal(err)
	}

	s.SetImporting(true)
	n, err := s.SweepEmpty(time.Hour)
	if err != nil || n != 0 {
		t.Fatalf("importing: SweepEmpty = %d, %v; want 0, nil", n, err)
	}
	if _, err := s.Get(sh.ID); err != nil {
		t.Fatalf("share was swept while importing: %v", err)
	}

	s.SetImporting(false)
	if n, err = s.SweepEmpty(time.Hour); err != nil || n != 1 {
		t.Fatalf("not importing: SweepEmpty = %d, %v; want 1, nil", n, err)
	}
}

func TestImportingSuspendsBlobGC(t *testing.T) {
	s := newTestStore(t)
	// An orphan blob: nlink == 1, exactly what GCBlobs reclaims.
	dir := filepath.Join(s.dataDir, "blobs", "ab")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(dir, "abcdef")
	if err := os.WriteFile(orphan, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	s.blobsDirty.Store(true)

	s.SetImporting(true)
	if n, err := s.GCBlobs(); err != nil || n != 0 {
		t.Fatalf("importing: GCBlobs = %d, %v; want 0, nil", n, err)
	}
	if _, err := os.Stat(orphan); err != nil {
		t.Fatalf("blob GC ran while importing: %v", err)
	}

	s.SetImporting(false)
	if n, err := s.GCBlobs(); err != nil || n != 1 {
		t.Fatalf("not importing: GCBlobs = %d, %v; want 1, nil", n, err)
	}
}
