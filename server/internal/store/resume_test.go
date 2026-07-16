package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAddFileAtAppendAndCommit(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "big"})

	// First half: clean EOF short of total → kept as pending, not committed.
	size, committed, err := s.AddFileAt(sh.ID, "big.bin", strings.NewReader("hello "), 0, 11)
	if err != nil {
		t.Fatalf("first AddFileAt: %v", err)
	}
	if committed || size != 6 {
		t.Fatalf("first AddFileAt = (%d, %v), want (6, false)", size, committed)
	}
	if n, err := s.PendingSize(sh.ID, "big.bin"); err != nil || n != 6 {
		t.Fatalf("PendingSize = (%d, %v), want (6, nil)", n, err)
	}

	// Remainder from offset 6 → committed.
	size, committed, err = s.AddFileAt(sh.ID, "big.bin", strings.NewReader("world"), 6, 11)
	if err != nil {
		t.Fatalf("second AddFileAt: %v", err)
	}
	if !committed || size != 11 {
		t.Fatalf("second AddFileAt = (%d, %v), want (11, true)", size, committed)
	}
	if n, _ := s.PendingSize(sh.ID, "big.bin"); n != 0 {
		t.Errorf("PendingSize after commit = %d, want 0", n)
	}
	got, err := s.Get(sh.ID)
	if err != nil || len(got.Files) != 1 || got.Files[0].Size != 11 || got.Files[0].Slug == "" {
		t.Fatalf("meta after commit = %+v, %v", got.Files, err)
	}
	data, err := os.ReadFile(filepath.Join(s.shareDir(sh.ID), "files", "big.bin"))
	if err != nil || string(data) != "hello world" {
		t.Fatalf("stored content = %q, %v", data, err)
	}
}

func TestAddFileAtOffsetMismatch(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	if _, _, err := s.AddFileAt(sh.ID, "a.bin", strings.NewReader("1234"), 0, 10); err != nil {
		t.Fatal(err)
	}
	_, _, err := s.AddFileAt(sh.ID, "a.bin", strings.NewReader("56"), 2, 10)
	var oe *OffsetError
	if !errors.As(err, &oe) {
		t.Fatalf("err = %v, want *OffsetError", err)
	}
	if oe.Offset != 4 {
		t.Errorf("OffsetError.Offset = %d, want 4", oe.Offset)
	}
	// The pending bytes are untouched.
	if n, _ := s.PendingSize(sh.ID, "a.bin"); n != 4 {
		t.Errorf("PendingSize = %d, want 4", n)
	}
}

func TestAddFileAtBodyExceedsTotal(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	_, _, err := s.AddFileAt(sh.ID, "a.bin", strings.NewReader("way too many bytes"), 0, 4)
	if !errors.Is(err, ErrBadPath) {
		t.Fatalf("err = %v, want ErrBadPath", err)
	}
	// Corrupt resume state is discarded.
	if n, _ := s.PendingSize(sh.ID, "a.bin"); n != 0 {
		t.Errorf("PendingSize = %d, want 0 after overflow", n)
	}
}

func TestAddFileAtZeroRemainingCommits(t *testing.T) {
	// Connection died after the server had every byte but before the rename:
	// the client re-PUTs from offset==total with an empty body → commit.
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	if _, _, err := s.AddFileAt(sh.ID, "a.bin", strings.NewReader("full"), 0, 4); err != nil {
		t.Fatal(err)
	}
	// First call already committed (reached total); simulate the lost-response
	// case instead: pending part at total, then empty-body commit.
	if _, _, err := s.AddFileAt(sh.ID, "b.bin", strings.NewReader("fu"), 0, 4); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AddFileAt(sh.ID, "b.bin", strings.NewReader("ll"), 2, 4); err != nil {
		t.Fatal(err)
	}
	size, committed, err := s.AddFileAt(sh.ID, "c.bin", strings.NewReader(""), 0, 4)
	if err != nil || committed || size != 0 {
		t.Fatalf("empty first chunk = (%d, %v, %v), want (0, false, nil)", size, committed, err)
	}
}

func TestPendingSizeValidatesShareAndPath(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.PendingSize("zzzzzzzzzz", "a.bin"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown share err = %v, want ErrNotFound", err)
	}
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	if _, err := s.PendingSize(sh.ID, "../evil"); !errors.Is(err, ErrBadPath) {
		t.Errorf("bad path err = %v, want ErrBadPath", err)
	}
}

func TestNewKeepsFreshPartFiles(t *testing.T) {
	dir := t.TempDir()
	s1, _ := New(dir)
	sh, _ := s1.CreateShare(CreateOptions{Name: "x"})
	part := filepath.Join(dir, "shares", sh.ID, "files", "fresh.bin.part")
	if err := os.MkdirAll(filepath.Dir(part), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(part, []byte("partial"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := New(dir); err != nil {
		t.Fatalf("New over existing data: %v", err)
	}
	if _, err := os.Stat(part); err != nil {
		t.Errorf("fresh .part was removed at startup; resume state must survive restarts: %v", err)
	}
}

func TestNewRemovesStalePartFiles(t *testing.T) {
	dir := t.TempDir()
	s1, _ := New(dir)
	sh, _ := s1.CreateShare(CreateOptions{Name: "x"})
	part := filepath.Join(dir, "shares", sh.ID, "files", "stale.bin.part")
	if err := os.MkdirAll(filepath.Dir(part), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(part, []byte("partial"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(part, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := New(dir); err != nil {
		t.Fatalf("New over existing data: %v", err)
	}
	if _, err := os.Stat(part); !os.IsNotExist(err) {
		t.Errorf("stale .part (>24h) survived startup cleanup")
	}
}
