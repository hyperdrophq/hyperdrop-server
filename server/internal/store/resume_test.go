package store

import (
	"crypto/sha256"
	"encoding/hex"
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
	entry, committed, err := s.AddFileAt(sh.ID, "big.bin", strings.NewReader("hello "), 0, 11, CommitMeta{})
	if err != nil {
		t.Fatalf("first AddFileAt: %v", err)
	}
	if committed || entry.Size != 6 {
		t.Fatalf("first AddFileAt = (%d, %v), want (6, false)", entry.Size, committed)
	}
	if n, err := s.PendingSize(sh.ID, "big.bin"); err != nil || n != 6 {
		t.Fatalf("PendingSize = (%d, %v), want (6, nil)", n, err)
	}

	// Remainder from offset 6 → committed.
	entry, committed, err = s.AddFileAt(sh.ID, "big.bin", strings.NewReader("world"), 6, 11, CommitMeta{})
	if err != nil {
		t.Fatalf("second AddFileAt: %v", err)
	}
	if !committed || entry.Size != 11 || entry.Slug == "" {
		t.Fatalf("second AddFileAt = (%+v, %v), want (size 11 + slug, true)", entry, committed)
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
	if _, _, err := s.AddFileAt(sh.ID, "a.bin", strings.NewReader("1234"), 0, 10, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	_, _, err := s.AddFileAt(sh.ID, "a.bin", strings.NewReader("56"), 2, 10, CommitMeta{})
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
	_, _, err := s.AddFileAt(sh.ID, "a.bin", strings.NewReader("way too many bytes"), 0, 4, CommitMeta{})
	if !errors.Is(err, ErrBadRequest) {
		t.Fatalf("err = %v, want ErrBadRequest", err)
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
	if _, _, err := s.AddFileAt(sh.ID, "a.bin", strings.NewReader("full"), 0, 4, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	// First call already committed (reached total); simulate the lost-response
	// case instead: pending part at total, then empty-body commit.
	if _, _, err := s.AddFileAt(sh.ID, "b.bin", strings.NewReader("fu"), 0, 4, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AddFileAt(sh.ID, "b.bin", strings.NewReader("ll"), 2, 4, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	entry, committed, err := s.AddFileAt(sh.ID, "c.bin", strings.NewReader(""), 0, 4, CommitMeta{})
	if err != nil || committed || entry.Size != 0 {
		t.Fatalf("empty first chunk = (%d, %v, %v), want (0, false, nil)", entry.Size, committed, err)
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

// partPath returns the .part path AddFileAt uses for relPath. It asks the
// store rather than rebuilding the path, so a test can never assert against
// a staging layout the code no longer uses.
func partPath(s *Store, id, relPath string) string {
	p, err := s.partPath(id, relPath)
	if err != nil {
		panic(err)
	}
	return p
}

func TestResumableCommitHashAcrossPUTs(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	content := "resume hash correctness body"
	half := len(content) / 2
	sum := sha256.Sum256([]byte(content))
	want := hex.EncodeToString(sum[:])

	if _, _, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader(content[:half]), 0, int64(len(content)), CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	part := partPath(s, sh.ID, "f.bin")
	if _, err := os.Stat(part + partHashExt); err != nil {
		t.Fatalf("digest sidecar missing after partial: %v", err)
	}
	entry, committed, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader(content[half:]), int64(half), int64(len(content)), CommitMeta{})
	if err != nil || !committed {
		t.Fatalf("commit = (%v, %v)", committed, err)
	}
	if entry.SHA256 != want {
		t.Fatalf("committed hash = %q, want %q", entry.SHA256, want)
	}
	// Both the .part and its sidecar are gone after commit.
	for _, p := range []string{part, part + partHashExt} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s survived commit", p)
		}
	}
}

func TestResumableCommitUsesDigestSidecar(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	content := "sidecar-fast-path content!"
	half := len(content) / 2
	if _, _, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader(content[:half]), 0, int64(len(content)), CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	// Rewrite the pending bytes on disk (same length). A commit that
	// re-hashed the .part would record the altered content's hash; the
	// sidecar digest carries the original stream's.
	part := partPath(s, sh.ID, "f.bin")
	if err := os.WriteFile(part, []byte(strings.ToUpper(content[:half])), 0o644); err != nil {
		t.Fatal(err)
	}
	entry, committed, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader(content[half:]), int64(half), int64(len(content)), CommitMeta{})
	if err != nil || !committed {
		t.Fatalf("commit = (%v, %v)", committed, err)
	}
	sum := sha256.Sum256([]byte(content))
	if want := hex.EncodeToString(sum[:]); entry.SHA256 != want {
		t.Fatalf("hash = %q, want the stream digest %q (commit re-read the .part)", entry.SHA256, want)
	}
}

func TestResumableCommitCorruptSidecarFallsBack(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	content := "corrupt sidecar fallback body"
	half := len(content) / 2
	if _, _, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader(content[:half]), 0, int64(len(content)), CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	part := partPath(s, sh.ID, "f.bin")
	if err := os.WriteFile(part+partHashExt, []byte("not a digest state"), 0o644); err != nil {
		t.Fatal(err)
	}
	entry, committed, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader(content[half:]), int64(half), int64(len(content)), CommitMeta{})
	if err != nil || !committed {
		t.Fatalf("commit = (%v, %v)", committed, err)
	}
	// Fallback re-hash from disk still yields the true content hash.
	sum := sha256.Sum256([]byte(content))
	if want := hex.EncodeToString(sum[:]); entry.SHA256 != want {
		t.Fatalf("hash = %q, want %q", entry.SHA256, want)
	}
	if _, err := os.Stat(s.blobPath(entry.SHA256)); err != nil {
		t.Fatalf("blob missing: %v", err)
	}
}

func TestOversizedBodyDiscardsSidecarToo(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	if _, _, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader("1234"), 0, 8, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AddFileAt(sh.ID, "f.bin", strings.NewReader("way past the total"), 4, 8, CommitMeta{}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("err = %v, want ErrBadRequest", err)
	}
	part := partPath(s, sh.ID, "f.bin")
	for _, p := range []string{part, part + partHashExt} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s survived the discard", p)
		}
	}
}

func TestNewCleansOrphanSidecars(t *testing.T) {
	dir := t.TempDir()
	s1, _ := New(dir)
	sh, _ := s1.CreateShare(CreateOptions{Name: "x"})
	filesDir := filepath.Join(dir, "shares", sh.ID, partsDirName)
	if err := os.MkdirAll(filesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-25 * time.Hour)

	// A sidecar with no .part at all, and a stale pair — all three must go.
	orphan := filepath.Join(filesDir, "gone.bin.part.hash")
	stalePart := filepath.Join(filesDir, "old.bin.part")
	for _, p := range []string{orphan, stalePart, stalePart + ".hash"} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(stalePart, old, old); err != nil {
		t.Fatal(err)
	}
	// A fresh pair is live resume state and must survive.
	freshPart := filepath.Join(filesDir, "new.bin.part")
	for _, p := range []string{freshPart, freshPart + ".hash"} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	s2, err := New(dir)
	if err != nil {
		t.Fatalf("New over existing data: %v", err)
	}
	if err := s2.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{orphan, stalePart, stalePart + ".hash"} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s survived startup cleanup", p)
		}
	}
	for _, p := range []string{freshPart, freshPart + ".hash"} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("fresh %s removed at startup: %v", p, err)
		}
	}
}

func TestNewKeepsFreshPartFiles(t *testing.T) {
	dir := t.TempDir()
	s1, _ := New(dir)
	sh, _ := s1.CreateShare(CreateOptions{Name: "x"})
	part := filepath.Join(dir, "shares", sh.ID, partsDirName, "fresh.bin.part")
	if err := os.MkdirAll(filepath.Dir(part), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(part, []byte("partial"), 0o644); err != nil {
		t.Fatal(err)
	}
	s2, err := New(dir)
	if err != nil {
		t.Fatalf("New over existing data: %v", err)
	}
	if err := s2.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(part); err != nil {
		t.Errorf("fresh .part was removed at startup; resume state must survive restarts: %v", err)
	}
}

func TestNewRemovesStalePartFiles(t *testing.T) {
	dir := t.TempDir()
	s1, _ := New(dir)
	sh, _ := s1.CreateShare(CreateOptions{Name: "x"})
	part := filepath.Join(dir, "shares", sh.ID, partsDirName, "stale.bin.part")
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
	s2, err := New(dir)
	if err != nil {
		t.Fatalf("New over existing data: %v", err)
	}
	if err := s2.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(part); !os.IsNotExist(err) {
		t.Errorf("stale .part (>24h) survived startup cleanup")
	}
}
