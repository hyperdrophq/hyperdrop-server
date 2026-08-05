package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func nlink(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("no Stat_t")
	}
	return uint64(st.Nlink)
}

func TestAddFileDedupsIntoBlobs(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	content := "hello dedup world"
	wantHash := sha256.Sum256([]byte(content))
	wantHex := hex.EncodeToString(wantHash[:])

	sh1, _ := s.CreateShare(CreateOptions{Name: "a"})
	sh2, _ := s.CreateShare(CreateOptions{Name: "b"})
	if _, err := s.AddFile(sh1.ID, "f.txt", strings.NewReader(content), -1, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile(sh2.ID, "other.txt", strings.NewReader(content), -1, CommitMeta{}); err != nil {
		t.Fatal(err)
	}

	blob := filepath.Join(dir, "blobs", wantHex[:2], wantHex)
	if got := nlink(t, blob); got != 3 { // blob + two share links
		t.Fatalf("blob nlink = %d, want 3", got)
	}
	got1, _ := s.Get(sh1.ID)
	if got1.Files[0].SHA256 != wantHex {
		t.Fatalf("meta sha256 = %q, want %q", got1.Files[0].SHA256, wantHex)
	}
	// Serving path still reads the original location.
	p, _ := s.FilePath(sh1.ID, "f.txt")
	data, err := os.ReadFile(p)
	if err != nil || string(data) != content {
		t.Fatalf("share file content = %q, %v", data, err)
	}
}

func TestReuploadReplacesLinkKeepsSlug(t *testing.T) {
	s, _ := New(t.TempDir())
	sh, _ := s.CreateShare(CreateOptions{Name: "a"})
	s.AddFile(sh.ID, "f.txt", strings.NewReader("v1"), -1, CommitMeta{})
	before, _ := s.Get(sh.ID)
	s.AddFile(sh.ID, "f.txt", strings.NewReader("v2 longer"), -1, CommitMeta{})
	after, _ := s.Get(sh.ID)
	if after.Files[0].Slug != before.Files[0].Slug {
		t.Fatal("slug changed on re-upload")
	}
	if after.Files[0].SHA256 == before.Files[0].SHA256 {
		t.Fatal("sha256 should change with new content")
	}
	p, _ := s.FilePath(sh.ID, "f.txt")
	if data, _ := os.ReadFile(p); string(data) != "v2 longer" {
		t.Fatalf("content = %q", data)
	}
}

func TestResumableCommitDedups(t *testing.T) {
	s, _ := New(t.TempDir())
	sh1, _ := s.CreateShare(CreateOptions{Name: "a"})
	sh2, _ := s.CreateShare(CreateOptions{Name: "b"})
	content := "resumable content body"
	s.AddFile(sh1.ID, "x", strings.NewReader(content), -1, CommitMeta{})
	// Upload the same content via the offset path in two chunks.
	half := int64(len(content) / 2)
	if _, done, err := s.AddFileAt(sh2.ID, "y", strings.NewReader(content[:half]), 0, int64(len(content)), CommitMeta{}); err != nil || done {
		t.Fatalf("first chunk: done=%v err=%v", done, err)
	}
	_, done, err := s.AddFileAt(sh2.ID, "y", strings.NewReader(content[half:]), half, int64(len(content)), CommitMeta{})
	if err != nil || !done {
		t.Fatalf("second chunk: done=%v err=%v", done, err)
	}
	got1, _ := s.Get(sh1.ID)
	got2, _ := s.Get(sh2.ID)
	if got1.Files[0].SHA256 == "" || got1.Files[0].SHA256 != got2.Files[0].SHA256 {
		t.Fatalf("hashes differ: %q vs %q", got1.Files[0].SHA256, got2.Files[0].SHA256)
	}
	p, _ := s.FilePath(sh2.ID, "y")
	if got := nlink(t, p); got != 3 {
		t.Fatalf("share file nlink = %d, want 3", got)
	}
}

func TestDeleteGCsOrphanedBlobs(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	sh1, _ := s.CreateShare(CreateOptions{Name: "a"})
	sh2, _ := s.CreateShare(CreateOptions{Name: "b"})
	s.AddFile(sh1.ID, "shared.txt", strings.NewReader("both have this"), -1, CommitMeta{})
	s.AddFile(sh2.ID, "shared.txt", strings.NewReader("both have this"), -1, CommitMeta{})
	s.AddFile(sh1.ID, "only1.txt", strings.NewReader("only share one"), -1, CommitMeta{})

	if err := s.Delete(sh1.ID); err != nil {
		t.Fatal(err)
	}
	var left []string
	filepath.Walk(filepath.Join(dir, "blobs"), func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			left = append(left, p)
		}
		return nil
	})
	if len(left) != 1 { // only1's blob gone, shared blob kept (sh2 still links it)
		t.Fatalf("blobs left = %v, want exactly 1", left)
	}
	if got := nlink(t, left[0]); got != 2 {
		t.Fatalf("surviving blob nlink = %d, want 2", got)
	}
}

func TestGCBlobsDirtyFlagSkipsCleanRuns(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	// The startup pass always runs (New leaves the flag set).
	if _, err := s.GCBlobs(); err != nil {
		t.Fatal(err)
	}
	// Plant an orphan; with no delete/replace since the last pass, the
	// periodic run skips the walk and leaves it alone.
	orphan := filepath.Join(dir, "blobs", "ab", "ab"+strings.Repeat("cd", 31))
	if err := os.MkdirAll(filepath.Dir(orphan), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orphan, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if n, err := s.GCBlobs(); err != nil || n != 0 {
		t.Fatalf("clean run = (%d, %v), want (0, nil)", n, err)
	}
	if _, err := os.Stat(orphan); err != nil {
		t.Fatalf("skipped run still removed the orphan: %v", err)
	}
	// Any share deletion marks the store dirty → the next pass collects.
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	if err := s.Delete(sh.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := s.GCBlobs(); err != nil || n != 1 {
		t.Fatalf("dirty run = (%d, %v), want (1, nil)", n, err)
	}
}

func TestLinkExisting(t *testing.T) {
	s, _ := New(t.TempDir())
	sh1, _ := s.CreateShare(CreateOptions{Name: "a"})
	content := "content to be linked"
	s.AddFile(sh1.ID, "orig.txt", strings.NewReader(content), -1, CommitMeta{})
	g1, _ := s.Get(sh1.ID)
	hash := g1.Files[0].SHA256

	sh2, _ := s.CreateShare(CreateOptions{Name: "b"})
	entry, err := s.LinkExisting(sh2.ID, "copy.txt", hash, int64(len(content)), CommitMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if entry.SHA256 != hash || entry.Slug == "" {
		t.Fatalf("returned entry = %+v", entry)
	}
	g2, _ := s.Get(sh2.ID)
	if g2.Files[0].SHA256 != hash || g2.Files[0].Size != int64(len(content)) {
		t.Fatalf("linked entry = %+v", g2.Files[0])
	}
	p, _ := s.FilePath(sh2.ID, "copy.txt")
	if data, _ := os.ReadFile(p); string(data) != content {
		t.Fatalf("content = %q", data)
	}
	// Unknown hash and size mismatch both miss.
	bogus := strings.Repeat("ab", 32)
	if _, err := s.LinkExisting(sh2.ID, "x.txt", bogus, 5, CommitMeta{}); !errors.Is(err, ErrNoBlob) {
		t.Fatalf("unknown hash: %v, want ErrNoBlob", err)
	}
	if _, err := s.LinkExisting(sh2.ID, "x.txt", hash, 999, CommitMeta{}); !errors.Is(err, ErrNoBlob) {
		t.Fatalf("size mismatch: %v, want ErrNoBlob", err)
	}
	if _, err := s.LinkExisting(sh2.ID, "x.txt", "nothex", 1, CommitMeta{}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("bad hash: %v, want ErrBadRequest", err)
	}
}
