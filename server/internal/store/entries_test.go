package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A commit appends ONE record instead of rewriting every entry — the whole
// point of the log. Measured as bytes written, which is what made big folder
// drops quadratic.
func TestCommitAppendsOneRecord(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, err := s.CreateDrop(CreateOptions{Name: "folder", Owner: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	sizeOf := func(p string) int64 {
		fi, err := os.Stat(p)
		if err != nil {
			return 0
		}
		return fi.Size()
	}
	logPath, metaPath := s.entriesPath(sh.ID), filepath.Join(s.dropDir(sh.ID), "meta.json")

	var growth []int64
	metaBefore := sizeOf(metaPath)
	prev := sizeOf(logPath)
	for i := 0; i < 20; i++ {
		rel := fmt.Sprintf("f%03d.bin", i)
		if _, err := s.AddFile(sh.ID, rel, strings.NewReader("payload"), 7, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
		now := sizeOf(logPath)
		growth = append(growth, now-prev)
		prev = now
	}
	// Every commit adds about the same number of bytes: no rewrite, no growth
	// proportional to the entries already there.
	first, last := growth[0], growth[len(growth)-1]
	if last > first*2 {
		t.Fatalf("per-commit log growth is not flat: first %d bytes, last %d (all: %v)", first, last, growth)
	}
	// Only the fractional seconds in modifiedAt may change length (up to
	// ten bytes); file entries must never make this metadata grow.
	if got := sizeOf(metaPath); got < metaBefore || got > metaBefore+10 {
		t.Errorf("meta.json changed size on commits: %d → %d", metaBefore, got)
	}
	if strings.Contains(readFile(t, metaPath), "f000.bin") {
		t.Error("meta.json still carries file entries")
	}

	got, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 20 {
		t.Fatalf("read back %d entries, want 20", len(got.Files))
	}
	for i, f := range got.Files {
		if want := fmt.Sprintf("f%03d.bin", i); f.Path != want {
			t.Fatalf("entry %d = %q, want %q (commit order must be preserved)", i, f.Path, want)
		}
	}
}

// Re-uploading a path supersedes its record rather than duplicating it, and the
// slug stays stable so existing links keep working.
func TestReUploadSupersedesRecord(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := s.CreateDrop(CreateOptions{Name: "one", Owner: "alice"})
	first, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("v1"), 2, CommitMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("version2"), 8, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(sh.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 1 {
		t.Fatalf("%d entries after re-upload, want 1: %+v", len(got.Files), got.Files)
	}
	if got.Files[0].Size != 8 {
		t.Errorf("size = %d, want the second upload's 8", got.Files[0].Size)
	}
	if got.Files[0].Slug != first.Slug {
		t.Errorf("slug changed on re-upload (%q → %q) — existing links would break",
			first.Slug, got.Files[0].Slug)
	}
}

// A crash mid-append leaves a partial final line. Everything before it must
// still load — the alternative is losing a whole drop to one torn write.
func TestTornFinalLineIsIgnored(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := s.CreateDrop(CreateOptions{Name: "folder", Owner: "alice"})
	for _, rel := range []string{"a.txt", "b.txt"} {
		if _, err := s.AddFile(sh.ID, rel, strings.NewReader("x"), 1, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.OpenFile(s.entriesPath(sh.ID), os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"op":"put","path":"c.txt","siz`); err != nil {
		t.Fatal(err)
	}
	f.Close()

	got, err := s.Get(sh.ID)
	if err != nil {
		t.Fatalf("a torn trailing line must not fail the drop: %v", err)
	}
	if len(got.Files) != 2 {
		t.Fatalf("got %d entries, want the 2 intact ones", len(got.Files))
	}
}

// One schema, so the only guard left is downgrade protection: a volume written
// by a NEWER binary must refuse to load rather than misread it.
func TestNewerSchemaIsRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "drops"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "schema"),
		[]byte(fmt.Sprintf("%d\n", currentSchema+1)), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PrepareSchema(); !errors.Is(err, ErrSchemaTooNew) {
		t.Fatalf("Migrate on newer data = %v, want ErrSchemaTooNew", err)
	}
	if err := s.CheckSchema(); !errors.Is(err, ErrSchemaTooNew) {
		t.Fatalf("CheckSchema on newer data = %v, want ErrSchemaTooNew", err)
	}
	// The stamp is never rewritten by a refusal.
	if v, _ := s.SchemaVersion(); v != currentSchema+1 {
		t.Errorf("stamp changed to %d", v)
	}
}

// A brand-new data dir (no stamp) is stamped at the current schema.
func TestFreshDataDirIsStamped(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PrepareSchema(); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.SchemaVersion(); v != currentSchema {
		t.Fatalf("stamp = %d, want %d", v, currentSchema)
	}
}

// The usage index (quotas) must stay correct when commits only append.
func TestOwnerUsageTracksAppendedCommits(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := s.CreateDrop(CreateOptions{Name: "folder", Owner: "alice"})
	for i := 0; i < 5; i++ {
		if _, err := s.AddFile(sh.ID, fmt.Sprintf("f%d.bin", i), strings.NewReader("1234567890"), 10, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
	}
	used, count := s.OwnerUsage("alice")
	if used != 50 || count != 1 {
		t.Fatalf("OwnerUsage = %d bytes / %d drops, want 50 / 1", used, count)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
