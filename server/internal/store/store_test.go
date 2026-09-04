package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func TestCreateShareWritesMeta(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Name: "photos"})
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	if sh.Name != "photos" {
		t.Errorf("Name = %q, want photos", sh.Name)
	}
	if len(sh.ID) != 10 {
		t.Errorf("ID = %q, want 10 chars", sh.ID)
	}
	if time.Since(sh.CreatedAt) > time.Minute {
		t.Errorf("CreatedAt = %v, not recent", sh.CreatedAt)
	}
	if _, err := os.Stat(filepath.Join(s.dataDir, "shares", sh.ID, "meta.json")); err != nil {
		t.Errorf("meta.json missing: %v", err)
	}
}

func TestNewIDAlphabetAndUniqueness(t *testing.T) {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		id := NewID()
		if len(id) != 10 {
			t.Fatalf("len(%q) = %d, want 10", id, len(id))
		}
		for _, c := range id {
			if !strings.ContainsRune(alphabet, c) {
				t.Fatalf("id %q contains %q outside base58 alphabet", id, c)
			}
		}
		if seen[id] {
			t.Fatalf("duplicate id %q in 100 generations", id)
		}
		seen[id] = true
	}
}

func TestGetRoundtrip(t *testing.T) {
	s := newTestStore(t)
	created, _ := s.CreateShare(CreateOptions{Name: "docs"})
	got, err := s.Get(created.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.ID != created.ID || got.Name != "docs" {
		t.Errorf("Get = %+v, want id %s name docs", got, created.ID)
	}
	if got.Files == nil {
		t.Errorf("Files should be non-nil empty slice for JSON friendliness")
	}
}

func TestGetUnknownReturnsErrNotFound(t *testing.T) {
	s := newTestStore(t)
	_, err := s.Get("zzzzzzzzzz")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestListNewestFirst(t *testing.T) {
	s := newTestStore(t)
	a, _ := s.CreateShare(CreateOptions{Name: "a"})
	// Force distinct timestamps: rewrite a's meta with an older CreatedAt.
	older := a
	older.CreatedAt = a.CreatedAt.Add(-time.Hour)
	if err := s.writeMeta(older.ID, older); err != nil {
		t.Fatalf("writeMeta: %v", err)
	}
	b, _ := s.CreateShare(CreateOptions{Name: "b"})

	list, err := s.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("len = %d, want 2", len(list))
	}
	if list[0].ID != b.ID || list[1].ID != a.ID {
		t.Errorf("order = [%s %s], want [%s %s] (newest first)", list[0].ID, list[1].ID, b.ID, a.ID)
	}
}

func TestDeleteRemovesShare(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "gone"})
	if err := s.Delete(sh.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.Get(sh.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after delete = %v, want ErrNotFound", err)
	}
	if _, err := os.Stat(filepath.Join(s.dataDir, "shares", sh.ID)); !os.IsNotExist(err) {
		t.Errorf("share dir still exists")
	}
}

func TestDeleteRemovesCorruptMetaShare(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	if _, err := s.AddFile(sh.ID, "a.txt", strings.NewReader("data"), -1, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	// Truncated meta.json (e.g. power loss) must not strand the share: List
	// already skips it, so Delete is the only way it can ever go away.
	meta := filepath.Join(s.shareDir(sh.ID), "meta.json")
	if err := os.WriteFile(meta, []byte(`{"id":"trunc`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(sh.ID); err != nil {
		t.Fatalf("Delete of corrupt-meta share: %v", err)
	}
	if _, err := os.Stat(s.shareDir(sh.ID)); !os.IsNotExist(err) {
		t.Fatal("share dir survived")
	}
	// The blob-GC hint was lost with the file list; the full pass reclaims it.
	if n, err := s.GCBlobs(); err != nil || n != 1 {
		t.Fatalf("GCBlobs = (%d, %v), want (1, nil)", n, err)
	}
}

// Startup .part handling is covered by TestNewKeepsFreshPartFiles and
// TestNewRemovesStalePartFiles in resume_test.go: pending uploads survive a
// restart, abandoned ones (>24 h) are swept.

// TestStreamFlagNeverSerializes pins the json:"-" tag on Share.Stream: a live
// share (server/internal/stream) must never be writable into a meta.json by any
// path, and a field that cannot serialize cannot leak.
func TestStreamFlagNeverSerializes(t *testing.T) {
	b, err := json.Marshal(Share{ID: "aaaaaaaaaa", Stream: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(b)), "live") {
		t.Fatalf("Stream leaked into JSON: %s", b)
	}
}
