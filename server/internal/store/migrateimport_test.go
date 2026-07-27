package store

import (
	"bytes"
	"errors"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestImportSharePreservesIdentity(t *testing.T) {
	s := newTestStore(t)
	payload := []byte("imported bytes")
	h := hashOf(payload)
	if err := s.WriteBlobAt(h, bytes.NewReader(payload), 0, 0); err != nil {
		t.Fatal(err)
	}

	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	expires := created.Add(48 * time.Hour)
	want := Share{
		ID: "aB3kD9xQm2", Name: "holiday", Owner: "alice", Folder: true,
		CreatedAt: created, ExpiresAt: &expires,
		PasswordHash: "$2a$10$abcdefghijklmnopqrstuv", PasswordGen: 3,
		Files: []FileEntry{{
			Path: "pics/one.jpg", Size: int64(len(payload)),
			Slug:   "7f3e0000-0000-4000-8000-000000000001",
			SHA256: h, Mime: "image/jpeg",
		}},
	}
	if err := s.ImportShare(want); err != nil {
		t.Fatalf("ImportShare: %v", err)
	}

	got, err := s.Get("aB3kD9xQm2")
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != want.Name || got.Owner != want.Owner || !got.Folder {
		t.Fatalf("share-level fields lost: %+v", got)
	}
	if !got.CreatedAt.Equal(created) {
		t.Fatalf("CreatedAt = %v, want %v", got.CreatedAt, created)
	}
	if got.ExpiresAt == nil || !got.ExpiresAt.Equal(expires) {
		t.Fatalf("ExpiresAt = %v, want %v", got.ExpiresAt, expires)
	}
	if got.PasswordHash != want.PasswordHash || got.PasswordGen != 3 {
		t.Fatalf("password state lost: %q gen %d", got.PasswordHash, got.PasswordGen)
	}
	if len(got.Files) != 1 || got.Files[0].Slug != want.Files[0].Slug {
		t.Fatalf("entries lost: %+v", got.Files)
	}

	path, err := s.FilePath(got.ID, "pics/one.jpg")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(data, payload) {
		t.Fatalf("file content: %q, %v", data, err)
	}
}

// The test that protects dedup. Two shares referencing one blob must produce
// hardlinks, not copies — otherwise every migration silently multiplies disk.
func TestImportShareHardlinksIntoBlobs(t *testing.T) {
	s := newTestStore(t)
	payload := bytes.Repeat([]byte("z"), 4096)
	h := hashOf(payload)
	if err := s.WriteBlobAt(h, bytes.NewReader(payload), 0, 0); err != nil {
		t.Fatal(err)
	}
	entry := FileEntry{Path: "f.bin", Size: int64(len(payload)), SHA256: h}
	for _, id := range []string{"shareone11", "shareTwo22"} {
		e := entry
		e.Slug = "slug-" + id
		if err := s.ImportShare(Share{ID: id, Name: id, Owner: "admin",
			CreatedAt: time.Now(), Files: []FileEntry{e}}); err != nil {
			t.Fatalf("ImportShare %s: %v", id, err)
		}
	}

	blobFI, err := os.Stat(s.blobPath(h))
	if err != nil {
		t.Fatal(err)
	}
	st, ok := blobFI.Sys().(*syscall.Stat_t)
	if !ok {
		t.Skip("no Stat_t on this platform")
	}
	// blobs/ entry + one link per share.
	if st.Nlink != 3 {
		t.Fatalf("nlink = %d, want 3 — files were copied, not hardlinked; dedup is dead", st.Nlink)
	}
}

func TestImportShareReportsMissingBlobs(t *testing.T) {
	s := newTestStore(t)
	absent := hashOf([]byte("never uploaded"))
	err := s.ImportShare(Share{ID: "missingbxb", Name: "m", Owner: "admin",
		CreatedAt: time.Now(),
		Files:     []FileEntry{{Path: "a", Size: 3, Slug: "s", SHA256: absent}}})

	var mb *MissingBlobsError
	if !errors.As(err, &mb) {
		t.Fatalf("err = %v, want *MissingBlobsError", err)
	}
	if len(mb.Hashes) != 1 || mb.Hashes[0] != absent {
		t.Fatalf("Hashes = %v, want [%s]", mb.Hashes, absent)
	}
	if _, err := s.Get("missingbxb"); err == nil {
		t.Fatal("a share was created despite missing blobs")
	}
}

func TestImportSharePendingEntryNeedsNoBlob(t *testing.T) {
	s := newTestStore(t)
	// A pending (declared-but-not-uploaded) entry has no content yet, so it
	// must not be treated as a missing blob.
	err := s.ImportShare(Share{ID: "pendingSh1", Name: "p", Owner: "admin",
		CreatedAt: time.Now(),
		Files:     []FileEntry{{Path: "later.bin", Size: 99, Slug: "s", Pending: true}}})
	if err != nil {
		t.Fatalf("ImportShare with a pending entry: %v", err)
	}
	got, err := s.Get("pendingSh1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 1 || !got.Files[0].Pending {
		t.Fatalf("pending entry lost: %+v", got.Files)
	}
}

func TestImportShareIsIdempotent(t *testing.T) {
	s := newTestStore(t)
	payload := []byte("twice")
	h := hashOf(payload)
	if err := s.WriteBlobAt(h, bytes.NewReader(payload), 0, 0); err != nil {
		t.Fatal(err)
	}
	sh := Share{ID: "twiceover1", Name: "t", Owner: "admin", CreatedAt: time.Now(),
		Files: []FileEntry{{Path: "a.txt", Size: 5, Slug: "s", SHA256: h}}}
	for i := 0; i < 2; i++ {
		if err := s.ImportShare(sh); err != nil {
			t.Fatalf("import %d: %v", i, err)
		}
	}
	got, err := s.Get("twiceover1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Files) != 1 {
		t.Fatalf("re-import duplicated entries: %+v", got.Files)
	}
}

func TestImportShareRejectsBadPaths(t *testing.T) {
	s := newTestStore(t)
	for _, bad := range []string{"../escape", "/abs", ".", ""} {
		err := s.ImportShare(Share{ID: "badPath123", Name: "b", Owner: "admin",
			CreatedAt: time.Now(),
			Files:     []FileEntry{{Path: bad, Size: 1, Slug: "s", Pending: true}}})
		if err == nil {
			t.Fatalf("ImportShare accepted path %q", bad)
		}
	}
}

func TestImportShareRejectsBadID(t *testing.T) {
	s := newTestStore(t)
	for _, bad := range []string{"", "../../etc", "short", "waytoolongforanid"} {
		if err := s.ImportShare(Share{ID: bad, Name: "b", Owner: "admin",
			CreatedAt: time.Now()}); err == nil {
			t.Fatalf("ImportShare accepted id %q", bad)
		}
	}
}
