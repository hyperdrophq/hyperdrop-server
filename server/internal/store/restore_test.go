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
	"time"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// stageWhole stages one complete, verified blob for owner.
func stageWhole(t *testing.T, s *Store, owner string, content []byte) string {
	t.Helper()
	hash := sha256Hex(content)
	if err := s.RestoreBlobAt(owner, hash, strings.NewReader(string(content)), 0, int64(len(content))); err != nil {
		t.Fatalf("RestoreBlobAt: %v", err)
	}
	return hash
}

func TestRestoreBlobStagesOutsideBlobs(t *testing.T) {
	s := newTestStore(t)
	hash := stageWhole(t, s, "alice", []byte("hello backup"))
	if s.HasBlob(hash) {
		t.Fatalf("blob adopted into blobs/ before its share record landed")
	}
	if !s.RestoreHasBlob("alice", hash) {
		t.Fatalf("verified staged blob not visible to RestoreHasBlob")
	}
	// A different account's staging is separate.
	if s.RestoreHasBlob("bob", hash) {
		t.Fatalf("staging leaked across accounts")
	}
}

func TestRestoreBlobResumesFromOffset(t *testing.T) {
	s := newTestStore(t)
	content := []byte("resumable")
	hash := sha256Hex(content)
	if err := s.RestoreBlobAt("alice", hash, strings.NewReader(string(content[:4])), 0, int64(len(content))); err != nil {
		t.Fatalf("first chunk: %v", err)
	}
	if got := s.RestoreBlobOffset("alice", hash); got != 4 {
		t.Fatalf("RestoreBlobOffset = %d, want 4", got)
	}
	err := s.RestoreBlobAt("alice", hash, strings.NewReader(string(content[1:])), 1, int64(len(content)))
	if !errors.Is(err, ErrBlobOffset) {
		t.Fatalf("wrong-offset write: %v, want ErrBlobOffset", err)
	}
	if err := s.RestoreBlobAt("alice", hash, strings.NewReader(string(content[4:])), 4, int64(len(content))); err != nil {
		t.Fatalf("resume chunk: %v", err)
	}
	if !s.RestoreHasBlob("alice", hash) {
		t.Fatalf("blob not complete after resumed write")
	}
}

func TestRestoreBlobCorruptDiscards(t *testing.T) {
	s := newTestStore(t)
	wrong := sha256Hex([]byte("other content"))
	err := s.RestoreBlobAt("alice", wrong, strings.NewReader("not that"), 0, int64(len("not that")))
	if !errors.Is(err, ErrBlobCorrupt) {
		t.Fatalf("mismatched content: %v, want ErrBlobCorrupt", err)
	}
	if got := s.RestoreBlobOffset("alice", wrong); got != 0 {
		t.Fatalf("corrupt partial kept: offset %d, want 0", got)
	}
}

// carryShare moves one share from src to dst the way a restore does: stage
// every unique blob, then RestoreShare the record verbatim.
func carryShare(t *testing.T, src, dst *Store, owner string, sh Share) error {
	t.Helper()
	staged := map[string]bool{}
	for _, f := range sh.Files {
		if f.Pending || staged[f.SHA256] {
			continue
		}
		data, err := os.ReadFile(src.blobPath(f.SHA256))
		if err != nil {
			t.Fatalf("reading source blob: %v", err)
		}
		if err := dst.RestoreBlobAt(owner, f.SHA256, strings.NewReader(string(data)), 0, int64(len(data))); err != nil {
			t.Fatalf("staging blob: %v", err)
		}
		staged[f.SHA256] = true
	}
	_, err := dst.RestoreShare(owner, sh)
	return err
}

func TestRestoreShareRoundTripsFingerprint(t *testing.T) {
	src := newTestStore(t)
	exp := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	created, err := src.CreateShare(CreateOptions{
		Name: "holiday", Owner: "alice", Folder: true,
		PasswordHash: "$2a$10$fakehashfakehashfakehash", ExpiresAt: &exp,
	})
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	// Two paths with identical content (one blob), plus a distinct one.
	same := []byte("duplicate bytes")
	for _, p := range []string{"a/one.txt", "b/two.txt"} {
		if _, err := src.AddFile(created.ID, p, strings.NewReader(string(same)), int64(len(same)), CommitMeta{}); err != nil {
			t.Fatalf("AddFile %s: %v", p, err)
		}
	}
	if _, err := src.AddFile(created.ID, "three.bin", strings.NewReader("unique"), 6, CommitMeta{}); err != nil {
		t.Fatalf("AddFile three: %v", err)
	}
	full, err := src.Get(created.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	dst := newTestStore(t)
	if err := carryShare(t, src, dst, "alice", full); err != nil {
		t.Fatalf("RestoreShare: %v", err)
	}
	got, err := dst.Get(created.ID)
	if err != nil {
		t.Fatalf("restored Get: %v", err)
	}
	if shareFingerprint(got) != shareFingerprint(full) {
		t.Fatalf("fingerprint mismatch:\n src %+v\n dst %+v", full, got)
	}
	// The fields the fingerprint omits must survive too.
	for i, f := range full.Files {
		g := got.Files[i]
		if g.Mime != f.Mime || g.SourceSHA256 != f.SourceSHA256 || g.EncodeProfile != f.EncodeProfile {
			t.Fatalf("file %d lost non-fingerprint fields: %+v vs %+v", i, g, f)
		}
	}
	// Bytes identical, and hardlinked into the blob store (nlink >= 2).
	path := filepath.Join(dst.shareDir(created.ID), "files", "a", "one.txt")
	data, err := os.ReadFile(path)
	if err != nil || string(data) != string(same) {
		t.Fatalf("restored bytes wrong: %q err %v", data, err)
	}
	fi, _ := os.Stat(path)
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink < 2 {
		t.Fatalf("restored file not hardlinked (nlink %d)", st.Nlink)
	}
	// The consumed staging is gone.
	if dst.RestoreStagedBytes("alice") != 0 {
		t.Fatalf("staging not cleaned after a successful restore")
	}
}

func TestRestoreShareRefusesForeignOwner(t *testing.T) {
	src := newTestStore(t)
	created, _ := src.CreateShare(CreateOptions{Name: "mine", Owner: "bob"})
	full, _ := src.Get(created.ID)

	dst := newTestStore(t)
	if err := carryShare(t, src, dst, "bob", full); err != nil {
		t.Fatalf("first restore: %v", err)
	}
	_, err := dst.RestoreShare("alice", full)
	if !errors.Is(err, ErrOwnedElsewhere) {
		t.Fatalf("foreign-owner restore: %v, want ErrOwnedElsewhere", err)
	}
}

func TestRestoreShareReportsMissingBlobs(t *testing.T) {
	src := newTestStore(t)
	created, _ := src.CreateShare(CreateOptions{Name: "x", Owner: "alice"})
	same := []byte("dup")
	src.AddFile(created.ID, "a.txt", strings.NewReader(string(same)), 3, CommitMeta{})
	src.AddFile(created.ID, "b.txt", strings.NewReader(string(same)), 3, CommitMeta{})
	full, _ := src.Get(created.ID)

	dst := newTestStore(t)
	_, err := dst.RestoreShare("alice", full)
	var mb *MissingBlobsError
	if !errors.As(err, &mb) {
		t.Fatalf("restore without blobs: %v, want MissingBlobsError", err)
	}
	if len(mb.Hashes) != 1 {
		t.Fatalf("missing hashes = %v, want the one deduped hash", mb.Hashes)
	}
}

func TestRestoreShareOverwriteRemovesStaleFiles(t *testing.T) {
	src := newTestStore(t)
	created, _ := src.CreateShare(CreateOptions{Name: "v", Owner: "alice"})
	src.AddFile(created.ID, "keep.txt", strings.NewReader("keep"), 4, CommitMeta{})
	src.AddFile(created.ID, "stale.txt", strings.NewReader("stale"), 5, CommitMeta{})
	full, _ := src.Get(created.ID)

	dst := newTestStore(t)
	if err := carryShare(t, src, dst, "alice", full); err != nil {
		t.Fatalf("first restore: %v", err)
	}
	// The archive's next version of the share holds only keep.txt.
	v2 := full
	v2.Files = nil
	for _, f := range full.Files {
		if f.Path == "keep.txt" {
			v2.Files = append(v2.Files, f)
		}
	}
	if err := carryShare(t, src, dst, "alice", v2); err != nil {
		t.Fatalf("overwrite restore: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst.shareDir(created.ID), "files", "stale.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale dirent survived the overwrite: %v", err)
	}
	got, _ := dst.Get(created.ID)
	if len(got.Files) != 1 || got.Files[0].Path != "keep.txt" {
		t.Fatalf("overwritten share files = %+v", got.Files)
	}
}

func TestRestoreShareEnforcesQuota(t *testing.T) {
	src := newTestStore(t)
	created, _ := src.CreateShare(CreateOptions{Name: "big", Owner: "alice"})
	src.AddFile(created.ID, "f.bin", strings.NewReader("0123456789"), 10, CommitMeta{})
	full, _ := src.Get(created.ID)

	dst := newTestStore(t)
	dst.Limits = func(owner string) (int64, int64) { return 5, 0 }
	err := carryShare(t, src, dst, "alice", full)
	if !errors.Is(err, ErrQuota) {
		t.Fatalf("over-quota restore: %v, want ErrQuota", err)
	}
}

func TestRestoreAdmissionCountsStagedBytes(t *testing.T) {
	s := newTestStore(t)
	s.Limits = func(owner string) (int64, int64) { return 10, 0 }
	stageWhole(t, s, "alice", []byte("123456")) // 6 staged bytes
	if err := s.CheckRestoreAdmission("alice", 5); !errors.Is(err, ErrQuota) {
		t.Fatalf("admission past quota: %v, want ErrQuota", err)
	}
	if err := s.CheckRestoreAdmission("alice", 4); err != nil {
		t.Fatalf("admission within quota: %v", err)
	}
}

func TestSweepRestoreStagingRemovesOnlyStale(t *testing.T) {
	s := newTestStore(t)
	oldHash := stageWhole(t, s, "alice", []byte("old bytes"))
	freshHash := stageWhole(t, s, "alice", []byte("fresh bytes"))
	oldPath := filepath.Join(s.dataDir, "restore-parts", "alice", oldHash[:2], oldHash)
	past := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(oldPath, past, past); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}
	if n := s.SweepRestoreStaging(24 * time.Hour); n != 1 {
		t.Fatalf("SweepRestoreStaging = %d, want 1", n)
	}
	if s.RestoreHasBlob("alice", oldHash) {
		t.Fatalf("stale staged blob survived")
	}
	if !s.RestoreHasBlob("alice", freshHash) {
		t.Fatalf("fresh staged blob was swept")
	}
}

func TestGCBlobsIgnoresRestoreStaging(t *testing.T) {
	s := newTestStore(t)
	hash := stageWhole(t, s, "alice", []byte("gc bait"))
	s.blobsDirty.Store(true)
	if _, err := s.GCBlobs(); err != nil {
		t.Fatalf("GCBlobs: %v", err)
	}
	if !s.RestoreHasBlob("alice", hash) {
		t.Fatalf("GC reclaimed a staged restore blob")
	}
}
