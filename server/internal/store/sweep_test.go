package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writePart drops a staging file at path, creating the parts directory the
// store would have created itself. A zero mtime means "leave it fresh".
func writePart(t *testing.T, path string, mtime time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("partial"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !mtime.IsZero() {
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
}

func backdate(t *testing.T, s *Store, id string, age time.Duration) {
	t.Helper()
	sh, err := s.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	sh.CreatedAt = time.Now().Add(-age).UTC().Truncate(time.Second)
	if err := s.writeMeta(sh.ID, sh); err != nil {
		t.Fatal(err)
	}
}

func TestSweepEmptyMatrix(t *testing.T) {
	s, _ := New(t.TempDir())
	grace := time.Hour

	oldEmpty, _ := s.CreateShare(CreateOptions{Name: "old-empty"})
	backdate(t, s, oldEmpty.ID, 2*time.Hour)

	freshEmpty, _ := s.CreateShare(CreateOptions{Name: "fresh-empty"}) // inside grace

	withFile, _ := s.CreateShare(CreateOptions{Name: "has-file"})
	s.AddFile(withFile.ID, "f.txt", strings.NewReader("x"), -1, CommitMeta{})
	backdate(t, s, withFile.ID, 2*time.Hour)

	activePart, _ := s.CreateShare(CreateOptions{Name: "uploading"})
	backdate(t, s, activePart.ID, 2*time.Hour)
	part := filepath.Join(s.shareDir(activePart.ID), partsDirName, "big.bin.part")
	writePart(t, part, time.Time{}) // fresh mtime = in-flight

	// Quiet for two hours but inside the abandoned-upload window: a transfer
	// that can still be resumed, so the share must survive its own grace.
	pausedPart, _ := s.CreateShare(CreateOptions{Name: "paused-upload"})
	backdate(t, s, pausedPart.ID, 3*time.Hour)
	writePart(t, filepath.Join(s.shareDir(pausedPart.ID), partsDirName, "paused.bin.part"),
		time.Now().Add(-2*time.Hour))

	stalePart, _ := s.CreateShare(CreateOptions{Name: "stale-upload"})
	backdate(t, s, stalePart.ID, 5*time.Hour)
	part2 := filepath.Join(s.shareDir(stalePart.ID), partsDirName, "dead.bin.part")
	writePart(t, part2, time.Now().Add(-4*time.Hour))

	n, err := s.SweepEmpty(grace)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("swept %d, want 2 (oldEmpty + stalePart)", n)
	}
	for id, want := range map[string]bool{
		oldEmpty.ID: false, freshEmpty.ID: true, withFile.ID: true,
		activePart.ID: true, pausedPart.ID: true, stalePart.ID: false,
	} {
		_, err := s.Get(id)
		if exists := err == nil; exists != want {
			t.Errorf("share %s exists=%v, want %v", id, exists, want)
		}
	}
}

func TestSweepEmptyIgnoresPendingOnlyManifest(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Files: []PendingFile{{Path: "a.txt", Size: 5}}})
	if err != nil {
		t.Fatal(err)
	}
	// Backdate creation past the grace window (same technique as the
	// existing sweep tests — rewrite meta.json's CreatedAt).
	sh.CreatedAt = sh.CreatedAt.Add(-2 * time.Hour)
	if err := s.writeMeta(sh.ID, sh); err != nil {
		t.Fatal(err)
	}
	n, err := s.SweepEmpty(time.Hour)
	if err != nil || n != 1 {
		t.Fatalf("pending-only share must be swept: n=%d err=%v", n, err)
	}
}

// A share that DID commit something keeps its files, so the empty sweep never
// touches it: the stalled-upload sweep is what clears the dead staging beside
// them, and the pending entry that staging belonged to.
func TestSweepStalledUploadsDropsTheStagingAndItsPendingEntry(t *testing.T) {
	s := newTestStore(t)
	sh, err := s.CreateShare(CreateOptions{Files: []PendingFile{
		{Path: "done.txt", Size: 1}, {Path: "stalled.bin", Size: 99},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile(sh.ID, "done.txt", strings.NewReader("x"), -1, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	part, err := s.preparePart(sh.ID, "stalled.bin")
	if err != nil {
		t.Fatal(err)
	}
	writePart(t, part, time.Now().Add(-4*time.Hour))

	parts, entries := s.SweepStalledUploads(3 * time.Hour)
	if parts != 1 || entries != 1 {
		t.Fatalf("parts=%d entries=%d, want 1 and 1", parts, entries)
	}
	if _, err := os.Stat(part); err == nil {
		t.Error("the stalled partial is still on disk")
	}
	after, err := s.Get(sh.ID)
	if err != nil {
		t.Fatalf("the share was deleted, but it had a committed file: %v", err)
	}
	if len(after.Files) != 1 || after.Files[0].Path != "done.txt" {
		t.Errorf("files = %+v, want only the committed one", after.Files)
	}
}

// The other half of the rule: bytes that arrived recently are resume state,
// and nothing may touch them.
func TestSweepStalledUploadsLeavesAStreamTransferAlone(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Files: []PendingFile{{Path: "big.bin", Size: 9}}})
	part, err := s.preparePart(sh.ID, "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	writePart(t, part, time.Now().Add(-30*time.Minute))

	if parts, entries := s.SweepStalledUploads(3 * time.Hour); parts != 0 || entries != 0 {
		t.Fatalf("parts=%d entries=%d, want a live transfer untouched", parts, entries)
	}
	if _, err := os.Stat(part); err != nil {
		t.Error("the sweep deleted a partial still being written")
	}
	after, err := s.Get(sh.ID)
	if err != nil || len(after.Files) != 1 {
		t.Errorf("share = %+v err=%v, want its pending entry kept", after.Files, err)
	}
}

// The staged set is memory, so a restart has to rebuild it or a partial that
// outlives one server run is never swept again.
func TestStagedSharesSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	first, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := first.CreateShare(CreateOptions{Files: []PendingFile{{Path: "big.bin", Size: 9}}})
	part, err := first.preparePart(sh.ID, "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	writePart(t, part, time.Now().Add(-1*time.Hour))

	second, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	if ids := second.stagedIDs(); len(ids) != 1 || ids[0] != sh.ID {
		t.Fatalf("staged after restart = %v, want just %s", ids, sh.ID)
	}
	// And it is swept once the window passes, by the new process.
	if err := os.Chtimes(part, time.Now().Add(-4*time.Hour), time.Now().Add(-4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if parts, _ := second.SweepStalledUploads(3 * time.Hour); parts != 1 {
		t.Fatalf("parts swept after restart = %d, want 1", parts)
	}
}

// A server with nothing staged must not read the shares tree at all, which is
// what keeps an idle NAS disk spun down (see Housekeep).
func TestSweepStalledUploadsReadsNothingWhenNothingIsStaged(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.CreateShare(CreateOptions{Name: "quiet"}); err != nil {
		t.Fatal(err)
	}
	if ids := s.stagedIDs(); len(ids) != 0 {
		t.Fatalf("staged = %v, want none: a share that never uploaded stages nothing", ids)
	}
	if parts, entries := s.SweepStalledUploads(time.Hour); parts != 0 || entries != 0 {
		t.Fatalf("parts=%d entries=%d on a quiet volume", parts, entries)
	}
}

func TestAbandonedUploadWindowTakesTheEnvOverride(t *testing.T) {
	if got := AbandonedUploadWindow(); got != defaultAbandonedUpload {
		t.Fatalf("default = %v, want %v", got, defaultAbandonedUpload)
	}
	t.Setenv("HYPERDROP_ABANDONED_UPLOAD_TTL", "45m")
	if got := AbandonedUploadWindow(); got != 45*time.Minute {
		t.Errorf("override = %v, want 45m", got)
	}
	// A typo must not switch the sweep off.
	for _, bad := range []string{"soon", "0", "-2h"} {
		t.Setenv("HYPERDROP_ABANDONED_UPLOAD_TTL", bad)
		if got := AbandonedUploadWindow(); got != defaultAbandonedUpload {
			t.Errorf("%q gave %v, want the default", bad, got)
		}
	}
}
