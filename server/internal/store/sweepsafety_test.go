package store

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The .part must outlive commitPart: it is what keeps SweepEmpty's
// recent-part check true until recordFile has landed the entry. Removing it
// between the two left a millisecond window where a share's ONLY sign of
// life was gone — no committed entry yet, no .part any more — and the empty
// sweep deleted a share whose upload had already been acknowledged.
func TestCommitPartKeepsThePartForTheRecordStep(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	part, err := s.preparePart(sh.ID, "f.bin")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(part, []byte("bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	final := filepath.Join(s.shareDir(sh.ID), "files", "f.bin")
	if err := os.MkdirAll(filepath.Dir(final), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := s.commitPart(part, final, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(part); err != nil {
		t.Fatal("commitPart removed the .part; it must survive until the entry is recorded")
	}
	// The full path still cleans up: an ordinary commit leaves no part.
	if _, _, err := s.AddFileAt(sh.ID, "g.bin", strings.NewReader("data"), 0, 4, CommitMeta{}); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.PartSize(sh.ID, "g.bin"); n != 0 {
		t.Fatalf("part survived a completed AddFileAt commit (%d bytes)", n)
	}
}

// Two creations racing into the last usable bytes must not both be admitted:
// the sum-of-other-holds and the recording of one's own must happen under
// one lock, or both readers see "nothing promised yet".
func TestConcurrentReservesCannotOverpromise(t *testing.T) {
	s := newTestStore(t)
	s.ReservePercent = 0
	var probed sync.WaitGroup
	probed.Add(2)
	s.DiskSpace = func(string) (free, total int64, err error) {
		// Both callers finish the probe before either proceeds, so the race
		// lands exactly on the promised-sum-then-record step.
		probed.Done()
		probed.Wait()
		return 100, 100, nil
	}
	results := make(chan error, 2)
	go func() { results <- s.Reserve("share-a", "admin", 60) }()
	go func() { results <- s.Reserve("share-b", "admin", 60) }()
	admitted := 0
	for i := 0; i < 2; i++ {
		if err := <-results; err == nil {
			admitted++
		}
	}
	if admitted != 1 {
		t.Fatalf("admitted %d of two 60-byte holds into 100 free bytes, want exactly 1", admitted)
	}
}

// A single PUT can stream for longer than the reservation idle window; the
// body copy itself must count as activity, or the hold idles out mid-upload
// and other uploads are admitted into its space.
func TestALongUploadTouchesItsReservationWhileStreaming(t *testing.T) {
	s := newTestStore(t)
	if err := s.Reserve("sh1", "admin", 100); err != nil {
		t.Fatal(err)
	}
	// Backdate the hold to the brink of idling out.
	old := time.Now().Add(-reservationIdle + time.Second)
	s.resMu.Lock()
	r := s.reservations["sh1"]
	r.lastActivity = old
	s.reservations["sh1"] = r
	s.resMu.Unlock()

	tr := &reservationToucher{r: strings.NewReader("x"), s: s, id: "sh1", last: old}
	if _, err := tr.Read(make([]byte, 1)); err != nil && err.Error() != "EOF" {
		_ = err // the read result is irrelevant; the touch is the point
	}
	s.resMu.Lock()
	fresh := s.reservations["sh1"].lastActivity.After(old.Add(time.Millisecond))
	s.resMu.Unlock()
	if !fresh {
		t.Fatal("a streaming read did not refresh the reservation")
	}
}

// A share directory without meta.json is unreachable by every read path and
// invisible to every sweep — but its files/ hardlinks pin blobs at nlink 2
// forever. The boot pass is the one walk that sees every directory, so it
// reclaims them (past a grace, so a share being created is never touched).
func TestBootSweepRemovesAMetalessShareDir(t *testing.T) {
	dir := t.TempDir()
	s1, _ := New(dir)
	sh, _ := s1.CreateShare(CreateOptions{Name: "keep"})

	zombie := filepath.Join(dir, "shares", "zzzzzombie1")
	if err := os.MkdirAll(filepath.Join(zombie, "files"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(zombie, "files", "x"), []byte("pinned"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-25 * time.Hour)
	os.Chtimes(filepath.Join(zombie, "files", "x"), old, old)
	os.Chtimes(filepath.Join(zombie, "files"), old, old)
	os.Chtimes(zombie, old, old)

	fresh := filepath.Join(dir, "shares", "freshcreate")
	if err := os.MkdirAll(fresh, 0o755); err != nil {
		t.Fatal(err)
	}

	s2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(zombie); !os.IsNotExist(err) {
		t.Error("a 25-hour-old meta-less share dir survived the boot pass")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error("a fresh meta-less dir was swept — a share mid-creation would be destroyed")
	}
	if _, err := s2.getRaw(sh.ID); err != nil {
		t.Errorf("a real share was harmed by the zombie sweep: %v", err)
	}
}

// A delete landing during a migration import must not GC a just-imported
// blob that is still waiting for its share record (the nlink==1 window the
// Importing flag exists for). GCBlobs already checks; the targeted
// gcBlobHashes a delete runs did not.
func TestDeleteDuringImportDoesNotEatAFreshBlob(t *testing.T) {
	s := newTestStore(t)
	sh, _ := s.CreateShare(CreateOptions{Name: "x"})
	entry, err := s.AddFile(sh.ID, "f.bin", strings.NewReader("import-window"), 13, CommitMeta{})
	if err != nil {
		t.Fatal(err)
	}
	s.SetImporting(true)
	if err := s.Delete(sh.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.blobPath(entry.SHA256)); err != nil {
		t.Fatal("the delete's targeted GC ran during an import and reclaimed the blob")
	}
	s.SetImporting(false)
	if _, err := s.GCBlobs(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.blobPath(entry.SHA256)); !os.IsNotExist(err) {
		t.Error("the orphaned blob was never reclaimed after the import finished")
	}
}
