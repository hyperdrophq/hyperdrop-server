package store

import (
	"os"
	"strings"
	"testing"
	"time"
)

// idleVolume builds the state a NAS actually sits in between requests: shares
// with content, one carrying an expiry and one a scheduled password change,
// all of it far in the future. Nothing is due; everything the housekeeper
// needs to know that is already in the index.
func idleVolume(t *testing.T) *Store {
	t.Helper()
	s := newTestStore(t)
	soon := time.Now().Add(30 * 24 * time.Hour)
	for _, name := range []string{"plain", "expiring", "scheduled"} {
		opts := CreateOptions{Name: name}
		if name == "expiring" {
			opts.ExpiresAt = &soon
		}
		sh, err := s.CreateShare(opts)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddFile(sh.ID, "f.bin", strings.NewReader("payload"), 7, CommitMeta{}); err != nil {
			t.Fatal(err)
		}
		if name == "scheduled" {
			if _, err := s.SchedulePending(sh.ID, PendingAction{
				Kind: PendingExpiry, ApplyAt: soon, ExpiresAt: &soon}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	// One warm-up pass, because "idle" means BETWEEN requests, not at boot: a
	// fresh Store marks the blobs dirty so the first pass always walks the
	// tree once (a crash could have orphaned one with nobody to notice).
	// Everything after that is the state a NAS actually sits in.
	if err := s.Housekeep().Err(); err != nil {
		t.Fatal(err)
	}
	return s
}

// sealVolume makes every path under the data dir unreachable for the duration
// of the test, so any open or readdir the pass attempts fails loudly instead
// of succeeding invisibly. Restored on cleanup, or t.TempDir() cannot remove
// the tree.
func sealVolume(t *testing.T, s *Store) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("running as root: permission bits do not block anything")
	}
	if err := os.Chmod(s.dataDir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(s.dataDir, 0o755) })
}

// An idle server must not read or write the volume at all: on a NAS the disk
// only spins down when nothing touches it, and this pass is the one thing that
// runs on its own schedule between requests. Everything it needs to answer
// "nothing is due" (the expiry and scheduled-change side maps, the committed
// count per share, the blobs-dirty flag) is in the share index, so a quiet
// volume costs zero syscalls.
//
// Measured end to end before this test existed: a containerized server holding
// these same three shares moved read_bytes and write_bytes by ZERO across
// three 5-minute passes (/proc/<pid>/io, 950 s).
func TestAnIdlePassNeverTouchesTheVolume(t *testing.T) {
	s := idleVolume(t)
	sealVolume(t, s)

	res := s.Housekeep()

	if err := res.Err(); err != nil {
		t.Fatalf("an idle pass reached the disk: %v", err)
	}
	if res.Worked() {
		t.Fatalf("an idle pass did work: %+v", res)
	}
}

// The test above is only worth anything if a sealed volume can actually be
// SEEN to fail. Blob GC is the one step that walks the tree whenever something
// was deleted, so making it dirty is a real read the seal must catch. If this
// ever passes, the instrument has stopped working and its sibling proves
// nothing.
func TestASealedVolumeIsDetectedWhenThePassDoesReadIt(t *testing.T) {
	s := idleVolume(t)
	s.blobsDirty.Store(true)
	sealVolume(t, s)

	if err := s.Housekeep().Err(); err == nil {
		t.Fatal("blob GC walked a sealed volume without complaining; the seal detects nothing")
	}
}

// A degraded server cannot use the expiry side map (its oldest rows were
// evicted), so it falls back to reading the shares directory, the one step
// that touches disk with nothing due. That scan is O(shares) in reads, and the
// pass runs every five minutes, so it is throttled to the hour its own
// reasoning assumes.
func TestTheDegradedExpiryScanIsThrottledToTheHour(t *testing.T) {
	s := idleVolume(t)
	s.maxShares = 1 // force degraded: more shares on the volume than the index holds
	if err := s.BuildIndexes(); err != nil {
		t.Fatal(err)
	}
	if !s.Degraded() {
		t.Fatal("test setup did not degrade the index")
	}

	if _, err := s.DeleteExpired(); err != nil {
		t.Fatalf("first degraded sweep: %v", err)
	}
	// The second sweep lands minutes later and must not re-read the directory.
	sealVolume(t, s)
	if _, err := s.DeleteExpired(); err != nil {
		t.Fatalf("a degraded sweep re-scanned the volume inside the hour: %v", err)
	}
	// An hour on, it scans again: a degraded box must still reclaim disk.
	s.lastExpiryScan.Store(time.Now().Add(-2 * time.Hour).UnixNano())
	if _, err := s.DeleteExpired(); err == nil {
		t.Fatal("the hourly degraded scan never came back")
	}
}
