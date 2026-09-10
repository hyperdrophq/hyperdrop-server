package store

import (
	"errors"
	"time"
)

// emptyShareGrace: how long a share with no committed file is left alone
// before the sweep takes it as abandoned. Long enough that a slow first
// upload, or a client that went offline mid-share, is never mistaken for a
// crash.
const emptyShareGrace = time.Hour

// HousekeepResult is what one pass did. Counts are zero and errors nil on a
// quiet volume, which is the normal case: the caller logs only what happened,
// so an idle server says nothing.
type HousekeepResult struct {
	Reservations int
	CommitCaches int
	DuePending   int
	// StalledParts / StalledEntries: staging deleted and pending entries
	// dropped for uploads that stopped (see SweepStalledUploads).
	StalledParts   int
	StalledEntries int
	Expired        int
	ExpiredErr     error
	Empty          int
	EmptyErr       error
	Blobs          int
	BlobsErr       error
	// RestoreStaging: abandoned restore-staged blobs reclaimed (restore.go).
	RestoreStaging int
	IndexRestored  bool
}

// Worked reports whether the pass changed anything.
func (r HousekeepResult) Worked() bool {
	return r.Reservations+r.CommitCaches+r.DuePending+r.Expired+r.Empty+r.Blobs+
		r.RestoreStaging+r.StalledParts+r.StalledEntries > 0 || r.IndexRestored
}

// Err joins the pass's failures; nil when it ran clean. Each error is also
// available on its own field, because the three sweeps fail for unrelated
// reasons and the caller names them separately in the log.
func (r HousekeepResult) Err() error {
	return errors.Join(r.ExpiredErr, r.EmptyErr, r.BlobsErr)
}

// Housekeep runs one maintenance pass: idle reservations and commit caches,
// scheduled changes whose time has come, the staging of uploads that stopped,
// expired and abandoned shares, orphaned blobs, and a degraded index that now
// fits again.
//
// Every step decides whether it has work from MEMORY (the expiry and
// scheduled-change side maps, the per-share committed count, the blobs-dirty
// flag, the reservation and cache maps), so a volume with nothing due costs
// zero syscalls and a NAS disk can stay spun down between requests
// (TestAnIdlePassNeverTouchesTheVolume, which seals the volume and runs a pass
// over it). A step added here owes the same: ask the index first, read the disk
// only once the answer is yes.
//
// It lives here rather than in the server's main loop so that property has one
// place to be tested, and so the sequence is not a closure nobody can reach.
func (s *Store) Housekeep() HousekeepResult {
	var r HousekeepResult
	r.Reservations = s.SweepReservations()
	r.CommitCaches = s.SweepCommitCaches()
	// Scheduled password/expiry changes used to be applied as a side effect of
	// the sweeps reading every share; the sweeps read the index now, so the due
	// work is its own indexed pass.
	r.DuePending = s.ApplyDuePending()
	r.Expired, r.ExpiredErr = s.DeleteExpired()
	// Before the empty sweep, deliberately: dropping a dead pending entry is
	// what leaves a stalled upload's share with nothing, and the sweep below
	// then removes it in the SAME pass rather than an hour later.
	r.StalledParts, r.StalledEntries = s.SweepStalledUploads(AbandonedUploadWindow())
	r.Empty, r.EmptyErr = s.SweepEmpty(emptyShareGrace)
	r.Blobs, r.BlobsErr = s.GCBlobs()
	r.RestoreStaging = s.SweepRestoreStaging(restoreStagingMaxAge)
	// A degraded server (more shares than it has memory to index) comes back on
	// its own once enough have been deleted: no restart, no command. Cheap to
	// ask - it does nothing unless the state changed.
	r.IndexRestored = s.RestoreIndexIfRoom()
	return r
}
