package housekeep

import (
	"errors"
	"fmt"
	"time"

	"hyperdrop/server/internal/dropfs"
	"hyperdrop/server/internal/metadb"
)

const (
	// Interval is how often a pass runs.
	Interval = 5 * time.Minute
	// EmptyGrace is how long a drop with no committed file is left alone
	// before the sweep takes it as abandoned: long enough that a slow first
	// upload, or a client that went offline mid-drop, is never mistaken for
	// a crash.
	EmptyGrace = time.Hour
	// IncomingMaxAge is how long abandoned incoming staging survives: long
	// enough that a multi-day restore over a slow line never loses its
	// progress mid-run.
	IncomingMaxAge = 24 * time.Hour
)

// Pass is one housekeeping run over a database and its file layer.
type Pass struct {
	DB  *metadb.DB
	FS  *dropfs.FS
	Now func() time.Time
}

// Result is what one pass did. Counts are zero and errors nil on a quiet
// volume, which is the normal case: the caller logs only what happened, so
// an idle server says nothing.
type Result struct {
	Reservations int
	Due          int
	DueErr       error
	Expired      int
	ExpiredErr   error
	StalledParts int
	StalledRows  int
	StalledErr   error
	Empty        int
	EmptyErr     error
	Incoming     int
	Changes      int
	ChangesErr   error
	OptimizeErr  error
}

// Worked reports whether the pass changed anything.
func (r Result) Worked() bool {
	return r.Reservations+r.Due+r.Expired+r.StalledParts+r.StalledRows+r.Empty+r.Incoming+r.Changes > 0
}

// Err joins the pass's failures; nil when it ran clean.
func (r Result) Err() error {
	return errors.Join(r.DueErr, r.ExpiredErr, r.StalledErr, r.EmptyErr, r.ChangesErr, r.OptimizeErr)
}

// Lines is what the caller logs: one line per thing that happened or
// failed, nothing on a quiet pass.
func (r Result) Lines() []string {
	var out []string
	add := func(n int, err error, did, what string) {
		if err != nil {
			out = append(out, fmt.Sprintf("%s: %v", what, err))
		} else if n > 0 {
			out = append(out, fmt.Sprintf("%s: %s %d", what, did, n))
		}
	}
	add(r.Reservations, nil, "dropped idle holds:", "reservation sweep")
	add(r.Due, r.DueErr, "applied due changes:", "scheduled changes")
	add(r.Expired, r.ExpiredErr, "removed expired drops:", "expiry sweep")
	if r.StalledErr != nil {
		out = append(out, fmt.Sprintf("stalled uploads: %v", r.StalledErr))
	} else if r.StalledParts > 0 || r.StalledRows > 0 {
		out = append(out, fmt.Sprintf("stalled uploads: dropped %d partial(s) and %d pending file(s)", r.StalledParts, r.StalledRows))
	}
	add(r.Empty, r.EmptyErr, "removed abandoned drops:", "empty sweep")
	add(r.Incoming, nil, "removed abandoned staged files:", "incoming staging sweep")
	add(r.Changes, r.ChangesErr, "pruned journal rows:", "change journal")
	if r.OptimizeErr != nil {
		out = append(out, fmt.Sprintf("optimize: %v", r.OptimizeErr))
	}
	return out
}

func (p *Pass) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// Run performs one pass. Every step asks the database or memory whether it
// has work and reads the disk only for the drops a query named, so a
// volume with nothing due costs no syscalls under drops/ and a NAS disk
// can stay spun down between requests. Stalled uploads are swept before
// empty drops, deliberately: removing a dead pending row is what leaves a
// stalled upload's drop with nothing, and the empty sweep then removes it
// in the same pass rather than an hour later.
func (p *Pass) Run() Result {
	var r Result
	now := p.now()
	r.Reservations = p.FS.SweepReservations()
	r.Due, r.DueErr = p.DB.ApplyDue(now)
	r.Expired, r.ExpiredErr = p.sweepExpired(now)
	r.StalledParts, r.StalledRows, r.StalledErr = p.sweepStalled(now)
	r.Empty, r.EmptyErr = p.sweepEmpty(now)
	r.Incoming = p.FS.SweepIncoming(IncomingMaxAge)
	r.Changes, r.ChangesErr = p.DB.PruneChanges(now.Add(-metadb.ChangesRetention))
	r.OptimizeErr = p.DB.Optimize()
	return r
}

// sweepExpired removes drops whose expiry has passed: rows first, under a
// re-check inside the write transaction, then the directory.
func (p *Pass) sweepExpired(now time.Time) (int, error) {
	ids, err := p.DB.Expired(now)
	if err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, id := range ids {
		ok, err := p.DB.DeleteExpiredDrop(id, now)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !ok {
			continue
		}
		if err := p.FS.RemoveDrop(id); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", id, err))
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}

// sweepStalled clears the staging of uploads that stopped: a pending row
// declared more than the window ago loses the file it names, its part and
// its row when its part has not been written for the window, or when a
// final file already stands under files/ for it, which is a commit that
// renamed the part in and then failed to record its row and so leaves
// bytes nothing serves. The drop then stops telling visitors a file is
// still uploading when nothing is.
//
// Two rows stay. One whose part is fresh is a live upload. One with
// neither a part nor a file has nothing staged to clear: the client that
// declared it may not have sent a byte yet, its slug may already be in a
// link, and expiry and the empty sweep own it.
func (p *Pass) sweepStalled(now time.Time) (parts, rows int, err error) {
	window := dropfs.AbandonedUploadWindow()
	refs, err := p.DB.PendingFiles(now.Add(-window))
	if err != nil {
		return 0, 0, err
	}
	var errs []error
	for _, ref := range refs {
		staged := false
		if age, ok := p.FS.PartAge(ref.DropID, ref.Path); ok {
			if age < window {
				continue
			}
			staged = true
		} else if _, err := p.FS.Stat(ref.DropID, ref.Path); err != nil {
			continue
		}
		// The file goes before the row: a removal that fails leaves the row
		// for the next pass to try again, where dropping the row first would
		// strand the bytes with nothing naming them.
		if err := p.FS.RemoveFile(ref.DropID, ref.Path); err != nil {
			errs = append(errs, fmt.Errorf("%s/%s: %w", ref.DropID, ref.Path, err))
			continue
		}
		if staged {
			parts++
		}
		if err := p.DB.RemovePending(ref.DropID, ref.Path); err != nil {
			errs = append(errs, fmt.Errorf("%s/%s: %w", ref.DropID, ref.Path, err))
			continue
		}
		rows++
	}
	return parts, rows, errors.Join(errs...)
}

// sweepEmpty removes drops that never received a file, past the grace: a
// catch waits empty by design, a linked drop holds no uploads by
// construction, a drop with folder records is being built, and a drop with
// fresh staging is a transfer that may still resume. The database re-tests
// the first three inside the delete; the file layer answers the last.
func (p *Pass) sweepEmpty(now time.Time) (int, error) {
	// A migration import lands drop records before all their files, so an
	// in-flight import looks exactly like a pile of abandoned empty drops.
	if p.FS.Importing() {
		return 0, nil
	}
	cutoff := now.Add(-EmptyGrace)
	ids, err := p.DB.EmptyDrops(cutoff)
	if err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, id := range ids {
		if p.FS.HasRecentPart(id, dropfs.AbandonedUploadWindow()) {
			continue
		}
		ok, err := p.DB.DeleteEmptyDrop(id, cutoff)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !ok {
			continue
		}
		if err := p.FS.RemoveDrop(id); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", id, err))
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}
