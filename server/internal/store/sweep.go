package store

import (
	"io/fs"
	"path/filepath"
	"strings"
	"time"
)

// SweepEmpty deletes shares that were created but never received a file —
// the client crashed or lost its network for good. A share survives if it
// has any **committed** file (a pending-only manifest doesn't count), is
// younger than grace, or has a .part touched within grace (an upload is in
// flight). Returns the number deleted.
func (s *Store) SweepEmpty(grace time.Duration) (int, error) {
	// A migration import lands share records before all their blobs, so an
	// in-flight import looks exactly like a pile of abandoned empty shares.
	if s.Importing() {
		return 0, nil
	}
	n := 0
	// Candidates come from the index; deleteIf re-checks each under the same
	// lock hold that removes it, so a file committed between the scan and
	// the delete keeps its share (recordFile holds that lock too).
	for _, id := range s.emptyCandidateIDs(time.Now().Add(-grace)) {
		cond := func(sh Share) bool {
			// A receive share WAITS empty for a stranger to fill it: empty is
			// its normal state, never abandonment, so the sweep must not
			// touch it however old it grows.
			return !sh.Receive && !sh.HasCommitted() && time.Since(sh.CreatedAt) >= grace &&
				!s.hasRecentPart(id, grace)
		}
		if ok, _ := s.deleteIf(id, cond); ok {
			n++
		}
	}
	return n, nil
}

// hasRecentPart reports whether any .part under the share was modified
// within window — the resume state of a live upload.
func (s *Store) hasRecentPart(id string, window time.Duration) bool {
	recent := false
	filepath.WalkDir(filepath.Join(s.shareDir(id), partsDirName),
		func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".part") {
				return nil
			}
			if fi, err := d.Info(); err == nil && time.Since(fi.ModTime()) < window {
				recent = true
			}
			return nil
		})
	return recent
}
