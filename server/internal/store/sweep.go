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
	// Candidates come from the index; each is re-read before deletion so a
	// file committed between the scan and the delete keeps its share.
	for _, id := range s.emptyCandidateIDs(time.Now().Add(-grace)) {
		sh, err := s.getRaw(id)
		if err != nil || sh.HasCommitted() || time.Since(sh.CreatedAt) < grace {
			continue
		}
		if s.hasRecentPart(id, grace) {
			continue
		}
		if s.Delete(id) == nil {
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
