package store

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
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
			// A LINKED share holds no files of its own by construction: its
			// content lives under a linked root, so empty is what it always
			// looks like from here.
			// The part window is the ABANDONED-UPLOAD one, not the grace: a
			// share whose bytes stopped an hour ago is a transfer that may
			// still resume, and deleting it would take the resume state with
			// it (see AbandonedUploadWindow).
			// A share holding explicit folders is one being built: its
			// records are its content.
			return !sh.Receive && !sh.Linked() && !sh.HasCommitted() && len(sh.Folders) == 0 &&
				time.Since(sh.CreatedAt) >= grace &&
				!s.hasRecentPart(id, AbandonedUploadWindow())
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

// SweepStalledUploads clears the staging of uploads that stopped: every .part
// nothing has written to for window is deleted, and the PENDING entry it was
// staging for goes with it, so the share stops telling visitors a file is
// "still uploading" when nothing is. A share left with no files at all is
// then an empty share, which SweepEmpty removes in the same pass.
//
// Candidates come from the staged set in memory (see markStaged), never from
// a walk of the shares tree: a server with no upload in flight reads nothing.
// Returns how many partials and how many entries went.
func (s *Store) SweepStalledUploads(window time.Duration) (parts, entries int) {
	for _, id := range s.stagedIDs() {
		dir := filepath.Join(s.shareDir(id), partsDirName)
		found, alive, stale := readParts(dir, window)
		if !found {
			s.unmarkStaged(id)
			continue
		}
		for _, name := range stale {
			removePart(filepath.Join(dir, name))
			parts++
		}
		if alive == 0 {
			s.unmarkStaged(id)
		}
		if len(stale) > 0 {
			entries += s.dropPendingFor(id, stale)
		}
	}
	return parts, entries
}

// readParts splits a share's parts/ dir into what is still being written and
// what has gone quiet for window. `found` is false when the directory holds
// no staging at all, which is what retires the share from the staged set.
func readParts(dir string, window time.Duration) (found bool, alive int, stale []string) {
	list, err := os.ReadDir(dir)
	if err != nil {
		return false, 0, nil
	}
	for _, e := range list {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".part") {
			continue
		}
		found = true
		fi, err := e.Info()
		if err != nil {
			continue
		}
		if time.Since(fi.ModTime()) < window {
			alive++
			continue
		}
		stale = append(stale, e.Name())
	}
	return found, alive, stale
}

// dropPendingFor removes the pending entries whose staging was just deleted.
// A .part is named by the hash of its relpath (see partPath), so the entries
// are matched by hashing each one rather than by storing the reverse map.
// COMMITTED entries are never touched: their bytes are in the blob store and
// a leftover .part beside them says nothing about them.
func (s *Store) dropPendingFor(id string, staleParts []string) int {
	sh, err := s.getRaw(id)
	if err != nil {
		return 0
	}
	gone := make(map[string]bool, len(staleParts))
	for _, name := range staleParts {
		gone[strings.TrimSuffix(name, ".part")] = true
	}
	var drop []string
	for _, f := range sh.Files {
		if !f.Pending {
			continue
		}
		sum := sha256.Sum256([]byte(f.Path))
		if gone[hex.EncodeToString(sum[:])] {
			drop = append(drop, f.Path)
		}
	}
	if len(drop) == 0 {
		return 0
	}
	if _, err := s.RemoveFiles(id, drop); err != nil {
		return 0
	}
	return len(drop)
}
