// Store primitives for per-account backup restore: staged blob uploads that
// live OUTSIDE blobs/ until their share record lands, admission checks that
// count staged bytes against the owner's quota, the verbatim share writer,
// and the stale-staging sweep.
//
// The staging discipline is the load-bearing difference from migration.
// Migration adopts a completed blob into blobs/ immediately and suspends the
// sweepers for the whole import, because an adopted blob waits at nlink == 1
// (GC food) until its share record arrives. A restore targets a LIVE server
// whose sweepers must keep running, so a verified blob stays under
// restore-parts/ and is adopted by RestoreShare via commitPart, which links
// it into blobs/ AND into the share under one blobMu hold. GCBlobs re-checks
// its candidates under blobMu, so it can never observe the blob at nlink 1.
package store

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ErrOwnedElsewhere: the share ID a restore is writing already exists on this
// server and belongs to a different account.
var ErrOwnedElsewhere = errors.New("share id belongs to another account")

// restoreStagingMaxAge is how long an abandoned staged blob survives before
// the housekeeping pass reclaims it. Long enough that a huge multi-day
// restore over a slow line never loses its progress mid-run.
const restoreStagingMaxAge = 24 * time.Hour

// validOwnerSegment guards every staging path built from an account name.
// Usernames are already single path segments on this server (accounts live at
// users/<name>.json), so anything else here is a caller bug, not user input.
func validOwnerSegment(owner string) bool {
	return owner != "" && owner != "." && !strings.ContainsAny(owner, "/\\") &&
		filepath.IsLocal(owner)
}

// restorePartPath is where a partially-received restore blob is staged.
func (s *Store) restorePartPath(owner, hash string) string {
	return s.restoreDonePath(owner, hash) + ".part"
}

// restoreDonePath is where a complete, hash-verified restore blob waits for
// its share record. Deliberately NOT under blobs/ (see the package comment).
func (s *Store) restoreDonePath(owner, hash string) string {
	return filepath.Join(s.dataDir, "restore-parts", owner, hash[:2], hash)
}

// RestoreHasBlob reports whether this server already holds the content: in
// the blob store proper, or verified in the owner's restore staging.
func (s *Store) RestoreHasBlob(owner, hash string) bool {
	if !validHash(hash) || !validOwnerSegment(owner) {
		return false
	}
	if s.HasBlob(hash) {
		return true
	}
	fi, err := os.Stat(s.restoreDonePath(owner, hash))
	return err == nil && fi.Mode().IsRegular()
}

// RestoreBlobOffset reports how many bytes of this blob are staged for the
// owner: the resume point. 0 when nothing partial is staged.
func (s *Store) RestoreBlobOffset(owner, hash string) int64 {
	if !validHash(hash) || !validOwnerSegment(owner) {
		return 0
	}
	fi, err := os.Stat(s.restorePartPath(owner, hash))
	if err != nil {
		return 0
	}
	return fi.Size()
}

// RestoreBlobAt appends r to the owner's staged partial for hash, starting at
// offset. total is the blob's full length; the content is hash-verified and
// marked complete only once the staged file reaches it (the WriteBlobAt
// contract). Idempotent: a blob the server already holds is a no-op.
func (s *Store) RestoreBlobAt(owner, hash string, r io.Reader, offset, total int64) error {
	if !validHash(hash) {
		return ErrBadHash
	}
	if !validOwnerSegment(owner) {
		return fmt.Errorf("%w: bad owner %q", ErrBadRequest, owner)
	}
	if s.RestoreHasBlob(owner, hash) {
		return nil
	}
	part := s.restorePartPath(owner, hash)
	if err := os.MkdirAll(filepath.Dir(part), 0o755); err != nil {
		return err
	}
	s.restoreDirty.Store(true)
	have := s.RestoreBlobOffset(owner, hash)
	if offset != have {
		return fmt.Errorf("%w: have %d, got %d", ErrBlobOffset, have, offset)
	}

	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	n, copyErr := CopyBuffer(f, r)
	if copyErr == nil {
		copyErr = f.Sync()
	}
	if closeErr := f.Close(); copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		// Leave the partial: the next attempt resumes from whatever landed.
		return copyErr
	}
	if total > 0 && offset+n < total {
		return nil // more chunks to come; nothing to verify yet
	}

	got, err := hashFile(part)
	if err != nil {
		return err
	}
	if got != hash {
		// Corruption, not congestion: discard so a retry starts clean.
		os.Remove(part)
		return ErrBlobCorrupt
	}
	// Verified and complete, but NOT adopted into blobs/: it waits here for
	// RestoreShare, so it is never GC-visible at nlink 1.
	return os.Rename(part, s.restoreDonePath(owner, hash))
}

// OpenBlob opens the stored content with this hash for reading, reporting its
// size: what the backup stream serves. ErrNotFound when the store lacks it.
func (s *Store) OpenBlob(hash string) (*os.File, int64, error) {
	if !validHash(hash) {
		return nil, 0, ErrBadHash
	}
	f, err := os.Open(s.blobPath(hash))
	if err != nil {
		return nil, 0, fmt.Errorf("%w: no blob %s", ErrNotFound, hash)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, fi.Size(), nil
}

// RestoreStagedBytes sums the owner's staged restore bytes, partial and
// verified alike: what the admission check counts against their quota.
func (s *Store) RestoreStagedBytes(owner string) int64 {
	if !validOwnerSegment(owner) {
		return 0
	}
	var sum int64
	filepath.WalkDir(filepath.Join(s.dataDir, "restore-parts", owner),
		func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if fi, err := d.Info(); err == nil {
				sum += fi.Size()
			}
			return nil
		})
	return sum
}

// CheckRestoreAdmission refuses restore bytes an account has no room for:
// committed usage plus already-staged bytes plus addBytes must fit the quota,
// and the disk's system reserve must hold. Staging is how a restore holds
// bytes before any share record exists, so without this an account could fill
// the disk through staging alone (the guest-containment rule).
func (s *Store) CheckRestoreAdmission(owner string, addBytes int64) error {
	if addBytes <= 0 {
		return nil
	}
	if s.Limits != nil {
		if quota, _ := s.Limits(owner); quota > 0 {
			used, _ := s.OwnerUsage(owner)
			staged := s.RestoreStagedBytes(owner)
			if used+staged+addBytes > quota {
				left := max(quota-used-staged, 0)
				return fmt.Errorf("%w: %s of your %s quota is left and this restore needs %s",
					ErrQuota, fmtBytes(left), fmtBytes(quota), fmtBytes(addBytes))
			}
		}
	}
	if s.DiskSpace != nil {
		if free, total, err := s.DiskSpace(s.dataDir); err == nil {
			if usable := free - s.systemReserve(total); addBytes > usable {
				return fmt.Errorf("%w: it has %s usable and this restore needs %s",
					ErrNoSpace, fmtBytes(max(usable, 0)), fmtBytes(addBytes))
			}
		}
	}
	return nil
}

// RestoreShare writes a share from a backup archive verbatim: same ID, same
// slugs, same createdAt, same bcrypt hash — except Owner, which is forced to
// the caller, because a restore creates the caller's shares whatever account
// name the archive was taken under.
//
// Unlike ImportShare it carries the checks a live multi-user server needs: a
// colliding ID owned by another account is refused, quota and the per-share
// cap are enforced with overwrite credit, and an overwrite removes the
// dirents its new record no longer names. Idempotent for the same input.
func (s *Store) RestoreShare(owner string, sh Share) (Share, error) {
	if !ValidID(sh.ID) {
		return Share{}, fmt.Errorf("%w: bad share id %q", ErrBadRequest, sh.ID)
	}
	if !validOwnerSegment(owner) {
		return Share{}, fmt.Errorf("%w: bad owner %q", ErrBadRequest, owner)
	}
	var missing []string
	seen := map[string]bool{}
	var newTotal int64
	for _, f := range sh.Files {
		if !ValidRelPath(f.Path) {
			return Share{}, fmt.Errorf("%w: %q", ErrBadPath, f.Path)
		}
		if f.Pending {
			continue // declared, not uploaded: no content to link
		}
		if !validHash(f.SHA256) {
			return Share{}, fmt.Errorf("%w for %q", ErrBadHash, f.Path)
		}
		newTotal += f.Size
		if !s.RestoreHasBlob(owner, f.SHA256) && !seen[f.SHA256] {
			seen[f.SHA256] = true
			missing = append(missing, f.SHA256)
		}
	}
	if err := validFolders(sh.ID, sh.Folders); err != nil {
		return Share{}, err
	}
	if len(missing) > 0 {
		return Share{}, &MissingBlobsError{Hashes: missing}
	}

	var old Share
	var oldTotal int64
	overwrite := false
	switch existing, err := s.Get(sh.ID); {
	case err == nil:
		if existing.Owner != owner {
			return Share{}, ErrOwnedElsewhere
		}
		old, overwrite = existing, true
		for _, f := range old.Files {
			if !f.Pending {
				oldTotal += f.Size
			}
		}
	case errors.Is(err, ErrNotFound):
		// New id: nothing to credit.
	default:
		return Share{}, err
	}
	sh.Owner = owner
	if err := s.recheckLimits(owner, newTotal, oldTotal); err != nil {
		return Share{}, err
	}

	var consumedStaging []string
	unlock := s.lockShare(sh.ID)
	err := func() error {
		dir := s.shareDir(sh.ID)
		if err := os.MkdirAll(filepath.Join(dir, "files"), 0o755); err != nil {
			return err
		}
		for _, f := range sh.Files {
			if f.Pending {
				continue
			}
			final := filepath.Join(dir, "files", filepath.FromSlash(f.Path))
			if err := os.MkdirAll(filepath.Dir(final), 0o755); err != nil {
				return err
			}
			tmp, err := s.partPath(sh.ID, f.Path)
			if err != nil {
				return err
			}
			if s.HasBlob(f.SHA256) {
				if err := linkInto(s.blobPath(f.SHA256), final, tmp+".lnk"); err != nil {
					return err
				}
				continue
			}
			// commitPart adopts the staged blob into blobs/ and links it into
			// the share under ONE blobMu hold: never GC-visible at nlink 1.
			staged := s.restoreDonePath(owner, f.SHA256)
			if _, err := s.commitPart(staged, final, f.SHA256); err != nil {
				return err
			}
			consumedStaging = append(consumedStaging, staged)
		}
		return s.writeMeta(sh.ID, sh)
	}()
	unlock()
	if err != nil {
		return Share{}, err
	}

	for _, staged := range consumedStaging {
		os.Remove(staged) // adopted into blobs/; best-effort cleanup
	}
	if overwrite {
		s.removeStaleRestoredFiles(sh, old)
	}
	return sh, nil
}

// removeStaleRestoredFiles unlinks the dirents an overwrite's new record no
// longer names, prunes emptied directories, and marks the blob GC dirty so
// anything orphaned is reclaimed on the next pass.
func (s *Store) removeStaleRestoredFiles(sh, old Share) {
	keep := make(map[string]bool, len(sh.Files))
	for _, f := range sh.Files {
		keep[f.Path] = true
	}
	filesRoot := filepath.Join(s.shareDir(sh.ID), "files")
	removed := false
	for _, f := range old.Files {
		if f.Pending || keep[f.Path] {
			continue
		}
		p := filepath.Join(filesRoot, filepath.FromSlash(f.Path))
		if os.Remove(p) == nil {
			removed = true
		}
		// Prune now-empty parents up to (not including) files/.
		for d := filepath.Dir(p); d != filesRoot; d = filepath.Dir(d) {
			if os.Remove(d) != nil {
				break
			}
		}
	}
	if removed {
		s.blobsDirty.Store(true)
	}
}

// SweepRestoreStaging removes staged restore blobs (partial and verified)
// older than maxAge and prunes emptied directories. It reports how many files
// it removed. The pass asks memory first: with no restore activity recorded,
// it costs zero syscalls, keeping the idle-housekeeping property.
func (s *Store) SweepRestoreStaging(maxAge time.Duration) int {
	if !s.restoreDirty.Load() {
		return 0
	}
	root := filepath.Join(s.dataDir, "restore-parts")
	n := 0
	live := 0
	var dirs []string
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != root {
				dirs = append(dirs, p)
			}
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		if time.Since(fi.ModTime()) > maxAge {
			if os.Remove(p) == nil {
				n++
			}
			return nil
		}
		live++
		return nil
	})
	// Deepest first, so an emptied chain collapses.
	for i := len(dirs) - 1; i >= 0; i-- {
		os.Remove(dirs[i])
	}
	if live == 0 {
		os.Remove(root)
		s.restoreDirty.Store(false)
	}
	return n
}
