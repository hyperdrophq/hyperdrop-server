// Content-addressed blob storage: every committed file's bytes live once at
// <dataDir>/blobs/<hash[:2]>/<hash> and share paths are hardlinks to it, so
// duplicate uploads cost no extra disk. A blob whose nlink drops to 1 (only
// the blobs/ entry left) is garbage-collected.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := CopyBuffer(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *Store) blobPath(hash string) string {
	return filepath.Join(s.dataDir, "blobs", hash[:2], hash)
}

// linkInto hardlinks src at dst, atomically replacing whatever was there
// (plain link would EEXIST on re-upload). tmp is the staging name for the
// rename and MUST live outside the share's files/ tree — deriving it from dst
// meant committing "a" unlinked a user's committed file called "a.lnk".
func linkInto(src, dst, tmp string) error {
	if err := os.MkdirAll(filepath.Dir(tmp), 0o755); err != nil {
		return err
	}
	os.Remove(tmp)
	if err := os.Link(src, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// commitPart replaces the old rename-into-place: the completed .part is
// folded into the blob store (or dropped in favor of an existing identical
// blob) and hardlinked at final. hash is the content's sha256 when the caller
// streamed it through a digest already; "" hashes the .part from disk.
// Returns the content hash. The .part itself is deliberately KEPT - the
// caller removes it only after the entry is recorded, because until then the
// fresh .part is the one thing telling SweepEmpty this share is alive.
func (s *Store) commitPart(part, final, hash string) (string, error) {
	if hash == "" {
		var err error
		if hash, err = hashFile(part); err != nil {
			return "", err
		}
	}
	s.blobMu.Lock()
	defer s.blobMu.Unlock()
	blob := s.blobPath(hash)
	if err := os.MkdirAll(filepath.Dir(blob), 0o755); err != nil {
		return "", err
	}
	// EEXIST = a concurrent or earlier upload of identical content won; use its blob.
	if err := os.Link(part, blob); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
		// Adopting an existing blob means serving ITS bytes for this upload,
		// so it has to be the same content. A size mismatch proves it is not,
		// and is the cheap check that catches a blob whose bytes were altered
		// after it was written.
		fi, statErr := os.Stat(blob)
		pfi, pErr := os.Stat(part)
		if statErr != nil || pErr != nil {
			return "", fmt.Errorf("verifying existing blob %s: %v/%v", hash, statErr, pErr)
		}
		if fi.Size() != pfi.Size() {
			return "", fmt.Errorf("blob %s is %d bytes, upload is %d", hash, fi.Size(), pfi.Size())
		}
	}
	if err := linkInto(blob, final, part+".lnk"); err != nil {
		return "", err
	}
	return hash, nil
}

// ErrNoBlob: LinkExisting found no stored content with that hash/size — the
// client must upload the bytes.
var ErrNoBlob = errors.New("no such blob")

// validHash guards every filesystem path built from a caller-supplied hash.
// Only 64 lowercase hex characters — which cannot contain a separator or a dot
// segment, so path traversal is impossible by construction.
func validHash(hash string) bool {
	if len(hash) != 64 {
		return false
	}
	for i := 0; i < len(hash); i++ {
		c := hash[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// appendBlobPart durably appends a chunk and verifies completed content.
// Callers validate the path and offset and choose how to commit a verified part.
func appendBlobPart(part, hash string, r io.Reader, offset, total int64) (bool, error) {
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return false, err
	}
	n, copyErr := CopyBuffer(f, r)
	if copyErr == nil {
		copyErr = f.Sync()
	}
	if closeErr := f.Close(); copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		// Leave the partial in place: the next attempt resumes from whatever
		// landed, which is the entire point of staging.
		return false, copyErr
	}
	if total > 0 && offset+n < total {
		return false, nil // more chunks to come; nothing to verify yet
	}

	got, err := hashFile(part)
	if err != nil {
		return false, err
	}
	if got != hash {
		// Corruption, not congestion. Discard, so a retry starts clean rather
		// than appending onto bad bytes forever.
		os.Remove(part)
		return false, ErrBlobCorrupt
	}
	return true, nil
}

// LinkExisting satisfies an upload from the blob store: when content with
// the given hash (and size, as a sanity check) already exists, it is
// hardlinked into the share and recorded — no transfer needed. Returns the
// committed entry.
func (s *Store) LinkExisting(id, relPath, hash string, size int64, cm CommitMeta) (FileEntry, error) {
	if !ValidRelPath(relPath) {
		return FileEntry{}, fmt.Errorf("%w: %q", ErrBadPath, relPath)
	}
	if !validHash(hash) {
		return FileEntry{}, fmt.Errorf("%w: sha256 must be 64 lowercase hex chars", ErrBadRequest)
	}
	// This is a commit like any PUT's, so it takes the same per-path lock.
	// Without it, /link slotting between a concurrent PUT's blob link and its
	// entry record left the dirent pointing at one writer's blob under an
	// entry describing the other's bytes - and both writers stage through the
	// same ".lnk" name below.
	unlock := s.lockPath(id, relPath)
	defer unlock()
	if _, err := s.GetMeta(id); err != nil {
		return FileEntry{}, err
	}
	s.blobMu.Lock()
	defer s.blobMu.Unlock()
	blob := s.blobPath(hash)
	fi, err := os.Stat(blob)
	if errors.Is(err, fs.ErrNotExist) {
		return FileEntry{}, ErrNoBlob
	}
	if err != nil {
		return FileEntry{}, err
	}
	if fi.Size() != size {
		return FileEntry{}, ErrNoBlob
	}
	final := filepath.Join(s.shareDir(id), "files", filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(final), 0o755); err != nil {
		return FileEntry{}, err
	}
	tmp, err := s.partPath(id, relPath)
	if err != nil {
		return FileEntry{}, err
	}
	if err := linkInto(blob, final, tmp+".lnk"); err != nil {
		return FileEntry{}, err
	}
	return s.recordFile(id, relPath, size, hash, cm)
}

// removeIfOrphan deletes a blob file iff nothing else links it (nlink == 1:
// only the blobs/ entry itself). Callers MUST hold blobMu, so the count
// can't change between the check and the remove. Reports whether it removed.
func (s *Store) removeIfOrphan(path string) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink == 1 {
		return os.Remove(path) == nil
	}
	return false
}

// gcBlobHashes removes exactly the given blobs when nothing references them
// anymore (nlink == 1) — the targeted form of GCBlobs a share deletion uses.
// Best-effort; serialized against commitPart/LinkExisting like GCBlobs.
func (s *Store) gcBlobHashes(hashes map[string]bool) {
	// A migration import parks blobs at nlink 1 until their share record
	// lands, and deletes are the one write an importing server still
	// accepts - so this targeted pass has to sit out an import exactly like
	// GCBlobs does. The delete already marked blobsDirty, and GCBlobs (which
	// re-checks Importing before consuming the flag) reclaims afterwards.
	if len(hashes) == 0 || s.Importing() {
		return
	}
	s.blobMu.Lock()
	defer s.blobMu.Unlock()
	for h := range hashes {
		s.removeIfOrphan(s.blobPath(h))
	}
}

// GCBlobs removes blobs no share references anymore (nlink == 1: only the
// blobs/ entry itself). The pass is skipped entirely while blobsDirty is
// clear — nothing can have become orphaned without a delete/replace. The
// tree walk runs lock-free so it never stalls upload commits; candidates
// are re-checked under blobMu (serialized against commitPart/LinkExisting)
// before removal, so a blob can't vanish under a concurrent link.
func (s *Store) GCBlobs() (int, error) {
	// Checked BEFORE the dirty flag is consumed, so the pass that was skipped
	// during an import still runs once the import finishes.
	if s.Importing() {
		return 0, nil
	}
	if !s.blobsDirty.Swap(false) {
		return 0, nil
	}
	var candidates []string
	root := filepath.Join(s.dataDir, "blobs")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil // no blobs yet
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink == 1 {
			candidates = append(candidates, p)
		}
		return nil
	})
	if err != nil {
		s.blobsDirty.Store(true) // walk failed; retry next tick
		return 0, err
	}
	n := 0
	s.blobMu.Lock()
	defer s.blobMu.Unlock()
	for _, p := range candidates {
		if s.removeIfOrphan(p) {
			n++
		}
	}
	return n, nil
}
