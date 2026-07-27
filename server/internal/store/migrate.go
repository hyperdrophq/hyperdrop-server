// Store primitives used only by server-to-server migration: the two global
// mode flags, blob presence and resumable blob writes, share fingerprints for
// the delta pass, verbatim share import, and secret replacement.
package store

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

var (
	// ErrBlobOffset: the caller's resume offset does not match the bytes
	// already staged. Chains to ErrBadRequest so the API's 400 mapping covers it.
	ErrBlobOffset = fmt.Errorf("%w: blob offset mismatch", ErrBadRequest)
	// ErrBlobCorrupt: the assembled bytes do not hash to the declared name.
	// Deliberately NOT retried forever by the controller — this is corruption,
	// not congestion, and retrying would hide it.
	ErrBlobCorrupt = fmt.Errorf("%w: blob content does not match its hash", ErrBadRequest)
	// ErrBadHash: not 64 lowercase hex characters. Rejected before it can
	// reach the filesystem as a path component.
	ErrBadHash = fmt.Errorf("%w: malformed blob hash", ErrBadRequest)
)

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

// HasBlob reports whether the content with this hash is already stored.
func (s *Store) HasBlob(hash string) bool {
	if !validHash(hash) {
		return false
	}
	fi, err := os.Stat(s.blobPath(hash))
	return err == nil && fi.Mode().IsRegular()
}

// migratePartPath is where a partially-received blob is staged.
//
// Deliberately NOT under blobs/: GCBlobs walks that tree for nlink == 1 and
// would reclaim every in-flight partial mid-migration.
func (s *Store) migratePartPath(hash string) string {
	return filepath.Join(s.dataDir, "migrate-parts", hash[:2], hash+".part")
}

// BlobOffset reports how many bytes of this blob are already staged — the
// resume point. 0 when nothing is staged or the blob is already complete.
func (s *Store) BlobOffset(hash string) int64 {
	if !validHash(hash) {
		return 0
	}
	fi, err := os.Stat(s.migratePartPath(hash))
	if err != nil {
		return 0
	}
	return fi.Size()
}

// WriteBlobAt appends r to the staged partial for hash, starting at offset.
//
// total is the blob's full length, and it is what tells a partial chunk apart
// from a finished one: the content is hashed and committed only once the
// staged file reaches total. Without it, every intermediate chunk would fail
// its hash check and be discarded as corrupt — resume would be impossible.
// total <= 0 means single-shot (this call carries the whole blob), which is
// how a caller that already has the bytes in hand writes them.
//
// Idempotent: writing a blob the store already has is a no-op, so a retry
// after a lost response costs nothing.
func (s *Store) WriteBlobAt(hash string, r io.Reader, offset, total int64) error {
	if !validHash(hash) {
		return ErrBadHash
	}
	if s.HasBlob(hash) {
		return nil
	}
	part := s.migratePartPath(hash)
	if err := os.MkdirAll(filepath.Dir(part), 0o755); err != nil {
		return err
	}
	have := s.BlobOffset(hash)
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
		// Leave the partial in place: the next attempt resumes from whatever
		// landed, which is the entire point of staging.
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
		// Corruption, not congestion. Discard, so a retry starts clean rather
		// than appending onto bad bytes forever.
		os.Remove(part)
		return ErrBlobCorrupt
	}
	return s.adoptBlob(part, hash)
}

// adoptBlob moves a verified partial into the content-addressed store.
func (s *Store) adoptBlob(part, hash string) error {
	s.blobMu.Lock()
	defer s.blobMu.Unlock()
	blob := s.blobPath(hash)
	if err := os.MkdirAll(filepath.Dir(blob), 0o755); err != nil {
		return err
	}
	// EEXIST = a concurrent write of identical content won; its blob is just
	// as good, so drop ours.
	if err := os.Link(part, blob); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return os.Remove(part)
}

// Fingerprint is the delta pass's "has this share changed?" key.
//
// Both files matter. meta.json alone misses a file committed into a share the
// bulk pass already copied — exactly what happens to an early-links share whose
// uploads were still in flight — and entries.jsonl alone misses a password or
// expiry edited mid-migration.
//
// Comparable by ==, which is what makes the planner a plain map diff.
type Fingerprint struct {
	MetaMod     int64 `json:"metaMod"`
	MetaSize    int64 `json:"metaSize"`
	EntriesMod  int64 `json:"entriesMod"`
	EntriesSize int64 `json:"entriesSize"`
}

// ShareFingerprints stats every share directory. Cheap: two stats per share,
// no meta parsing.
func (s *Store) ShareFingerprints() (map[string]Fingerprint, error) {
	entries, err := os.ReadDir(filepath.Join(s.dataDir, "shares"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]Fingerprint{}, nil
		}
		return nil, err
	}
	out := make(map[string]Fingerprint, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		id := e.Name()
		var fp Fingerprint
		fi, err := os.Stat(filepath.Join(s.shareDir(id), "meta.json"))
		if err != nil {
			continue // half-created share: nothing to migrate yet
		}
		fp.MetaMod, fp.MetaSize = fi.ModTime().UnixNano(), fi.Size()
		if fi, err := os.Stat(s.entriesPath(id)); err == nil {
			fp.EntriesMod, fp.EntriesSize = fi.ModTime().UnixNano(), fi.Size()
		}
		out[id] = fp
	}
	return out, nil
}

// MissingBlobsError names the content the destination does not yet hold, so
// the source uploads exactly those and retries rather than guessing.
type MissingBlobsError struct{ Hashes []string }

func (e *MissingBlobsError) Error() string {
	return fmt.Sprintf("%d blob(s) not yet uploaded", len(e.Hashes))
}

// ImportShare writes a share received from another server verbatim: same ID,
// same slugs, same createdAt, same bcrypt hash. sh.Files carries the entries.
//
// Committed entries are hardlinked from the blob store, never copied — a copy
// would multiply a deduped file by the number of shares holding it and destroy
// dedup on every migration.
//
// Idempotent: re-importing rewrites meta and the entries log wholesale, so a
// retry after a lost response converges instead of duplicating.
func (s *Store) ImportShare(sh Share) error {
	if !ValidID(sh.ID) {
		return fmt.Errorf("%w: bad share id %q", ErrBadRequest, sh.ID)
	}
	var missing []string
	seen := map[string]bool{}
	for _, f := range sh.Files {
		if !ValidRelPath(f.Path) {
			return fmt.Errorf("%w: %q", ErrBadPath, f.Path)
		}
		if f.Pending {
			continue // declared, not uploaded: no content to link yet
		}
		if !validHash(f.SHA256) {
			return fmt.Errorf("%w for %q", ErrBadHash, f.Path)
		}
		if !s.HasBlob(f.SHA256) && !seen[f.SHA256] {
			seen[f.SHA256] = true
			missing = append(missing, f.SHA256)
		}
	}
	if len(missing) > 0 {
		return &MissingBlobsError{Hashes: missing}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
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
		if err := linkInto(s.blobPath(f.SHA256), final); err != nil {
			return err
		}
	}
	// writeMeta writes the entries log first, then meta.json, and keeps the
	// per-owner usage index current — exactly the invariants an import needs.
	return s.writeMeta(sh)
}

// secretLen is the size loadOrCreateSecret mints; an import must match it.
const secretLen = 32

// SetSecret replaces the per-volume HMAC key with the source server's, which is
// what makes ServerID() survive a migration. Without it, every client
// hard-blocks with "server-changed" the moment DNS points here.
//
// Safe to do in place only because a migration destination has no shares yet,
// and therefore no access cookies HMAC-bound to the old secret.
func (s *Store) SetSecret(secret []byte) error {
	if len(secret) != secretLen {
		return fmt.Errorf("%w: secret must be %d bytes, got %d", ErrBadRequest, secretLen, len(secret))
	}
	// 0600, matching loadOrCreateSecret — this is the cookie-signing key.
	if err := os.WriteFile(filepath.Join(s.dataDir, "secret"), secret, 0o600); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secret = append([]byte(nil), secret...)
	return nil
}

// SetReadOnly switches the store between accepting and refusing mutations.
// Reads are never affected — during a migration cutover the source must go on
// serving downloads while it stops accepting new shares.
func (s *Store) SetReadOnly(v bool) { s.readOnly.Store(v) }

// ReadOnly reports whether mutations are currently refused.
func (s *Store) ReadOnly() bool { return s.readOnly.Load() }

// SetImporting marks a migration import in progress, which suspends the
// sweepers. See the field comment on Store.importing for why.
func (s *Store) SetImporting(v bool) { s.importing.Store(v) }

// Importing reports whether a migration import is in progress.
func (s *Store) Importing() bool { return s.importing.Load() }
