// Package store persists shares on the filesystem: one directory per share
// holding meta.json and the uploaded files. No database.
//
//	<dataDir>/shares/<id>/meta.json
//	<dataDir>/shares/<id>/files/<relative path>
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"hyperdrop/server/internal/mimetype"
)

var (
	ErrNotFound = errors.New("share not found")
	// ErrBadRequest: the client sent something malformed (bad path, bad
	// offsets, corrupt body) — the API maps anything wrapping it to 400.
	ErrBadRequest = errors.New("bad request")
	// ErrBadPath rejects malformed relative file paths. It chains to
	// ErrBadRequest, so the API's single 400 mapping covers it too.
	ErrBadPath error = badPath{}
	// ErrDiskFull: the upload would dip into the configured free-disk
	// reserve, or the disk ran out mid-write (ENOSPC).
	ErrDiskFull = errors.New("disk almost full")
)

// badPath is ErrBadPath's type: its own message, Unwrap-chained to
// ErrBadRequest.
type badPath struct{}

func (badPath) Error() string { return "invalid file path" }
func (badPath) Unwrap() error { return ErrBadRequest }

// OffsetError rejects a resumable append whose Upload-Offset doesn't match
// the pending bytes on disk; Offset is what the server actually has, so the
// client can re-sync.
type OffsetError struct{ Offset int64 }

func (e *OffsetError) Error() string {
	return fmt.Sprintf("offset mismatch: server has %d bytes", e.Offset)
}

// partMaxAge is how long an interrupted upload's .part file survives server
// restarts before the startup sweep discards it.
const partMaxAge = 24 * time.Hour

// DiskUsage is what GET /api/usage reports.
type DiskUsage struct {
	TotalBytes     int64 `json:"totalBytes"`
	UsedBytes      int64 `json:"usedBytes"`
	FreeBytes      int64 `json:"freeBytes"`
	HyperdropBytes int64 `json:"hyperdropBytes"`
	ReservePercent int   `json:"reservePercent"`
	// ReserveBytes: the actual bytes kept free for the system —
	// max(percent, 1 GB floor on real disks).
	ReserveBytes int64 `json:"reserveBytes"`
}

type FileEntry struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	// Slug is the file's public URL token (UUIDv4): links are
	// /v/{share}/{slug}, so URLs never leak the original filename. The
	// original name is restored via Content-Disposition when serving.
	Slug string `json:"slug"`
	// SHA256 is the hex content hash — the file's identity in the blob
	// store (dedup).
	SHA256 string `json:"sha256,omitempty"`
	// Mime is the content type resolved at commit time (extension first,
	// content sniff fallback) — the basis of the API's per-file "viewable"
	// verdict. Empty only when the file was unreadable at commit.
	Mime string `json:"mime,omitempty"`
}

type Share struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Folder marks a share created from a single folder (declared by the
	// client at creation); the listing page shows a folder icon for it
	// instead of a file icon.
	Folder bool `json:"folder,omitempty"`
	// Kind distinguishes special share types. "" = regular files;
	// "note" = a client-side-encrypted secure note (the single stored file
	// is the ciphertext envelope; /s/{id} renders the decrypt page).
	Kind      string    `json:"kind,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	// ExpiresAt: when set, the share is gone after this instant (public
	// routes 404, the sweeper deletes it). nil = never expires.
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	// PasswordHash: bcrypt hash gating the public routes. Empty = open.
	// Server-only — the API never returns it.
	PasswordHash string `json:"passwordHash,omitempty"`
	// PasswordGen increments on every password set/change/removal. Access
	// cookies are HMAC-bound to it, so any password change revokes cookies
	// issued before it.
	PasswordGen int `json:"passwordGen,omitempty"`
	// Pending holds scheduled password/expiry changes (at most one per
	// kind), applied when their time comes. See edit.go.
	Pending []PendingAction `json:"pending,omitempty"`
	Files   []FileEntry     `json:"files"`
}

// Expired reports whether the share's expiry has passed.
func (s Share) Expired() bool {
	return s.ExpiresAt != nil && time.Now().After(*s.ExpiresAt)
}

// CreateOptions configures a new share.
type CreateOptions struct {
	Name         string
	Folder       bool
	Kind         string     // "" = files, "note" = secure note
	PasswordHash string     // bcrypt hash, or "" for an open share
	ExpiresAt    *time.Time // nil = never
}

// Store manages the shares directory tree.
type Store struct {
	dataDir string
	mu      sync.Mutex // serializes meta.json read-modify-write
	blobMu  sync.Mutex // serializes blob create/link vs GC
	// ReservePercent is the share of total disk kept free: uploads that
	// would dip into the reserve fail with ErrDiskFull. 0 disables the check.
	ReservePercent int
	// DiskSpace probes free/total bytes of the filesystem holding dir.
	// Replaced in tests; New sets the real Statfs probe.
	DiskSpace func(dir string) (free, total int64, err error)
	// secret is the per-server HMAC key (see Secret).
	secret []byte
	// resMu guards reservations (see reserve.go).
	resMu        sync.Mutex
	reservations map[string]reservation
}

// New opens (creating if needed) the data directory and removes abandoned
// .part files (older than partMaxAge). Fresh .part files are kept — they are
// the resume state of uploads interrupted by a restart.
func New(dataDir string) (*Store, error) {
	sharesDir := filepath.Join(dataDir, "shares")
	if err := os.MkdirAll(sharesDir, 0o755); err != nil {
		return nil, err
	}
	err := filepath.WalkDir(sharesDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".part") {
			if fi, err := d.Info(); err == nil && time.Since(fi.ModTime()) > partMaxAge {
				return os.Remove(path)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("cleaning .part files: %w", err)
	}
	secret, err := loadOrCreateSecret(dataDir)
	if err != nil {
		return nil, err
	}
	return &Store{dataDir: dataDir, DiskSpace: statfsSpace, secret: secret}, nil
}

// Secret returns the per-server HMAC key used to sign public-access cookies.
func (s *Store) Secret() []byte { return s.secret }

// loadOrCreateSecret reads <dataDir>/secret, creating a 32-byte random one on
// first run. Persisted so cookies survive restarts.
func loadOrCreateSecret(dataDir string) ([]byte, error) {
	path := filepath.Join(dataDir, "secret")
	if b, err := os.ReadFile(path); err == nil && len(b) >= 32 {
		return b, nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return nil, err
	}
	return b, nil
}

const idAlphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// NewID returns a 10-char base58 identifier (~58 bits of entropy).
func NewID() string {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failure is unrecoverable
	}
	for i, v := range b {
		b[i] = idAlphabet[int(v)%len(idAlphabet)]
	}
	return string(b)
}

// NewUUID returns a random (version 4) UUID string — the public slug for
// uploaded files.
func NewUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failure is unrecoverable
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// statfsSpace reads the filesystem stats for dir. Field widths differ
// between darwin and Linux, hence the explicit conversions.
func statfsSpace(dir string) (free, total int64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, 0, err
	}
	bsize := int64(st.Bsize)
	return int64(st.Bavail) * bsize, int64(st.Blocks) * bsize, nil
}

// Usage reports whole-disk stats plus the total bytes held in shares.
func (s *Store) Usage() (DiskUsage, error) {
	free, total, err := s.DiskSpace(s.dataDir)
	if err != nil {
		return DiskUsage{}, err
	}
	shares, err := s.List()
	if err != nil {
		return DiskUsage{}, err
	}
	var hd int64
	for _, sh := range shares {
		for _, f := range sh.Files {
			hd += f.Size
		}
	}
	return DiskUsage{TotalBytes: total, UsedBytes: total - free, FreeBytes: free,
		HyperdropBytes: hd, ReservePercent: s.ReservePercent,
		ReserveBytes: s.systemReserve(total)}, nil
}

func (s *Store) CreateShare(opts CreateOptions) (Share, error) {
	sh := Share{
		ID: NewID(), Name: opts.Name, Folder: opts.Folder, Kind: opts.Kind,
		CreatedAt: time.Now().UTC().Truncate(time.Second),
		ExpiresAt: opts.ExpiresAt, PasswordHash: opts.PasswordHash,
		Files: []FileEntry{},
	}
	if err := os.MkdirAll(filepath.Join(s.shareDir(sh.ID), "files"), 0o755); err != nil {
		return Share{}, err
	}
	if err := s.writeMeta(sh); err != nil {
		return Share{}, err
	}
	return sh, nil
}

// Get returns the share, first applying (and persisting) any scheduled
// change whose time has come — so a pending "remove password in 1 h" takes
// effect at the exact scheduled second for every reader.
func (s *Store) Get(id string) (Share, error) {
	sh, err := s.getRaw(id)
	if err != nil {
		return Share{}, err
	}
	if sh.hasDue(time.Now()) {
		return s.applyDueAndPersist(id)
	}
	return sh, nil
}

// getRaw reads meta.json without touching pending actions. Internal callers
// that already hold s.mu MUST use this, not Get.
func (s *Store) getRaw(id string) (Share, error) {
	data, err := os.ReadFile(filepath.Join(s.shareDir(id), "meta.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return Share{}, ErrNotFound
	}
	if err != nil {
		return Share{}, err
	}
	var sh Share
	if err := json.Unmarshal(data, &sh); err != nil {
		return Share{}, fmt.Errorf("corrupt meta for %s: %w", id, err)
	}
	if sh.Files == nil {
		sh.Files = []FileEntry{}
	}
	return sh, nil
}

func (s *Store) List() ([]Share, error) {
	entries, err := os.ReadDir(filepath.Join(s.dataDir, "shares"))
	if err != nil {
		return nil, err
	}
	shares := []Share{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		sh, err := s.Get(e.Name())
		if err != nil {
			continue // skip half-created/corrupt entries rather than failing the list
		}
		shares = append(shares, sh)
	}
	sort.Slice(shares, func(i, j int) bool { return shares[i].CreatedAt.After(shares[j].CreatedAt) })
	return shares, nil
}

func (s *Store) Delete(id string) error {
	sh, err := s.Get(id)
	if err != nil {
		return err
	}
	if err := os.RemoveAll(s.shareDir(id)); err != nil {
		return err
	}
	s.ReleaseReservation(id)
	// Only this share's blobs can have just become orphans, so GC exactly
	// those; the periodic sweep's full GCBlobs still catches any stray.
	hashes := make(map[string]bool, len(sh.Files))
	for _, f := range sh.Files {
		if isHexHash(f.SHA256) {
			hashes[f.SHA256] = true
		}
	}
	s.gcBlobHashes(hashes) // best-effort
	return nil
}

// DeleteExpired removes every share whose expiry has passed. Returns the
// number deleted. Errors on individual shares are skipped, not fatal.
func (s *Store) DeleteExpired() (int, error) {
	shares, err := s.List()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, sh := range shares {
		if sh.Expired() {
			if err := s.Delete(sh.ID); err == nil {
				n++
			}
		}
	}
	return n, nil
}

// AddFile streams r into the share as relPath. expectedSize is the client's
// declared upload size (-1 = unknown), used only for the free-disk reserve
// pre-check. The write is atomic: bytes go to <path>.part first and are
// renamed into place only after a full copy, so a dropped upload can never
// leave a truncated file at the final path. Returns the committed entry.
func (s *Store) AddFile(id, relPath string, r io.Reader, expectedSize int64) (FileEntry, error) {
	final, err := s.prepareWrite(id, relPath, expectedSize)
	if err != nil {
		return FileEntry{}, err
	}
	part := final + ".part"
	f, err := os.Create(part)
	if err != nil {
		return FileEntry{}, err
	}
	// Hash while streaming — commit then needs no second read of the bytes.
	h := sha256.New()
	n, err := s.copyToFile(f, io.TeeReader(r, h))
	if err != nil {
		os.Remove(part)
		return FileEntry{}, err
	}
	return s.commitAndRecord(id, relPath, part, final, n, hex.EncodeToString(h.Sum(nil)))
}

// prepareWrite runs the shared upload preamble — path validation, share
// existence, reservation touch + free-disk check, parent directories — and
// returns the file's final on-disk path.
func (s *Store) prepareWrite(id, relPath string, expectedSize int64) (string, error) {
	if !ValidRelPath(relPath) {
		return "", fmt.Errorf("%w: %q", ErrBadPath, relPath)
	}
	if _, err := s.Get(id); err != nil {
		return "", err
	}
	s.TouchReservation(id)
	if err := s.checkReserve(id, expectedSize); err != nil {
		return "", err
	}
	final := filepath.Join(s.shareDir(id), "files", filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(final), 0o755); err != nil {
		return "", err
	}
	return final, nil
}

// copyToFile copies r into f, then syncs and closes it, mapping ENOSPC to
// ErrDiskFull. Callers decide the .part file's fate on error.
func (s *Store) copyToFile(f *os.File, r io.Reader) (int64, error) {
	n, err := io.Copy(f, r)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if errors.Is(err, syscall.ENOSPC) {
		return n, s.diskFullErr()
	}
	return n, err
}

// commitAndRecord folds the completed .part into the blob store and records
// the file in meta.json. hash is the streamed sha256 when the caller has one,
// "" to hash the .part from disk (the resumable path).
func (s *Store) commitAndRecord(id, relPath, part, final string, size int64, hash string) (FileEntry, error) {
	hash, err := s.commitPart(part, final, hash)
	if err != nil {
		os.Remove(part)
		return FileEntry{}, err
	}
	return s.recordFile(id, relPath, size, hash)
}

// recordFile upserts relPath into the share's meta.json after the file has
// been renamed into place, keeping the slug stable across re-uploads.
// Returns the entry as written.
func (s *Store) recordFile(id, relPath string, size int64, hash string) (FileEntry, error) {
	var mimeType string
	if final, err := s.FilePath(id, relPath); err == nil {
		mimeType = mimetype.DetectPath(final, path.Base(relPath))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sh, err := s.getRaw(id)
	if err != nil {
		return FileEntry{}, err
	}
	entry := FileEntry{Path: relPath, Size: size, Slug: NewUUID(), SHA256: hash, Mime: mimeType}
	replaced := false
	for i := range sh.Files {
		if sh.Files[i].Path == relPath {
			if sh.Files[i].Slug != "" {
				entry.Slug = sh.Files[i].Slug // keep links stable on re-upload
			}
			sh.Files[i] = entry
			replaced = true
			break
		}
	}
	if !replaced {
		sh.Files = append(sh.Files, entry)
	}
	if err := s.writeMeta(sh); err != nil {
		return FileEntry{}, err
	}
	return entry, nil
}

// PendingSize reports how many bytes of relPath's interrupted upload are
// already on disk (the .part file), 0 if none is pending.
func (s *Store) PendingSize(id, relPath string) (int64, error) {
	final, err := s.FilePath(id, relPath)
	if err != nil {
		return 0, err
	}
	if _, err := s.Get(id); err != nil {
		return 0, err
	}
	fi, err := os.Stat(final + ".part")
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

// AddFileAt appends r to relPath's pending upload starting at offset (which
// must equal PendingSize, else *OffsetError) and commits the file — rename
// into place + meta update — once the pending bytes reach total. Unlike
// AddFile, a failed write KEEPS the .part file: it is the resume state the
// client comes back for. On commit the returned entry is the committed file;
// on a clean partial only its Size (the pending bytes) is meaningful.
func (s *Store) AddFileAt(id, relPath string, r io.Reader, offset, total int64) (FileEntry, bool, error) {
	if offset < 0 || total <= 0 || offset > total {
		return FileEntry{}, false, fmt.Errorf("%w: bad offset %d / total %d", ErrBadRequest, offset, total)
	}
	final, err := s.prepareWrite(id, relPath, total-offset)
	if err != nil {
		return FileEntry{}, false, err
	}
	part := final + ".part"
	var cur int64
	if fi, err := os.Stat(part); err == nil {
		cur = fi.Size()
	}
	if offset != cur {
		return FileEntry{}, false, &OffsetError{Offset: cur}
	}

	f, err := os.OpenFile(part, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return FileEntry{}, false, err
	}
	// Read one byte past the declared remainder to detect an oversized body.
	remaining := total - offset
	n, err := s.copyToFile(f, io.LimitReader(r, remaining+1))
	if err != nil {
		// Keep the .part — the client resumes from it.
		return FileEntry{}, false, err
	}
	if n > remaining {
		os.Remove(part) // grew past the declared total: corrupt, discard
		return FileEntry{}, false, fmt.Errorf("%w: body exceeds declared total %d", ErrBadRequest, total)
	}
	size := offset + n
	if size < total {
		return FileEntry{Path: relPath, Size: size}, false, nil // clean partial — resumable
	}
	// The hash state spans requests, so commit re-reads the .part to hash it.
	entry, err := s.commitAndRecord(id, relPath, part, final, size, "")
	if err != nil {
		return FileEntry{}, false, err
	}
	return entry, true, nil
}

// checkReserve rejects an upload of a known size that would push free disk
// below the reserve. A failing probe does not block the upload — the write
// itself will fail if the disk is truly full.
func (s *Store) checkReserve(shareID string, expectedSize int64) error {
	if s.ReservePercent <= 0 || expectedSize < 0 || s.DiskSpace == nil {
		return nil
	}
	free, total, err := s.DiskSpace(s.dataDir)
	if err != nil {
		return nil
	}
	if free-expectedSize-s.reservedByOthers(shareID) < s.systemReserve(total) {
		return s.diskFullErr()
	}
	return nil
}

// diskFullErr wraps ErrDiskFull with the reserve percentage; the API layer
// sends err.Error() to clients verbatim.
func (s *Store) diskFullErr() error {
	if s.ReservePercent > 0 {
		return fmt.Errorf("%w: the server keeps %d%% of disk in reserve", ErrDiskFull, s.ReservePercent)
	}
	return ErrDiskFull
}

// FilePath returns the absolute on-disk path for a stored file after
// re-validating the relative path.
func (s *Store) FilePath(id, relPath string) (string, error) {
	if !ValidRelPath(relPath) {
		return "", fmt.Errorf("%w: %q", ErrBadPath, relPath)
	}
	return filepath.Join(s.shareDir(id), "files", filepath.FromSlash(relPath)), nil
}

// ValidRelPath accepts clean, local, slash-separated relative paths only.
func ValidRelPath(p string) bool {
	if p == "" || p == "." || strings.ContainsAny(p, "\x00") || strings.Contains(p, "\\") {
		return false
	}
	if !filepath.IsLocal(p) {
		return false
	}
	// Require the path to already be clean so stored meta paths and URLs agree.
	return path.Clean(p) == p
}

func (s *Store) shareDir(id string) string {
	return filepath.Join(s.dataDir, "shares", id)
}

// writeMeta atomically replaces meta.json (tmp + rename).
func (s *Store) writeMeta(sh Share) error {
	data, err := json.MarshalIndent(sh, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(s.shareDir(sh.ID), "meta.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
