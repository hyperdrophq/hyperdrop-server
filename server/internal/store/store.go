// Package store persists shares on the filesystem: one directory per share
// holding meta.json and the uploaded files. No database.
//
//	<dataDir>/shares/<id>/meta.json
//	<dataDir>/shares/<id>/files/<relative path>
package store

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"hyperdrop/server/internal/fsatomic"
	"hyperdrop/server/internal/linked"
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
	// ErrQuota: the upload would push the owner past their storage quota.
	ErrQuota = errors.New("storage quota exceeded")
	// ErrShareTooBig: the share would exceed the owner's per-share size cap.
	ErrShareTooBig = errors.New("share exceeds the per-share size limit")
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

// defaultAbandonedUpload is how long after its last byte an interrupted
// upload is taken as abandoned: its staged .part is deleted, the pending
// entry it belonged to is dropped, and a share left with nothing goes with
// it (see SweepStalledUploads and SweepEmpty). Long enough that a closed
// laptop or a dropped connection still resumes mid-file, short enough that a
// transfer nobody will finish stops holding disk.
const defaultAbandonedUpload = 3 * time.Hour

// AbandonedUploadWindow is that window, with HYPERDROP_ABANDONED_UPLOAD_TTL
// overriding it (a Go duration, e.g. "45m", "12h"). An unparseable or
// non-positive value is ignored rather than obeyed: a typo must not disable
// the sweep that keeps the disk from filling.
func AbandonedUploadWindow() time.Duration {
	if v := os.Getenv("HYPERDROP_ABANDONED_UPLOAD_TTL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return defaultAbandonedUpload
}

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
	// Linked marks an entry that comes from the live walk of one of the
	// share's sources rather than from an upload: no blob, no quota, no
	// delete. Never written to the entries log, which holds stored files
	// only; set on the way out of a read.
	Linked bool `json:"linked,omitempty"`
	// SHA256 is the hex content hash — the file's identity in the blob
	// store (dedup).
	SHA256 string `json:"sha256,omitempty"`
	// Mime is the content type resolved at commit time (extension first,
	// content sniff fallback) — the basis of the API's per-file "viewable"
	// verdict. Empty only when the file was unreadable at commit.
	Mime string `json:"mime,omitempty"`
	// Pending marks a declared-but-not-yet-uploaded file (from the
	// share-creation manifest): the slug is pre-minted so public links
	// exist before the bytes arrive; Size is the client-declared expected
	// size and Mime an extension guess until commit overwrites both.
	Pending bool `json:"pending,omitempty"`
	// SourceSHA256 is the hash of the file this one was ENCODED FROM, and
	// EncodeProfile identifies the settings that produced it. Both are set
	// only by a client that re-encoded something, and both are ASSERTIONS
	// that nothing can verify: the server has no encoder and never sees the
	// source. That is why the index over them is per OWNER (see
	// sourceindex.go) while the content-hash dedup stays server-wide.
	SourceSHA256  string `json:"sourceSha256,omitempty"`
	EncodeProfile string `json:"encodeProfile,omitempty"`
	// CommittedAt is when the bytes landed. It is what the Finder mount
	// shows as Date Modified, so a replace — which keeps the slug — moves
	// it. nil on a pending manifest entry (nothing has been committed) and
	// on entries written before the field existed; a pointer because
	// omitempty has no effect on a struct, and a zero time.Time would
	// otherwise be written into every one of them.
	CommittedAt *time.Time `json:"committedAt,omitempty"`
	// AddedAt is the first commit for this public file identity. Replacements
	// preserve it along with the slug; nil means the date was not recorded.
	AddedAt *time.Time `json:"addedAt,omitempty"`
	// UploadSession identifies the client upload run that committed these
	// bytes (CommitMeta.UploadSession). It exists for one question only -
	// "was that commit MINE?" - asked by a client whose commit response was
	// lost: without it, a same-size commit by another device of the same
	// account reads as its own success and the client reports bytes it never
	// delivered. Never exposed in listings; only the uploads status route
	// echoes it back.
	UploadSession string `json:"uploadSession,omitempty"`
}

type Share struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Owner is the username the share belongs to (always set).
	Owner string `json:"owner,omitempty"`
	// Folder marks a share created from a single folder (declared by the
	// client at creation); the listing page shows a folder icon for it
	// instead of a file icon.
	Folder bool `json:"folder,omitempty"`
	// Entry is the relpath of the page /s/{id} opens instead of the listing:
	// a shared folder of HTML renders as a site. Empty means the listing,
	// which is every share that never asked for anything else.
	//
	// It is deliberately NOT checked against Files here. It is set at creation,
	// where a manifest's files are all still pending, so there is nothing to
	// check it against yet; /share resolves it at serve time and falls back to
	// the listing when it names nothing.
	Entry string `json:"entry,omitempty"`
	// Media marks a GALLERY: /share/{id} renders the pictures instead of the
	// file listing. Immutable after creation, and mutually exclusive with
	// both Receive (whose content is never served publicly, so it has no page
	// to render) and Entry (which answers the same question and would
	// disagree).
	//
	// It is declared at creation because the CLIENT acts on it: a media share
	// converts what browsers cannot open BEFORE it uploads, so flagging an
	// existing share would produce a gallery of files nothing can play.
	Media bool `json:"media,omitempty"`
	// Listing forces the file listing on a share of ONE file, which
	// /share/{id} otherwise redirects straight to. Mutually exclusive with
	// Entry and Media (which answer the same question differently) and with
	// Receive (whose content is never served publicly). Redundant on a share
	// of several files, which lists by default.
	Listing bool `json:"listing,omitempty"`
	// Receive marks a REQUEST: a container strangers fill through the public
	// /req/{id} page. Its content is never served publicly (visibleShare
	// refuses receive shares); the upload page and the anonymous PUT are its
	// only public surface. Immutable after creation.
	Receive bool `json:"receive,omitempty"`
	// Note is the message the request's upload page shows. Receive only.
	Note string `json:"note,omitempty"`
	// Closed stops a request accepting uploads; its page says so. Receive
	// only.
	Closed bool `json:"closed,omitempty"`
	// MaxBytes/MaxFiles cap what a request accepts IN TOTAL, checked by the
	// public upload handler before any byte is read. Receive only; the API
	// defaults them at creation, so 0 never reaches disk.
	MaxBytes int64 `json:"maxBytes,omitempty"`
	MaxFiles int   `json:"maxFiles,omitempty"`
	// NotifyOff mutes arrival notifications for this receive link. Stored
	// INVERTED so the zero value means notifications on: a link exists to
	// receive files, so silence is never what one starts with, and a link
	// written before this field reads the same way. Receive only.
	NotifyOff bool `json:"notifyOff,omitempty"`
	// SeenAt is the owner's read watermark: files committed at or before it
	// are not new. Clients set it and the store keeps the later of the two,
	// so a client running behind cannot rewind another's badge. Receive only.
	SeenAt *time.Time `json:"seenAt,omitempty"`
	// Source names a file or folder on the SERVER's own disk, root-relative
	// (linked.Roots), that this share serves live: no blobs, no entries log,
	// the file list is a walk taken on every read. "" is an ordinary stored
	// share. SourceMissing is runtime-only: the root is gone or the path is
	// unreadable, and the public routes answer the unavailable page.
	Source        string `json:"source,omitempty"`
	SourceMissing bool   `json:"-"`
	// Sources is the full list when a linked share was made from several
	// picks at once; Source then holds the first. With ONE source the list
	// holds that one and the files list as they always did; with several,
	// each source lists under its own base name (a folder's files below it,
	// a file as itself), which is what keeps two sources' files apart.
	Sources []string `json:"sources,omitempty"`
	// Stream marks a share served by relay from its owner's connected client
	// (server/internal/stream). The json:"-" tag is a safety property, not
	// tidiness: a stream share must never be writable into a meta.json by ANY
	// path, including a future one that forgets to check, and a field that
	// cannot serialize cannot leak.
	Stream    bool      `json:"-"`
	CreatedAt time.Time `json:"createdAt"`
	// ModifiedAt tracks committed files and owner-visible property changes.
	// Reads, transfer progress and internal maintenance do not advance it.
	ModifiedAt *time.Time `json:"modifiedAt,omitempty"`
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
	Files   []FileEntry     `json:"files,omitempty"`
	// Folders lists the folders that exist ON THEIR OWN, as relpaths, sorted
	// and unique. A folder a file's path passes through is not here: it is
	// a property of the file paths and comes and goes with them. A record
	// stays until it is removed or moved, whether or not files sit in it.
	// Capped at MaxFolders (checkShareRecord) so meta.json, which is
	// rewritten whole on every share-level change, stays small.
	Folders []string `json:"folders,omitempty"`

	// EntriesCompact records that every record in this share's entries.jsonl
	// is a valid put on a distinct path, so a PREFIX of the log is the first
	// N entries of a full replay and the whole log's count/bytes are per-line
	// sums. writeMeta forces it true (it just rewrote the log from the live
	// set); recordFile flips it false, BEFORE appending, when a commit
	// supersedes an existing path. False (or absent, for logs an older build
	// wrote) means nothing: reads just take the full replay.
	EntriesCompact bool `json:"entriesCompact,omitempty"`

	// Truncated marks a Share whose Files slice is a WINDOW onto the record
	// rather than all of it: what GetCapped returns so a listing page over
	// 20,000-file shares does not build ten million file entries. FileCount
	// and TotalBytes describe the WHOLE share either way, so a caller can
	// always report the real figures.
	//
	// A LINKED share is the exception: its file list is a live walk that
	// stops at the cap, so its FileCount and TotalBytes cover the entries
	// the walk returned and Truncated is all that says more exist. Counting
	// the rest would mean walking the whole folder, which is the cost the
	// cap is there to refuse.
	//
	// None of the three is persisted, and writeMeta REFUSES a truncated
	// share: folding a windowed file list back into a share would delete
	// every entry past the cap.
	//
	// Read them through Totals(), never directly: plenty of paths build a
	// Share in memory rather than reading one back (CreateShare, the edit
	// paths), and those have no reason to fill in fields that only a
	// windowed read can know better than the file list itself.
	Truncated  bool  `json:"-"`
	FileCount  int   `json:"-"`
	TotalBytes int64 `json:"-"`
}

// Totals reports the share's whole file count and byte size, whether or not
// Files is a window onto it.
func (sh Share) Totals() (count int, bytes int64) {
	if sh.Truncated {
		return sh.FileCount, sh.TotalBytes
	}
	for _, f := range sh.Files {
		bytes += f.Size
	}
	return len(sh.Files), bytes
}

// Expired reports whether the share's expiry has passed.
func (s Share) Expired() bool {
	return s.ExpiresAt != nil && time.Now().After(*s.ExpiresAt)
}

// HasCommitted reports whether any file's bytes have actually landed —
// pending manifest entries don't count.
func (s Share) HasCommitted() bool {
	for _, f := range s.Files {
		if !f.Pending {
			return true
		}
	}
	return false
}

// Linked reports whether the share serves a folder on the server's own disk
// rather than uploaded bytes (see Share.Source).
func (sh Share) Linked() bool { return sh.Source != "" }

// SourceList answers every source a linked share serves: Sources when the
// share was made from several picks, else the one Source. nil for an
// ordinary share.
func (sh Share) SourceList() []string {
	if len(sh.Sources) > 0 {
		return sh.Sources
	}
	if sh.Source != "" {
		return []string{sh.Source}
	}
	return nil
}

// StoredFiles answers the entries that are uploads: the log's entries, or
// the non-linked part of a filled list.
func (sh Share) StoredFiles() []FileEntry {
	out := make([]FileEntry, 0, len(sh.Files))
	for _, f := range sh.Files {
		if !f.Linked {
			out = append(out, f)
		}
	}
	return out
}

// LinkedPrefixed reports whether the share's linked entries list under their
// source's base name (a folder's files below the folder's name, a file as
// itself). It is the MULTI-source rule alone: two sources' files list apart
// so they never collide. A single source stays flat whether or not the share
// also holds uploads, so a folder shared on its own never gains a redundant
// wrapper folder named after itself when a file is dropped in. Either way an
// upload may land inside a folder a source serves, and only an upload that
// would list on top of an entry the source serves is refused
// (Store.UploadCollidesWithSource).
func (sh Share) LinkedPrefixed() bool { return len(sh.Sources) > 1 }

// AnyPending reports whether any declared file is still awaiting upload.
func (s Share) AnyPending() bool {
	for _, f := range s.Files {
		if f.Pending {
			return true
		}
	}
	return false
}

// PendingFile is one manifest entry at share creation: the file's
// relative path and its client-declared size.
type PendingFile struct {
	Path string
	Size int64
}

// CreateOptions configures a new share.
type CreateOptions struct {
	Name         string
	Owner        string // "" = admin
	Folder       bool
	Entry        string     // relpath /share opens instead of the listing; "" = the listing
	PasswordHash string     // bcrypt hash, or "" for an open share
	ExpiresAt    *time.Time // nil = never
	// Media creates a GALLERY (see Share.Media). The API layer refuses it
	// alongside Receive or Entry.
	Media bool
	// Listing forces the file listing (see Share.Listing). The API layer
	// refuses it alongside Entry, Media or Receive.
	Listing bool
	// Receive/Note/MaxBytes/MaxFiles create a REQUEST (see Share.Receive).
	// The API layer owns the defaults and refuses the combinations a request
	// cannot carry (manifest, entry, expiry).
	Receive  bool
	Note     string
	MaxBytes int64
	MaxFiles int
	// Sources creates a LINKED share of several folders or files at once
	// (see Share.Sources); Source alone is the one-source form.
	Sources []string
	// Source creates a LINKED share of a folder or file already on the
	// server's disk (see Share.Source), root-relative. "" is an ordinary
	// stored share.
	Source string
	// Files declares the share's expected files up front: each becomes a
	// pending FileEntry with a pre-minted slug, so links exist before the
	// first byte is uploaded.
	Files []PendingFile
}

// Store manages the shares directory tree.
type Store struct {
	dataDir string
	// shareMu guards shareLocks, the per-share meta locks (see lockShare).
	//
	// One global mutex used to serialize every share's meta read-modify-write,
	// and the commit path's fsync ran inside it: measured at 5,019 us against
	// 11 us for the meta read beside it, so two clients uploading into
	// UNRELATED shares waited on each other once per file, about 10 s of added
	// serialization per concurrent client on a 2,000-file batch.
	shareMu    sync.Mutex
	shareLocks map[string]*pathLock
	// cacheMu guards the commit caches (commitCaches, cacheEntryCount,
	// cacheBudget), which are the only CROSS-share state the commit path
	// touches. Held for map work only: no I/O happens under it, which is what
	// makes the per-share lock above the one a commit actually waits on.
	cacheMu sync.Mutex
	blobMu  sync.Mutex // serializes blob create/link vs GC
	// ReservePercent is the share of total disk kept free: uploads that
	// would dip into the reserve fail with ErrDiskFull. 0 disables the check.
	ReservePercent int
	// DiskSpace probes free/total bytes of the filesystem holding dir.
	// Replaced in tests; New sets the real Statfs probe.
	DiskSpace func(dir string) (free, total int64, err error)
	// Limits resolves an owner's storage quota and per-share size cap
	// (0 = unlimited). nil disables per-owner limit checks. Wired to the
	// users manager by main; a callback so store never imports users.
	Limits func(owner string) (quota, maxShare int64)
	// secret is the per-server HMAC key (see Secret). secretMu guards it: a
	// migration cutover REPLACES it (SetSecret) while requests are still
	// being signed, and the write side alone used to hold a lock the readers
	// never took.
	secretMu sync.RWMutex
	secret   []byte
	// receiveMu guards receiveClaims: names handed to in-flight receive
	// uploads (mapped to the sender's declared size and grouping token), per
	// share id, so two simultaneous senders of report.pdf get report.pdf and
	// report-2.pdf rather than one shared staging file. See ClaimReceiveName.
	receiveMu     sync.Mutex
	receiveClaims map[string]map[string]receiveClaim
	// replayGate bounds CONCURRENT full replays of big non-compact logs (the
	// capped-read fallback): a listing page reads 16 shares at once, and 16
	// simultaneous O(files) replays of fat dirty shares is the transient
	// spike the streaming read exists to avoid. nil (zero-value Store) means
	// no gate.
	replayGate chan struct{}
	// resMu guards reservations (see reserve.go).
	resMu        sync.Mutex
	reservations map[string]reservation
	// pathMu guards pathLocks, the per-{share,relpath} upload locks (see
	// lockPath).
	pathMu    sync.Mutex
	pathLocks map[string]*pathLock

	// staged names the shares holding upload .part files. It is what lets
	// the sweep find an abandoned partial without walking every share, so
	// an idle pass costs no syscalls at all (see Housekeep). Seeded by the
	// boot scan, added to by preparePart, emptied as the parts go.
	stagedMu sync.Mutex
	staged   map[string]struct{}
	// blobsDirty: a delete/replace may have orphaned a blob since the last
	// full GC pass; while clear, GCBlobs skips the tree walk entirely.
	blobsDirty atomic.Bool
	// restoreDirty: restore staging (restore-parts/) may hold files; while
	// clear, SweepRestoreStaging skips its tree walk entirely, keeping the
	// idle housekeeping pass at zero syscalls. Set on every staging write
	// and at boot when the directory exists.
	restoreDirty atomic.Bool
	// readOnly makes every mutating store call refuse. Set during a migration
	// cutover: the source must keep SERVING while it stops ACCEPTING, so
	// reads go on working and writes fail.
	readOnly atomic.Bool
	// importing suspends both sweepers for the duration of a migration
	// import. Without it the migration eats itself: blob GC reclaims any blob
	// still at nlink == 1 (which every blob is, between its upload and the
	// share record that links it), and a share whose blobs have not all
	// arrived is indistinguishable from an abandoned empty one.
	importing atomic.Bool
	// linkedRoots holds the server-side roots a linked share may read from
	// (see linked.Roots and linked.go). Atomic because it is replaced while
	// requests are being served: nil means no root is configured, and every
	// linked share reads as SourceMissing.
	linkedRoots atomic.Pointer[linked.Roots]
	// owners is the per-owner usage index (see ownerusage.go).
	owners ownerIndex
	// rebuild tracks deletes landing while BuildIndexes scans, so the fresh
	// indexes it swaps in do not resurrect them (see rebuildTracker).
	rebuild rebuildTracker
	// index is the share listing index (see shareindex.go). Maintained at the
	// same choke points as owners; built by the same startup pass.
	index shareIndex
	// sources maps "encoded from X under profile P" to the resulting blob,
	// per OWNER. See sourceindex.go for why the scope is a security boundary.
	sources *sourceIndex
	// maxShares bounds the listing index (0 = unbounded). Computed from the
	// process memory limit at New; see indexbudget.go for why the index's
	// size is the server's share ceiling.
	maxShares int
	// lastExpiryScan (unix nanos, 0 = never) throttles the DEGRADED-mode
	// expiry scan, the one housekeeping step that reads the disk with nothing
	// due; see expiryCandidates.
	lastExpiryScan atomic.Int64
	// commitCaches holds per-share commit state for actively-uploading
	// shares (see commitcache.go). Guarded by cacheMu together with
	// cacheEntryCount (total entries across caches) and cacheBudget
	// (0 = caching disabled; New computes it, the zero value never caches).
	commitCaches    map[string]*commitCache
	cacheEntryCount int
	cacheBudget     int
	// onChange is called with a share's owner, its id, and whether the
	// change was that share's deletion, whenever something a LISTING shows
	// has changed (created, edited, deleted, swept, or a file committed).
	// The API turns it into a wake for the long-poll watchers behind the
	// Finder mount; a callback, so store never learns about HTTP. Unset =
	// nobody is listening, which is every caller outside the API.
	//
	// Atomic rather than mutex-guarded: it is written once at construction
	// but READ on every mutation, and main starts the housekeeping goroutine
	// before the API installs it, so the write genuinely races the sweeper's
	// reads, while paying two atomic RMWs per commit to re-learn a pointer
	// that never changes would not.
	onChange atomic.Pointer[func(owner, id string, deleted bool)]
}

// SetChangeHook registers the listing-changed callback. Call it once, before
// the store is serving. The hook receives which share changed and whether the
// change was its deletion, so a change feed can be built without re-listing.
func (s *Store) SetChangeHook(fn func(owner, id string, deleted bool)) {
	s.onChange.Store(&fn)
}

// changed reports a listing change for a share. writeMeta calls it, which is
// what makes a share-level edit (a rename, a password, an expiry) visible to
// the mount; recordFile calls it separately, because a commit deliberately
// bypasses writeMeta. Delete and the sweepers call it directly. A change that
// happens to travel both paths fires twice, which is harmless: the watcher
// coalesces on a 500 ms window.
func (s *Store) changed(owner, id string, deleted bool) {
	if fn := s.onChange.Load(); fn != nil {
		(*fn)(owner, id, deleted)
	}
}

// pathLock is one {share, relpath} upload lock; refs counts waiters so the
// map entry can be dropped when the last one releases.
type pathLock struct {
	mu   sync.Mutex
	refs int
}

// lockPath serializes uploads to one {share, relpath} from .part open
// through commit — two concurrent PUTs interleaving into the same .part
// would commit mixed content under one stream's hash and poison the blob
// store. Returns the unlock func.
// lockShare serializes one share's meta read-modify-write. Per share rather
// than global, because a commit fsyncs while it holds this and nothing another
// share does can be affected by it.
//
// Refcounted like lockPath so the map does not grow a permanent entry per
// share ever touched. The lock ORDER is lockPath then lockShare then cacheMu:
// AddFile takes a path lock and then commits, and nothing takes them the other
// way round.
func (s *Store) lockShare(id string) func() {
	s.shareMu.Lock()
	l := s.shareLocks[id]
	if l == nil {
		if s.shareLocks == nil {
			s.shareLocks = map[string]*pathLock{}
		}
		l = &pathLock{}
		s.shareLocks[id] = l
	}
	l.refs++
	s.shareMu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		s.shareMu.Lock()
		if l.refs--; l.refs == 0 {
			delete(s.shareLocks, id)
		}
		s.shareMu.Unlock()
	}
}

func (s *Store) lockPath(id, relPath string) func() {
	key := id + "\x00" + relPath
	s.pathMu.Lock()
	l := s.pathLocks[key]
	if l == nil {
		if s.pathLocks == nil {
			s.pathLocks = map[string]*pathLock{}
		}
		l = &pathLock{}
		s.pathLocks[key] = l
	}
	l.refs++
	s.pathMu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		s.pathMu.Lock()
		if l.refs--; l.refs == 0 {
			delete(s.pathLocks, key)
		}
		s.pathMu.Unlock()
	}
}

// New opens (creating if needed) the data directory and removes abandoned
// .part files (see AbandonedUploadWindow). Fresh .part files are kept: they
// are the resume state of uploads interrupted by a restart.
func New(dataDir string) (*Store, error) {
	sharesDir := filepath.Join(dataDir, "shares")
	if err := os.MkdirAll(sharesDir, 0o755); err != nil {
		return nil, err
	}
	// The stale-.part cleanup rides BuildIndexes - the one full pass over the
	// shares tree a server lifetime needs (it used to be its own recursive
	// walk of every committed file here, which dominated startup on a big
	// volume).
	secret, err := loadOrCreateSecret(dataDir)
	if err != nil {
		return nil, err
	}
	s := &Store{dataDir: dataDir, DiskSpace: statfsSpace, secret: secret,
		staged:      map[string]struct{}{},
		sources:     newSourceIndex(),
		replayGate:  make(chan struct{}, bigReplaySlots),
		cacheBudget: commitCacheBudget()}
	s.blobsDirty.Store(true) // the startup GC pass always runs
	// Restore staging left by a previous run must reach the sweep; the flag
	// is memory-only, so it is re-armed from one boot-time stat.
	if fi, err := os.Stat(filepath.Join(dataDir, "restore-parts")); err == nil && fi.IsDir() {
		s.restoreDirty.Store(true)
	}
	if n := MaxSharesOverride(); n >= 0 {
		s.SetMaxShares(n)
	} else {
		s.SetMaxShares(maxSharesFor(MemoryLimit()))
	}
	return s, nil
}

// reapMetaless removes a share directory that has NO meta.json - a zombie:
// unreadable by every route (getRaw needs the meta), never indexed, never
// swept, its files/ hardlinks pinning blobs at nlink 2 forever. The known
// way one is born is a Delete racing an in-flight commit (linkInto's
// MkdirAll resurrecting the tree after RemoveAll). The abandoned-upload
// grace is what makes this safe against a share mid-creation; corrupt-but-present
// meta is deliberately NOT reaped - deleting data the operator might repair
// is not the boot scan's call.
func (s *Store) reapMetaless(sharesDir, id string) {
	dir := filepath.Join(sharesDir, id)
	if _, err := os.Stat(filepath.Join(dir, "meta.json")); !errors.Is(err, fs.ErrNotExist) {
		return
	}
	fi, err := os.Stat(dir)
	if err != nil || time.Since(fi.ModTime()) < AbandonedUploadWindow() {
		return
	}
	if os.RemoveAll(dir) == nil {
		s.blobsDirty.Store(true)
	}
}

// cleanParts removes abandoned upload state from one share's parts/ dir:
// .part files past AbandonedUploadWindow and .part.hash sidecars whose .part
// is gone. Fresh .part files are the resume state of interrupted uploads and
// survive. Best-effort - a missing parts/ dir is simply a share that never
// staged an upload.
//
// It answers whether any staging survives, which is what tells the boot scan
// this share still holds resume state worth sweeping later.
func cleanParts(dir string) (staged bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		path := filepath.Join(dir, e.Name())
		switch {
		case strings.HasSuffix(e.Name(), ".part"):
			if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > AbandonedUploadWindow() {
				os.Remove(path)
			} else {
				staged = true
			}
		case strings.HasSuffix(e.Name(), ".part.hash"):
			// Orphaned digest sidecar: its .part is gone (ReadDir is
			// lexical, so a stale foo.part was removed just above).
			if _, err := os.Stat(strings.TrimSuffix(path, ".hash")); err != nil {
				os.Remove(path)
			}
		case strings.HasSuffix(e.Name(), ".part"+partSessionExt):
			// Same rule for the session sidecar.
			if _, err := os.Stat(strings.TrimSuffix(path, partSessionExt)); err != nil {
				os.Remove(path)
			}
		}
	}
	return staged
}

// Secret returns the per-server HMAC key used to sign public-access cookies.
func (s *Store) Secret() []byte {
	s.secretMu.RLock()
	defer s.secretMu.RUnlock()
	// A copy: a cutover can swap the key while a caller still holds what it
	// was handed.
	return append([]byte(nil), s.secret...)
}

// ServerID is a stable, non-secret identifier for this install, derived from
// the per-volume secret. Same data volume → same ID across restarts,
// redeploys, and IP changes; a fresh volume → a new ID. Safe to expose (it's a
// one-way, domain-separated HMAC of the secret, so publishing it never weakens
// the cookie key). Clients bind a registry entry to this value to detect when
// its connection settings have been pointed at a different server.
func (s *Store) ServerID() string {
	mac := hmac.New(sha256.New, s.Secret())
	mac.Write([]byte("hyperdrop-server-id-v1"))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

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

// Usage reports whole-disk stats plus the total bytes held in shares. The
// share total comes from the usage index - this used to re-read every share
// from disk, which made /api/usage as expensive as the full listing.
func (s *Store) Usage() (DiskUsage, error) {
	free, total, err := s.DiskSpace(s.dataDir)
	if err != nil {
		return DiskUsage{}, err
	}
	hd, _ := s.TotalUsage()
	return DiskUsage{TotalBytes: total, UsedBytes: total - free, FreeBytes: free,
		HyperdropBytes: hd, ReservePercent: s.ReservePercent,
		ReserveBytes: s.systemReserve(total)}, nil
}

func (s *Store) CreateShare(opts CreateOptions) (Share, error) {
	files := make([]FileEntry, 0, len(opts.Files))
	seen := make(map[string]bool, len(opts.Files))
	for _, pf := range opts.Files {
		if !ValidRelPath(pf.Path) {
			return Share{}, fmt.Errorf("%w: %q", ErrBadPath, pf.Path)
		}
		if pf.Size < 0 {
			return Share{}, fmt.Errorf("%w: negative size for %q", ErrBadRequest, pf.Path)
		}
		if seen[pf.Path] {
			return Share{}, fmt.Errorf("%w: duplicate manifest path %q", ErrBadRequest, pf.Path)
		}
		seen[pf.Path] = true
		files = append(files, FileEntry{Path: pf.Path, Size: pf.Size, Slug: NewUUID(),
			Mime: mimetype.ByName(path.Base(pf.Path)), Pending: true})
	}
	owner := opts.Owner
	if owner == "" {
		owner = "admin"
	}
	sh := Share{
		ID: NewID(), Name: opts.Name, Owner: owner, Folder: opts.Folder,
		Entry:     opts.Entry,
		CreatedAt: time.Now().UTC().Truncate(time.Second),
		ExpiresAt: opts.ExpiresAt, PasswordHash: opts.PasswordHash,
		Media:   opts.Media,
		Listing: opts.Listing,
		Receive: opts.Receive, Note: opts.Note,
		MaxBytes: opts.MaxBytes, MaxFiles: opts.MaxFiles,
		Source:  opts.Source,
		Sources: opts.Sources,
		Files:   files,
	}
	if len(sh.Sources) > 0 && sh.Source == "" {
		sh.Source = sh.Sources[0]
	}
	sh.ModifiedAt = &sh.CreatedAt
	// Every share gets a files directory: a linked share holds no uploaded
	// bytes yet, but takes uploads beside its linked entries.
	if err := os.MkdirAll(filepath.Join(s.shareDir(sh.ID), "files"), 0o755); err != nil {
		return Share{}, err
	}
	// Under the share lock like every other writeMeta caller. A fresh
	// unguessable id cannot race a concurrent writer, but one uniform rule
	// beats a documented exemption.
	unlock := s.lockShare(sh.ID)
	err := s.writeMeta(sh.ID, sh)
	unlock()
	if err != nil {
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
	// getRaw stays walk-free: BuildIndexes reads every share through it at
	// boot and must not walk every linked folder. The fill belongs here,
	// where a caller is asking for the share's files, and AFTER the due
	// check, which returns a share that fills itself.
	if sh.hasDue(time.Now()) {
		return s.applyDueAndPersist(id)
	}
	s.fillLinked(&sh, linked.MaxWalk)
	return sh, nil
}

// GetMeta returns the share's meta-level record - Files always nil -
// applying any due scheduled change exactly like Get (Pending lives in
// meta.json, so the check is O(1); only a DUE change pays the full
// read-and-persist). The upload hot path's existence and ownership gates
// use it so admitting the Nth file never replays the entries log.
func (s *Store) GetMeta(id string) (Share, error) {
	sh, err := s.readMeta(id)
	if err != nil {
		return Share{}, err
	}
	if sh.hasDue(time.Now()) {
		full, err := s.applyDueAndPersist(id)
		if err != nil {
			return Share{}, err
		}
		full.Files = nil
		return full, nil
	}
	return sh, nil
}

// GetCapped is Get with the share's file list bounded to maxFiles entries
// (<= 0 = uncapped, i.e. plain Get). FileCount and TotalBytes describe the
// whole share, so a caller reports real figures whether or not it received
// every entry; for a LINKED share they describe the returned window and
// Truncated says whether more exist, the whole count being knowable only by
// walking the folder the cap exists to stop walking.
//
// This exists for the listing page. A listing is bounded in SHARES, and
// before this nothing bounded it in FILES: 500 rows over 20,000-file shares
// built ten million file entries for one response, about 4 GB, on a box
// whose whole memory limit is a fraction of that.
func (s *Store) GetCapped(id string, maxFiles int) (Share, error) {
	if maxFiles <= 0 {
		return s.Get(id)
	}
	sh, err := s.getRawCapped(id, maxFiles)
	if err != nil {
		return Share{}, err
	}
	if sh.hasDue(time.Now()) {
		// Persisting needs the WHOLE record, so take the uncapped path and
		// window the result: a scheduled change must land identically
		// whichever read noticed it was due.
		full, err := s.applyDueAndPersist(id)
		if err != nil {
			return Share{}, err
		}
		return capShare(full, maxFiles), nil
	}
	s.fillLinked(&sh, maxFiles)
	return sh, nil
}

// capShare windows an already-loaded share's file list. Used where the whole
// record had to be read anyway; the cheap path is getRawCapped.
//
// A RECEIVE LINK keeps the NEWEST entries, every other share the first. A
// share is a thing published once and listed from the top; a receive link is
// a stream someone keeps dropping into, where the interesting end is what
// just arrived. Windowing it from the front hides every new arrival behind
// the first hundred, which reads to its owner as a link that has silently
// stopped working.
func capShare(sh Share, maxFiles int) Share {
	sh.FileCount = len(sh.Files)
	sh.TotalBytes = 0
	for _, f := range sh.Files {
		sh.TotalBytes += f.Size
	}
	if maxFiles > 0 && len(sh.Files) > maxFiles {
		// Copy rather than reslice: a window into the full slice keeps the
		// whole replay's backing array alive, which is the cost being avoided.
		files := make([]FileEntry, maxFiles)
		if sh.Receive {
			copy(files, sh.Files[len(sh.Files)-maxFiles:])
		} else {
			copy(files, sh.Files[:maxFiles])
		}
		sh.Files, sh.Truncated = files, true
	}
	return sh
}

// readMeta reads a share's meta.json only: share-level fields, no entries.
// The capped read path uses it directly; everything else goes through getRaw.
func (s *Store) readMeta(id string) (Share, error) {
	// Every read of a share funnels through here, which makes it the one
	// place that can guarantee the ID is a plain directory name. It must be:
	// ServeMux hands a `{id}` wildcard its percent-DECODED value, so a route
	// can be reached with a slash or a dot segment inside what it believes
	// is a single path element.
	if !ValidID(id) {
		return Share{}, ErrNotFound
	}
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
	// A meta.json may only ever name the directory holding it. Without this,
	// a meta planted anywhere reachable renames itself: writeMeta would
	// persist to the ID the FILE claims, the access cookie would be minted
	// for it, and serveStoredFile would read from it.
	if sh.ID != id {
		return Share{}, fmt.Errorf("meta for %s claims id %q", id, sh.ID)
	}
	return sh, nil
}

// loadEntries fills sh.Files and the whole-share totals from the entries
// log. sh must come from readMeta.
func (s *Store) loadEntries(sh Share) (Share, error) {
	// Entries always come from the log. A share dir with a meta but
	// no log is one whose creation didn't finish — empty, not broken.
	files, ferr := s.readEntries(sh.ID)
	switch {
	case ferr == nil:
		sh.Files = files
	case errors.Is(ferr, fs.ErrNotExist):
		sh.Files = []FileEntry{}
	default:
		return Share{}, fmt.Errorf("corrupt entries for %s: %w", sh.ID, ferr)
	}
	sh.FileCount = len(sh.Files)
	for _, f := range sh.Files {
		sh.TotalBytes += f.Size
	}
	return sh, nil
}

// getRaw reads meta.json without touching pending actions. Internal callers
// that already hold the share lock MUST use this, not Get.
func (s *Store) getRaw(id string) (Share, error) {
	sh, err := s.readMeta(id)
	if err != nil {
		return Share{}, err
	}
	return s.loadEntries(sh)
}

const (
	// bigReplayBytes is the log size past which a NON-compact share's full
	// replay takes a replayGate slot: about 5k entries, where the replay's
	// transient cost starts to matter multiplied by listReadParallelism.
	bigReplayBytes = 1 << 20
	// bigReplaySlots is how many such replays may run at once.
	bigReplaySlots = 2
)

// gateBigReplay takes a replay slot when the share's log is big, returning
// the release. Small logs (and a nil gate: zero-value Store) pay nothing.
// Only the capped-read fallback calls it, never a path holding the share
// lock, so it
// cannot deadlock against the commit path.
func (s *Store) gateBigReplay(id string) func() {
	if s.replayGate == nil {
		return func() {}
	}
	fi, err := os.Stat(s.entriesPath(id))
	if err != nil || fi.Size() <= bigReplayBytes {
		return func() {}
	}
	s.replayGate <- struct{}{}
	return func() { <-s.replayGate }
}

// getRawCapped is getRaw with the file list windowed to maxFiles. On a
// compact log (see Share.EntriesCompact) it streams: O(maxFiles) live
// memory whatever the share holds. Anything else - the flag unset (an older
// build's meta), or the stream refusing to trust the invariant - falls back
// to the full replay plus capShare, gated so a page of fat dirty shares
// queues instead of replaying 16 logs at once.
func (s *Store) getRawCapped(id string, maxFiles int) (Share, error) {
	sh, err := s.readMeta(id)
	if err != nil {
		return Share{}, err
	}
	if sh.EntriesCompact {
		ce, ok, cerr := s.readEntriesCapped(id, maxFiles, sh.Receive)
		switch {
		case errors.Is(cerr, fs.ErrNotExist):
			// A meta with no log: creation didn't finish. Empty, not broken.
			sh.Files = []FileEntry{}
			return sh, nil
		case cerr != nil:
			return Share{}, fmt.Errorf("corrupt entries for %s: %w", id, cerr)
		case ok:
			sh.Files, sh.FileCount, sh.TotalBytes, sh.Truncated =
				ce.files, ce.count, ce.bytes, ce.truncated
			return sh, nil
		}
	}
	release := s.gateBigReplay(id)
	defer release()
	full, err := s.loadEntries(sh)
	if err != nil {
		return Share{}, err
	}
	return capShare(full, maxFiles), nil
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
	_, err := s.deleteIf(id, nil)
	return err
}

// deleteIf removes the share only when cond (nil = unconditionally) approves
// the record as re-read under the SAME meta-lock hold that removes the
// directory. The sweeps' old shape - re-read, decide, then call Delete -
// left a gap between the decision and the removal where a first commit could
// land (empty sweep) or a rescue PATCH could save the share (expiry sweep),
// and the removal then destroyed exactly what the re-read had approved.
// Reports whether it deleted.
func (s *Store) deleteIf(id string, cond func(Share) bool) (bool, error) {
	// Hold this share's meta lock across read + RemoveAll so a concurrent
	// writer's meta.json tmp+rename can't land under a half-removed
	// directory. The release points below are deliberate: the reservation and
	// index work after them must not run under it.
	unlock := s.lockShare(id)
	s.dropCache(id)
	sh, err := s.getRaw(id)
	if err != nil && !errors.Is(err, ErrNotFound) {
		if cond != nil {
			// A sweep never eats a share it cannot read; removing
			// corrupt-meta wreckage is an explicit Delete's call only.
			unlock()
			return false, err
		}
		// Corrupt meta must not make the share undeletable/unsweepable:
		// remove the directory anyway. The blob-GC hint is lost with the
		// file list; the periodic GCBlobs pass reclaims any orphans.
		err = os.RemoveAll(s.shareDir(id))
		unlock()
		if err == nil {
			s.ReleaseReservation(id)
			s.blobsDirty.Store(true)
			// Zero Share: the meta could not be read, so there is nothing to
			// correct the aggregates WITH if the index has no row either.
			s.dropShare(id, Share{})
		}
		return err == nil, err
	}
	if err == nil && cond != nil && !cond(sh) {
		unlock()
		return false, nil
	}
	if err == nil {
		err = os.RemoveAll(s.shareDir(id))
	}
	unlock()
	if err != nil {
		return false, err
	}
	s.ReleaseReservation(id)
	s.blobsDirty.Store(true)
	// sh is the record as it was on disk: in degraded mode the index may
	// have evicted this share's row, and then it is the only way to know
	// what to subtract from the owner's totals.
	s.dropShare(id, sh)
	// Both sweepers (expiry, empty) delete through here, so this one call
	// covers them too - a share vanishing under the user is exactly what a
	// mounted listing has to learn about. The corrupt-meta path above
	// deliberately says nothing: a share getRaw cannot read is not in any
	// listing either, so nothing on screen changed.
	s.changed(sh.Owner, id, true)
	// Only this share's blobs can have just become orphans, so GC exactly
	// those; the periodic sweep's full GCBlobs still catches any stray.
	hashes := make(map[string]bool, len(sh.Files))
	for _, f := range sh.Files {
		if validHash(f.SHA256) {
			hashes[f.SHA256] = true
		}
	}
	s.gcBlobHashes(hashes) // best-effort
	return true, nil
}

// DeleteExpired removes every share whose expiry has passed. Returns the
// number deleted. Errors on individual shares are skipped, not fatal.
// Candidates come from the index; the expiry is re-checked by deleteIf under
// the same lock hold that removes the share, so a just-rescued share (expiry
// edited between the scan and the delete) is never lost - not to a stale
// row, and not to a rescue landing inside the old re-read-then-Delete gap.
func (s *Store) DeleteExpired() (int, error) {
	ids, err := s.expiryCandidates()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		if ok, _ := s.deleteIf(id, func(sh Share) bool { return sh.Expired() }); ok {
			n++
		}
	}
	return n, nil
}

// degradedExpiryScanInterval throttles the degraded-mode directory scan below.
// The housekeeping pass runs every 5 minutes, and repeating an O(shares) read
// twelve times an hour is the one thing that keeps a quiet volume's disk awake
// for nothing. An expired share 404s the moment it is read whatever the sweep
// has done, so the sweep's only job is reclaiming disk, and an hour of latency
// there costs nobody anything.
const degradedExpiryScanInterval = time.Hour

// expiryCandidates lists the shares worth re-reading for expiry. Normally
// that is the index's expiry side map, which holds only the shares that HAVE
// an expiry, and costs no disk at all.
//
// In degraded mode it is a directory scan instead, and that is not a
// fallback for tidiness: the evicted rows are the OLDEST shares, which are
// exactly the ones most likely to have expired. An index-only sweep on a
// degraded server would leave expired shares on disk forever, so a box that
// ran out of memory would then quietly run out of disk - the second dead end
// behind the first. The scan is O(shares) in READS and O(1) in memory, and it
// is throttled to the hour, so a degraded server pays for it in time, not RAM.
func (s *Store) expiryCandidates() ([]string, error) {
	if !s.Degraded() {
		return s.expiredIDs(time.Now()), nil
	}
	now := time.Now()
	if last := s.lastExpiryScan.Load(); last != 0 &&
		now.Sub(time.Unix(0, last)) < degradedExpiryScanInterval {
		return nil, nil
	}
	// Stamped before the read, not after: a scan that fails is still a scan,
	// and retrying a broken directory every 5 minutes is the churn this exists
	// to stop.
	s.lastExpiryScan.Store(now.UnixNano())
	entries, err := os.ReadDir(filepath.Join(s.dataDir, "shares"))
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			ids = append(ids, e.Name())
		}
	}
	return ids, nil
}

// AddFile streams r into the share as relPath. expectedSize is the client's
// declared upload size (-1 = unknown), used only for the free-disk reserve
// pre-check. The write is atomic: bytes go to <path>.part first and are
// renamed into place only after a full copy, so a dropped upload can never
// leave a truncated file at the final path. Returns the committed entry.
func (s *Store) AddFile(id, relPath string, r io.Reader, expectedSize int64, cm CommitMeta) (FileEntry, error) {
	unlock := s.lockPath(id, relPath)
	defer unlock()
	final, err := s.prepareWrite(id, relPath, expectedSize)
	if err != nil {
		return FileEntry{}, err
	}
	part, err := s.preparePart(id, relPath)
	if err != nil {
		return FileEntry{}, err
	}
	f, err := os.Create(part)
	if err != nil {
		return FileEntry{}, err
	}
	// The body copy counts as reservation activity (see reservationToucher).
	src := &reservationToucher{r: r, s: s, id: id, last: time.Now()}
	// Hash while streaming — commit then needs no second read of the bytes.
	h := sha256.New()
	n, err := s.copyToFile(f, io.TeeReader(src, h))
	if err != nil {
		removePart(part)
		return FileEntry{}, err
	}
	return s.commitAndRecord(id, relPath, part, final, n, hex.EncodeToString(h.Sum(nil)), cm)
}

// prepareWrite runs the shared upload preamble - path validation, share
// existence, reservation touch + free-disk check, parent directories - and
// returns the file's final on-disk path. Meta-only: the admission figures
// come from the commit cache (or one replay when the share is not cached),
// never from a full share read per PUT.
func (s *Store) prepareWrite(id, relPath string, expectedSize int64) (string, error) {
	if !ValidRelPath(relPath) {
		return "", fmt.Errorf("%w: %q", ErrBadPath, relPath)
	}
	meta, err := s.GetMeta(id)
	if err != nil {
		return "", err
	}
	s.TouchReservation(id)
	if expectedSize > 0 {
		// Owner-limit admission. A re-upload replaces relPath's bytes, so
		// its current size is credited against both the share total and the
		// owner's usage.
		committed, credit, err := s.admissionTotals(id, relPath)
		if err != nil {
			return "", err
		}
		if err := s.checkOwnerLimits(id, meta.Owner, expectedSize, committed, credit); err != nil {
			return "", err
		}
	}
	if err := s.checkReserve(id, expectedSize); err != nil {
		return "", err
	}
	final := filepath.Join(s.shareDir(id), "files", filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(final), 0o755); err != nil {
		return "", err
	}
	return final, nil
}

// admissionTotals reports the share's committed bytes excluding relPath,
// and relPath's own committed size (the credit) - what the owner-limit
// admission check consumes. One map lookup when the share is cached; the
// first touch of an upload session builds the cache here.
func (s *Store) admissionTotals(id, relPath string) (committed, credit int64, err error) {
	defer s.lockShare(id)()
	if c := s.cacheFor(id); c != nil {
		if old, ok := c.paths[relPath]; ok && !old.pending {
			credit = old.size
		}
		return c.committedBytes - credit, credit, nil
	}
	files, ferr := s.readEntries(id)
	if ferr != nil && !errors.Is(ferr, fs.ErrNotExist) {
		return 0, 0, fmt.Errorf("corrupt entries for %s: %w", id, ferr)
	}
	for _, f := range files {
		switch {
		case f.Pending:
		case f.Path == relPath:
			credit = f.Size
		default:
			committed += f.Size
		}
	}
	return committed, credit, nil
}

// reservationToucher wraps an upload body so the copy itself counts as
// reservation activity: a single PUT can stream for longer than the
// 15-minute idle window, and a hold that idles out mid-upload lets other
// uploads be admitted into space this one is still filling.
type reservationToucher struct {
	r    io.Reader
	s    *Store
	id   string
	last time.Time
}

// reservationTouchInterval bounds the touch to one map write a minute -
// noise against a multi-minute upload, invisible against a short one.
const reservationTouchInterval = time.Minute

func (t *reservationToucher) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if now := time.Now(); now.Sub(t.last) >= reservationTouchInterval {
		t.last = now
		t.s.TouchReservation(t.id)
	}
	return n, err
}

// copyToFile copies r into f, then syncs and closes it, mapping ENOSPC to
// ErrDiskFull. Callers decide the .part file's fate on error.
func (s *Store) copyToFile(f *os.File, r io.Reader) (int64, error) {
	n, err := CopyBuffer(f, r)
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

// copyBufs pools 1 MB buffers for the multi-GB copy paths — the 32 KB
// io.Copy default costs measurable per-chunk overhead at that scale.
var copyBufs = sync.Pool{New: func() any { b := make([]byte, 1<<20); return &b }}

// CopyBuffer copies src into dst through a pooled 1 MB buffer. The wrappers
// hide WriterTo/ReaderFrom so io.CopyBuffer actually uses the buffer.
func CopyBuffer(dst io.Writer, src io.Reader) (int64, error) {
	bp := copyBufs.Get().(*[]byte)
	defer copyBufs.Put(bp)
	return io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, *bp)
}

// commitAndRecord folds the completed .part into the blob store and records
// the file in meta.json. hash is the streamed sha256 when the caller has one,
// "" to hash the .part from disk (the resumable fallback).
func (s *Store) commitAndRecord(id, relPath, part, final string, size int64, hash string, cm CommitMeta) (FileEntry, error) {
	hash, err := s.commitPart(part, final, hash)
	if err != nil {
		removePart(part)
		return FileEntry{}, err
	}
	entry, err := s.recordFile(id, relPath, size, hash, cm)
	if err != nil {
		// Keep the .part: it is legitimate resume state, and more to the
		// point it keeps SweepEmpty away from a share whose commit is being
		// retried. The 24 h stale-part sweep reclaims it if nothing returns.
		return FileEntry{}, err
	}
	// Only now, with the entry recorded, is the .part disposable. Removing it
	// inside commitPart left a window - blob linked, entry not yet appended -
	// where an empty share had no committed file AND no recent .part, and the
	// empty sweep deleted it right after the client's 201.
	removePart(part)
	return entry, nil
}

// recordFile upserts relPath into the share's entry log after the file has
// been renamed into place, keeping the slug stable across re-uploads.
// Returns the entry as written. O(1) at steady state: share-level meta plus
// the commit cache replace the full replay a commit used to pay
// (see commitcache.go); a share the cache cannot hold falls back to the
// replay, which is exactly the old cost.
// CommitMeta is what a client can say ABOUT a commit beyond its bytes. The
// zero value is an ordinary upload; a re-encode carries where it came from.
type CommitMeta struct {
	SourceSHA256  string
	EncodeProfile string
	// UploadSession is the client's per-upload-run identity (Upload-Session
	// header). The .part staging file is keyed by relpath alone, so without
	// it two clients of one account can interleave one file: A stages half,
	// B resumes at A's offset, and the commit hash - restored from the digest
	// sidecar - covers exactly those mixed bytes. A resume is honoured only
	// for the session that staged the partial; anyone else restarts at 0.
	UploadSession string
}

func (s *Store) recordFile(id, relPath string, size int64, hash string, cm CommitMeta) (FileEntry, error) {
	var mimeType string
	if final, err := s.FilePath(id, relPath); err == nil {
		mimeType = mimetype.DetectPath(final, path.Base(relPath))
	}
	// This share's meta lock, not a global one. The append below fsyncs, and
	// nothing another share does can be affected by it: measured at 5,019 us
	// against 11 us for the meta read beside it, which is what made two
	// clients uploading into unrelated shares wait on each other per file.
	defer s.lockShare(id)()
	meta, err := s.readMeta(id)
	if err != nil {
		return FileEntry{}, err
	}
	var t commitTotals
	// The cache POINTER is not held across the I/O below: a sweep or another
	// share's eviction may drop it meanwhile, so the totals are taken now and
	// the cache is looked up again to record the result. The share lock is
	// what makes that safe: no other commit to THIS share can interleave, so
	// the totals cannot go stale under us.
	cached := s.cacheTotals(id, relPath)
	if cached != nil {
		t = *cached
	} else {
		files, ferr := s.readEntries(id)
		if ferr != nil && !errors.Is(ferr, fs.ErrNotExist) {
			return FileEntry{}, fmt.Errorf("corrupt entries for %s: %w", id, ferr)
		}
		t = totalsFromFiles(files, relPath)
	}
	now := time.Now().UTC()
	committedAt := now.Truncate(time.Second)
	entry := FileEntry{Path: relPath, Size: size, Slug: NewUUID(), SHA256: hash,
		Mime: mimeType, CommittedAt: &committedAt, AddedAt: &committedAt,
		SourceSHA256: cm.SourceSHA256, EncodeProfile: cm.EncodeProfile,
		UploadSession: cm.UploadSession}
	if t.existed && t.old.slug != "" {
		entry.Slug = t.old.slug // keep links stable on re-upload
	}
	if t.existed && !t.old.pending {
		entry.AddedAt = t.old.addedAt
	}
	newBytes, newCommitted, newFiles := t.after(size)
	// Commit re-check: admission trusted the client-declared size; the bytes
	// that actually landed are authoritative. An over-limit commit is rolled
	// back (file removed, meta untouched) - quota is not opt-in for clients
	// that lie about (or omit) upload sizes.
	if err := s.recheckLimits(meta.Owner, newBytes, t.bytes); err != nil {
		if final, ferr := s.FilePath(id, relPath); ferr == nil {
			os.Remove(final)
			s.blobsDirty.Store(true)
		}
		return FileEntry{}, err
	}
	// A superseding record breaks the compact-prefix property. Persist that
	// BEFORE the append: a crash between the two leaves a false flag over a
	// still-compact log (safe, just slower), never the reverse.
	if t.existed && meta.EntriesCompact {
		if err := s.markEntriesDirty(id, meta); err != nil {
			s.dropCache(id) // on any doubt the log is the only truth
			return FileEntry{}, err
		}
		meta.EntriesCompact = false
	}
	// One appended record - NOT a whole-share rewrite. This is the path that
	// runs once per file, and rewriting every entry here is what made a big
	// folder share quadratic.
	if err := s.appendEntry(id, entryRecord{Op: entryPut, FileEntry: entry}); err != nil {
		s.dropCache(id)
		return FileEntry{}, err
	}
	meta.markModified(now)
	// Persist only the small share metadata, never replay/rewrite the file
	// log. The timestamp must survive a restart and capped listing reads.
	if err := s.writeMetaFile(id, meta, meta.EntriesCompact); err != nil {
		s.dropCache(id)
		return FileEntry{}, err
	}
	s.noteCachedCommit(id, relPath, cacheEntry{slug: entry.Slug, size: size, addedAt: entry.AddedAt},
		newBytes, newCommitted, !t.existed)
	s.noteShareCommit(meta, newBytes, newCommitted, newFiles)
	// The re-encode claim rides the COMMIT path, not writeMeta. recordFile
	// deliberately bypasses writeMeta (see the change hook, which was caught
	// by exactly this), so hooking noteShareMeta alone would index a claim
	// only when some later meta write happened to rewrite the share, which
	// for an ordinary upload is never.
	if s.sources != nil && cm.SourceSHA256 != "" {
		s.sources.note(meta.Owner, id, cm.SourceSHA256, cm.EncodeProfile, hash)
	}
	s.changed(meta.Owner, id, false)
	// The bytes are on disk now - stop counting them against the hold too.
	s.ConsumeReservation(id, size)
	return entry, nil
}

// PendingSize reports how many bytes of relPath's interrupted upload are
// already on disk (the .part file), 0 if none is pending.
func (s *Store) PendingSize(id, relPath string) (int64, error) {
	if _, err := s.GetMeta(id); err != nil {
		if ValidID(id) {
			return 0, err
		}
		return 0, ErrNotFound
	}
	return s.PartSize(id, relPath)
}

// PartSize is PendingSize without the share-existence check, for callers that
// already hold the share. The status poll asks per pending file (up to
// statusStatLimit of them, every 1.5 s, per connected viewer), and re-proving
// existence there cost a readMeta plus unmarshal for each one.
func (s *Store) PartSize(id, relPath string) (int64, error) {
	part, err := s.partPath(id, relPath)
	if err != nil {
		return 0, err
	}
	fi, err := os.Stat(part)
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
func (s *Store) AddFileAt(id, relPath string, r io.Reader, offset, total int64, cm CommitMeta) (FileEntry, bool, error) {
	if offset < 0 || total <= 0 || offset > total {
		return FileEntry{}, false, fmt.Errorf("%w: bad offset %d / total %d", ErrBadRequest, offset, total)
	}
	unlock := s.lockPath(id, relPath)
	defer unlock()
	final, err := s.prepareWrite(id, relPath, total-offset)
	if err != nil {
		return FileEntry{}, false, err
	}
	part, err := s.preparePart(id, relPath)
	if err != nil {
		return FileEntry{}, false, err
	}
	var cur int64
	if fi, err := os.Stat(part); err == nil {
		cur = fi.Size()
	}
	// The session gate. A partial belongs to the session that staged it
	// (the .part is keyed by relpath alone, so nothing else says whose bytes
	// those are). A different session resuming at cur would splice its tail
	// onto a head it never sent - with the digest sidecar making the commit
	// hash cover exactly those mixed bytes - so a foreign resume is told its
	// OWN resume point, 0, and a foreign fresh start simply takes the path
	// over, whole-file last-writer-wins.
	if cur > 0 && readPartSession(part) != cm.UploadSession {
		if offset > 0 {
			return FileEntry{}, false, &OffsetError{Offset: 0}
		}
		removePart(part)
		cur = 0
	}
	if offset != cur {
		return FileEntry{}, false, &OffsetError{Offset: cur}
	}

	f, err := os.OpenFile(part, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return FileEntry{}, false, err
	}
	if offset == 0 {
		// Stamp ownership before any byte lands, so a crash mid-copy can
		// never leave an unowned partial a sessionless writer could adopt.
		writePartSession(part, cm.UploadSession)
	}
	// Maintain the running digest across requests via the sidecar so commit
	// needn't re-read a multi-GB .part. nil (missing/corrupt/mismatched
	// sidecar) simply means commit falls back to hashing from disk.
	h := loadPartDigest(part, offset)
	// Read one byte past the declared remainder to detect an oversized body.
	remaining := total - offset
	// The body copy counts as reservation activity (see reservationToucher).
	src := io.LimitReader(&reservationToucher{r: r, s: s, id: id, last: time.Now()}, remaining+1)
	if h != nil {
		src = io.TeeReader(src, h)
	}
	n, err := s.copyToFile(f, src)
	if err != nil {
		// Keep the .part — the client resumes from it. The digest may have
		// run ahead of the bytes that actually landed, so drop the sidecar.
		os.Remove(part + partHashExt)
		return FileEntry{}, false, err
	}
	if n > remaining {
		removePart(part) // grew past the declared total: corrupt, discard
		return FileEntry{}, false, fmt.Errorf("%w: body exceeds declared total %d", ErrBadRequest, total)
	}
	size := offset + n
	if size < total {
		if h != nil {
			savePartDigest(part, h, size)
		}
		return FileEntry{Path: relPath, Size: size}, false, nil // clean partial — resumable
	}
	var hash string
	if h != nil {
		hash = hex.EncodeToString(h.Sum(nil))
	}
	entry, err := s.commitAndRecord(id, relPath, part, final, size, hash, cm)
	if err != nil {
		return FileEntry{}, false, err
	}
	return entry, true, nil
}

// The resumable upload's hash sidecar: <path>.part.hash persists the running
// SHA-256 across PUTs as an 8-byte big-endian count of the bytes hashed plus
// the digest's marshaled state. Purely an optimization — anything off about
// the sidecar falls back to re-hashing the .part at commit.
const partHashExt = ".hash"

// loadPartDigest restores the digest covering exactly count bytes, or nil
// (and drops the sidecar) when there is no matching state. count 0 always
// starts a fresh digest.
func loadPartDigest(part string, count int64) hash.Hash {
	h := sha256.New()
	if count == 0 {
		return h
	}
	sidecar := part + partHashExt
	data, err := os.ReadFile(sidecar)
	if err != nil {
		return nil
	}
	if len(data) < 8 || int64(binary.BigEndian.Uint64(data)) != count ||
		h.(encoding.BinaryUnmarshaler).UnmarshalBinary(data[8:]) != nil {
		os.Remove(sidecar) // stale or corrupt — useless from here on
		return nil
	}
	return h
}

// savePartDigest persists the digest state as covering count bytes.
// Best-effort: on any failure the sidecar is removed, never half-written.
func savePartDigest(part string, h hash.Hash, count int64) {
	state, err := h.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		os.Remove(part + partHashExt)
		return
	}
	buf := make([]byte, 8, 8+len(state))
	binary.BigEndian.PutUint64(buf, uint64(count))
	if os.WriteFile(part+partHashExt, append(buf, state...), 0o644) != nil {
		os.Remove(part + partHashExt)
	}
}

// The upload-session sidecar: <path>.part.session records which client
// upload run staged the pending bytes. Unlike the digest sidecar it is not
// an optimization - it is the identity check that stops one session resuming
// (and splicing into) another's partial - so a missing or unreadable sidecar
// reads as the empty session, which matches only another sessionless writer.
const partSessionExt = ".session"

// PartSession reports which upload session staged relPath's pending bytes,
// "" when the partial is sessionless (or there is none).
func (s *Store) PartSession(id, relPath string) string {
	part, err := s.partPath(id, relPath)
	if err != nil {
		return ""
	}
	return readPartSession(part)
}

// readPartSession reads the session sidecar; missing or unreadable is the
// empty session, which matches only another sessionless writer.
func readPartSession(part string) string {
	data, err := os.ReadFile(part + partSessionExt)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// writePartSession stamps the partial's owner. Best-effort: a failed write
// leaves a sessionless partial, which no sessioned client can resume - the
// owner then restarts from 0, which is safe, just wasted transfer.
func writePartSession(part, session string) {
	if session == "" {
		return
	}
	if os.WriteFile(part+partSessionExt, []byte(session), 0o644) != nil {
		os.Remove(part + partSessionExt)
	}
}

// removePart discards a pending upload's .part and its sidecars.
// markStaged records that this share holds staging bytes, so the sweep has a
// candidate without reading the disk. Idempotent and cheap: the write path
// calls it for every PUT.
func (s *Store) markStaged(id string) {
	s.stagedMu.Lock()
	s.staged[id] = struct{}{}
	s.stagedMu.Unlock()
}

// unmarkStaged forgets a share whose parts/ dir holds nothing any more.
func (s *Store) unmarkStaged(id string) {
	s.stagedMu.Lock()
	delete(s.staged, id)
	s.stagedMu.Unlock()
}

// stagedIDs is a snapshot of the shares to look at, so the sweep never holds
// the lock across a disk read.
func (s *Store) stagedIDs() []string {
	s.stagedMu.Lock()
	defer s.stagedMu.Unlock()
	ids := make([]string, 0, len(s.staged))
	for id := range s.staged {
		ids = append(ids, id)
	}
	return ids
}

func removePart(part string) {
	os.Remove(part)
	os.Remove(part + partHashExt)
	os.Remove(part + partSessionExt)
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
	if !ValidID(id) {
		return "", ErrNotFound
	}
	if !ValidRelPath(relPath) {
		return "", fmt.Errorf("%w: %q", ErrBadPath, relPath)
	}
	return filepath.Join(s.shareDir(id), "files", filepath.FromSlash(relPath)), nil
}

// ValidID accepts only what NewID mints: 10 characters of the base58 alphabet.
// A caller-supplied share ID becomes a directory name, so anything looser is a
// path traversal waiting to happen.
func ValidID(id string) bool {
	if len(id) != 10 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if !strings.ContainsRune(idAlphabet, rune(id[i])) {
			return false
		}
	}
	return true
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

// partsDirName holds in-flight uploads, as a sibling of files/ rather than
// inside it.
//
// Staging used to be <file>.part alongside the committed file, which meant a
// client could NAME the staging path: upload a file called "x.part" and the
// next upload of "x" opened it with O_TRUNC. Committed files are hardlinks
// into the content-addressed blob store, so that wrote straight through to
// the blob — corrupting the content of every share, of every user, holding
// the same bytes. Keeping staging in its own tree makes the collision
// impossible by construction rather than by a list of banned filenames.
const partsDirName = "parts"

// partPath is where relPath's bytes are staged while they upload. The name is
// the hash of the relative path, not the path itself: a flat directory can't
// collide a file against a directory ("a" vs "a/b"), and nothing a client
// sends is ever interpreted as a path component here.
func (s *Store) partPath(id, relPath string) (string, error) {
	if !ValidID(id) {
		return "", ErrNotFound
	}
	if !ValidRelPath(relPath) {
		return "", fmt.Errorf("%w: %q", ErrBadPath, relPath)
	}
	sum := sha256.Sum256([]byte(relPath))
	return filepath.Join(s.shareDir(id), partsDirName, hex.EncodeToString(sum[:])+".part"), nil
}

// preparePart returns partPath with its directory created, for the write
// paths.
func (s *Store) preparePart(id, relPath string) (string, error) {
	part, err := s.partPath(id, relPath)
	if err != nil {
		return "", err
	}
	s.markStaged(id)
	if err := os.MkdirAll(filepath.Dir(part), 0o755); err != nil {
		return "", err
	}
	return part, nil
}

// writeMeta atomically replaces meta.json (tmp + fsync + rename). Every meta
// mutation funnels through here, so it is also the single point that keeps
// the per-owner usage index current.
// writeMeta persists a share's full record: entries log first, then
// meta.json. Caller must hold the share lock (lockShare) - every meta
// read-modify-write path
// does, and the commit-cache refresh below relies on it.
func (s *Store) writeMeta(id string, sh Share) error {
	// Validated before anything touches disk: the entries log is written
	// first, and its destination must never come from a forged record.
	// writeMetaFile re-checks, harmlessly.
	if err := checkShareRecord(id, sh); err != nil {
		return err
	}
	// The file entries live in their own append-only log (see entries.go), so
	// meta.json holds share-level fields only - that's what makes a commit
	// O(1) instead of a full rewrite. Writing the log FIRST means a crash in
	// between leaves entries that meta.json doesn't yet mention (harmless and
	// self-correcting) rather than a share whose files vanished.
	// The log holds STORED files only: a linked entry is the walk's answer
	// on every read, and a logged copy would be a stale second answer to
	// the same question.
	if sh.Linked() {
		sh.Files = sh.StoredFiles()
	}
	if err := s.writeEntries(id, sh.Files); err != nil {
		return err
	}
	// The log was just rewritten from the live set: unique paths, all puts,
	// in order. Record that, whatever the caller's copy claimed. This is
	// also what re-compacts a share dirtied by replaces.
	if err := s.writeMetaFile(id, sh, true); err != nil {
		return err
	}
	s.noteShareMeta(sh)
	s.refreshCache(id, sh.Files)
	s.changed(sh.Owner, id, false)
	return nil
}

// checkShareRecord refuses the two records no meta write may accept. The
// destination comes from the caller's validated id, never from sh.ID:
// a meta.json is data read off the disk, so whatever could bend that field
// also chose which directory got overwritten. And a windowed share
// (GetCapped, what a listing page reads) carries only the first N of its
// entries - persisting one would delete every file past the cap, so it is
// refused rather than trusted to never reach a write path.
func checkShareRecord(id string, sh Share) error {
	if !ValidID(id) || sh.ID != id {
		return fmt.Errorf("%w: meta for %q claims id %q", ErrBadRequest, id, sh.ID)
	}
	if sh.Truncated {
		return fmt.Errorf("%w: refusing to write a truncated share record for %q", ErrBadRequest, id)
	}
	// An entry point becomes a URL path under /w/{id}/, so it owes the same
	// validation every other stored relpath does. /site re-checks, harmlessly.
	if sh.Entry != "" && !ValidRelPath(sh.Entry) {
		return fmt.Errorf("%w: share %q entry %q is not a relative path", ErrBadRequest, id, sh.Entry)
	}
	// A source names a root and a path inside it, and every read of a linked
	// share resolves it, so it owes the same validation an entry does.
	if sh.Source != "" && !linked.ValidRel(sh.Source) {
		return fmt.Errorf("%w: share %q source %q is not a root-relative path", ErrBadRequest, id, sh.Source)
	}
	return validFolders(id, sh.Folders)
}

// writeMetaFile persists a share's share-level fields to meta.json (never
// the file entries, which live in their own log) with EntriesCompact set
// to compact.
func (s *Store) writeMetaFile(id string, sh Share, compact bool) error {
	if err := checkShareRecord(id, sh); err != nil {
		return err
	}
	meta := sh
	meta.Files = nil
	meta.EntriesCompact = compact
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return writeFileSync(filepath.Join(s.shareDir(id), "meta.json"), data)
}

// markEntriesDirty persists EntriesCompact=false in meta.json WITHOUT
// rewriting the entries log. recordFile calls it, under the share lock,
// before
// appending a record that supersedes an existing path: rewriting the log
// there instead would resurrect the O(files squared) commit cost the log
// exists to avoid.
func (s *Store) markEntriesDirty(id string, sh Share) error {
	return s.writeMetaFile(id, sh, false)
}

// writeFileSync atomically replaces path via tmp + fsync + rename — without
// the fsync a power loss right after the rename can leave an empty file.
// Share data is world-readable, unlike the user records and migration
// sessions that share the primitive.
func writeFileSync(path string, data []byte) error {
	return fsatomic.Write(path, data, 0o644)
}
