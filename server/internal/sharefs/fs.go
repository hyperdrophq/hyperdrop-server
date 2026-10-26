package sharefs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"hyperdrop/server/internal/shareid"
	"hyperdrop/server/internal/volsecret"
)

const (
	sharesDirName  = "shares"
	filesDirName   = "files"
	partsDirName   = "parts"
	thumbsDirName  = "thumbs"
	posterFileName = "poster.jpg"
	partHashExt    = ".hash"
	partSessionExt = ".session"
	partRangesExt  = ".ranges"
	partPrevExt    = ".prev"
	secretFileName = volsecret.FileName

	// SidecarMaxBytes bounds one thumbnail or poster on the way in.
	SidecarMaxBytes = 4 << 20

	// defaultAbandonedUpload is how long after its last byte an interrupted
	// upload is taken as abandoned: its staged part is deleted and the
	// pending row it belonged to goes with it. Long enough that a closed
	// laptop or a dropped connection still resumes mid-file, short enough
	// that a transfer nobody will finish stops holding disk.
	DefaultAbandonedUpload = 3 * time.Hour
)

// AbandonedUploadWindow is that window: the FS's AbandonedWindow, or
// DefaultAbandonedUpload when it is not set.
func (f *FS) AbandonedUploadWindow() time.Duration {
	if f.AbandonedWindow > 0 {
		return f.AbandonedWindow
	}
	return DefaultAbandonedUpload
}

// FS is the file layer over one data directory.
type FS struct {
	dataDir string

	// AbandonedWindow overrides DefaultAbandonedUpload (the operator's
	// HYPERDROP_ABANDONED_UPLOAD_TTL); 0 keeps the default.
	AbandonedWindow time.Duration

	// ReservePercent is the share of the disk kept free for the system,
	// FlatReserve for a flat 1 GiB, 0 for none;
	// uploads that would dip into it fail with ErrDiskFull. 0 disables it.
	ReservePercent int
	// DiskSpace probes free and total bytes of the filesystem holding dir.
	// Open sets the real Statfs probe; tests replace it.
	DiskSpace func(dir string) (free, total int64, err error)

	secret []byte

	// inflight counts the bytes of ranged chunks still arriving (PartSize).
	inflight inflightBytes

	// shareLocks holds one RWMutex per share. Writers of a share's bytes
	// hold it shared; RemoveShare holds it exclusively, so a commit can
	// never recreate a directory the delete is removing.
	shareLocks keyedLocks[sync.RWMutex]
	// pathLocks holds one lock per {share, relpath} upload.
	pathLocks keyedLocks[pathLock]

	resMu        sync.Mutex
	reservations map[string]reservation
	// holds are the writes AdmitWrite admitted and that are still landing.
	holds map[*WriteHold]struct{}

	// stagedMu guards staged: the shares a part was staged in since boot, or
	// that still held a part when the boot pass ran. SweepStaleParts reads
	// only these, so an idle volume costs it no disk access.
	stagedMu sync.Mutex
	staged   map[string]bool

	// foldsCase is whether the volume under shares/ matches names
	// case-insensitively (probeFoldsCase), read once at Open.
	foldsCase bool
}

// FoldsCase reports whether the data volume stores report.pdf and
// Report.pdf as one file. Bytes are stored by name (files/<rel>), so on
// such a volume every decision about whether two relpaths collide compares
// them under shareid.FoldPath: the path locks here, and the database's and
// the inbox's name checks, which the API sets from this answer.
func (f *FS) FoldsCase() bool { return f.foldsCase }

// SetFoldsCase overrides what Open's probe found, before anything is
// served: a test runs the folded decisions on a volume that does not fold.
func (f *FS) SetFoldsCase(folds bool) { f.foldsCase = folds }

// probeFoldsCase makes a file in dir, looks for it under its upper-case
// name and removes it: the volume folds case when that name finds the same
// file. ext4's casefold is a per-directory attribute that new directories
// inherit, so dir is the directory every share's directory is made in.
func probeFoldsCase(dir string) (bool, error) {
	f, err := os.CreateTemp(dir, ".casefold-probe-*")
	if err != nil {
		return false, err
	}
	name := f.Name()
	defer os.Remove(name)
	fi, err := f.Stat()
	f.Close()
	if err != nil {
		return false, err
	}
	other, err := os.Lstat(filepath.Join(dir, strings.ToUpper(filepath.Base(name))))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return os.SameFile(fi, other), nil
}

// Open prepares the data directory: shares/ exists, the secret exists, the
// disk probe is armed. It reads no share.
func Open(dataDir string) (*FS, error) {
	if err := os.MkdirAll(filepath.Join(dataDir, sharesDirName), 0o700); err != nil {
		return nil, err
	}
	secret, err := volsecret.LoadOrCreate(dataDir)
	if err != nil {
		return nil, err
	}
	folds, err := probeFoldsCase(filepath.Join(dataDir, sharesDirName))
	if err != nil {
		return nil, err
	}
	f := &FS{dataDir: dataDir, secret: secret, DiskSpace: statfsSpace, foldsCase: folds,
		reservations: map[string]reservation{}, holds: map[*WriteHold]struct{}{}, staged: map[string]bool{}}
	return f, nil
}

// DataDir is the directory Open was given.
func (f *FS) DataDir() string { return f.dataDir }

// ShareDir is a share's directory, whether or not it exists yet.
func (f *FS) ShareDir(id string) (string, error) {
	if !shareid.ValidID(id) {
		return "", ErrNotFound
	}
	return filepath.Join(f.dataDir, sharesDirName, id), nil
}

// FilePath is a stored file's absolute path. Callers that serve or stat a
// file open it through Open instead; this is for the few places that hand a
// path to another program.
func (f *FS) FilePath(id, rel string) (string, error) {
	dir, err := f.ShareDir(id)
	if err != nil {
		return "", err
	}
	if !shareid.ValidRelPath(rel) {
		return "", ErrBadPath
	}
	return filepath.Join(dir, fileRel(rel)), nil
}

// fileRel is a relpath's location inside the share root.
func fileRel(rel string) string { return filepath.Join(filesDirName, filepath.FromSlash(rel)) }

// partRel is where a relpath's bytes stage while they upload: a flat
// directory of hashed names, so a file can never collide with a directory
// ("a" against "a/b") and nothing a client sends is a path component here.
func partRel(rel string) string {
	sum := sha256.Sum256([]byte(rel))
	return filepath.Join(partsDirName, hex.EncodeToString(sum[:])+".part")
}

// root opens the share's directory as an os.Root. Every byte of a share is
// reached through it, so a symlink planted inside the share cannot lead
// outside it. ErrNotFound when the directory does not exist.
func (f *FS) root(id string) (*os.Root, error) {
	dir, err := f.ShareDir(id)
	if err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return r, nil
}

// ensureRoot is root for the write paths: the share directory is created on
// its first upload, so the path is composed from a validated id and made
// before it is opened.
func (f *FS) ensureRoot(id string) (*os.Root, error) {
	dir, err := f.ShareDir(id)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return os.OpenRoot(dir)
}

// keyedLocks hands out one T per key, counted so the map never keeps an
// entry nobody holds. The zero value is ready to use.
type keyedLocks[T any] struct {
	mu sync.Mutex
	m  map[string]*keyedLock[T]
}

type keyedLock[T any] struct {
	lock T
	refs int
}

// acquire answers key's T, created on first use; done gives the reference
// back.
func (k *keyedLocks[T]) acquire(key string) (l *T, done func()) {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[string]*keyedLock[T]{}
	}
	e := k.m[key]
	if e == nil {
		e = &keyedLock[T]{}
		k.m[key] = e
	}
	e.refs++
	k.mu.Unlock()
	return &e.lock, func() {
		k.mu.Lock()
		if e.refs--; e.refs == 0 {
			delete(k.m, key)
		}
		k.mu.Unlock()
	}
}

type pathLock struct {
	// mu is held exclusively by every operation on a whole part (Write,
	// Commit, CommitRanged, Discard, RemoveFile) and shared by ranged
	// chunk writes, which run in parallel.
	mu sync.RWMutex
	// meta serializes a ranged write's check of the part and its record of a
	// range: the two short steps around the unlocked copy.
	meta sync.Mutex
}

// pathLockFor is the {share, relpath} lock, the relpath folded on a volume
// that folds case, where two spellings are one file. done gives the
// reference back.
func (f *FS) pathLockFor(id, rel string) (l *pathLock, done func()) {
	if f.foldsCase {
		rel = shareid.FoldPath(rel)
	}
	return f.pathLocks.acquire(id + "\x00" + rel)
}

// lockPath takes the {share, relpath} lock exclusively, from part open
// through commit. Returns the unlock func.
func (f *FS) lockPath(id, rel string) func() {
	l, done := f.pathLockFor(id, rel)
	l.mu.Lock()
	return func() { l.mu.Unlock(); done() }
}

// rlockPath takes the {share, relpath} lock shared, for one ranged chunk.
func (f *FS) rlockPath(id, rel string) (*pathLock, func()) {
	l, done := f.pathLockFor(id, rel)
	l.mu.RLock()
	return l, func() { l.mu.RUnlock(); done() }
}

// lockShare takes a share exclusively: RemoveShare holds it while the directory
// goes. Returns the release func.
func (f *FS) lockShare(id string) func() {
	l, done := f.shareLocks.acquire(id)
	l.Lock()
	return func() { l.Unlock(); done() }
}

// tryLockShare takes a share exclusively when nothing holds it, and answers
// false without waiting otherwise.
func (f *FS) tryLockShare(id string) (func(), bool) {
	l, done := f.shareLocks.acquire(id)
	if !l.TryLock() {
		done()
		return nil, false
	}
	return func() { l.Unlock(); done() }, true
}

// rlockShare takes a share's lock in shared mode: every writer of a share's bytes holds it, so
// none can recreate a directory RemoveShare is removing. Returns the release
// func.
func (f *FS) rlockShare(id string) func() {
	l, done := f.shareLocks.acquire(id)
	l.RLock()
	return func() { l.RUnlock(); done() }
}

// copyBufs pools 1 MB buffers for the multi-GB copy paths; the 32 KB
// io.Copy default costs measurable per-chunk overhead at that scale.
var copyBufs = sync.Pool{New: func() any { b := make([]byte, 1<<20); return &b }}

// CopyBuffer copies src into dst through a pooled 1 MB buffer. The wrappers
// hide WriterTo and ReaderFrom so io.CopyBuffer uses the buffer.
func CopyBuffer(dst io.Writer, src io.Reader) (int64, error) {
	bp := copyBufs.Get().(*[]byte)
	defer copyBufs.Put(bp)
	return io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, *bp)
}
