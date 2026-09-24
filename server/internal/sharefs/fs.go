package sharefs

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"hyperdrop/server/internal/shareid"
)

const (
	sharesDirName  = "shares"
	filesDirName   = "files"
	partsDirName   = "parts"
	thumbsDirName  = "thumbs"
	posterFileName = "poster.jpg"
	partHashExt    = ".hash"
	partSessionExt = ".session"
	secretFileName = "secret"

	// SidecarMaxBytes bounds one thumbnail or poster on the way in.
	SidecarMaxBytes = 4 << 20

	// defaultAbandonedUpload is how long after its last byte an interrupted
	// upload is taken as abandoned: its staged part is deleted and the
	// pending row it belonged to goes with it. Long enough that a closed
	// laptop or a dropped connection still resumes mid-file, short enough
	// that a transfer nobody will finish stops holding disk.
	defaultAbandonedUpload = 3 * time.Hour

	// KindRestore names the staging directory a snapshot restore writes into
	// before the parts it produced are committed.
	KindRestore = "restore-parts"
	// KindMigrate names the staging directory a migration import writes into
	// before the parts it produced are committed.
	KindMigrate = "migrate-parts"
)

// AbandonedUploadWindow is that window, with HYPERDROP_ABANDONED_UPLOAD_TTL
// overriding it (a Go duration such as "45m" or "12h"). An unparseable or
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

// FS is the file layer over one data directory.
type FS struct {
	dataDir string

	// ReservePercent is the share of the disk kept free for the system;
	// uploads that would dip into it fail with ErrDiskFull. 0 disables it.
	ReservePercent int
	// DiskSpace probes free and total bytes of the filesystem holding dir.
	// Open sets the real Statfs probe; tests replace it.
	DiskSpace func(dir string) (free, total int64, err error)

	secretMu sync.RWMutex
	secret   []byte

	readOnly  atomic.Bool
	importing atomic.Bool

	// shareMu guards shareLocks: one RWMutex per share, refcounted so the map
	// never keeps an entry for a share nobody is touching. Writers of a
	// share's bytes hold it shared; RemoveShare holds it exclusively, so a
	// commit can never recreate a directory the delete is removing.
	shareMu    sync.Mutex
	shareLocks map[string]*shareLock
	// pathMu guards pathLocks, one mutex per {share, relpath} upload, so two
	// PUTs cannot interleave into one staged part.
	pathMu    sync.Mutex
	pathLocks map[string]*pathLock

	resMu        sync.Mutex
	reservations map[string]reservation

	incomingDirty atomic.Bool
}

// Open prepares the data directory: shares/ exists, the secret exists, the
// disk probe is armed. It reads no share.
func Open(dataDir string) (*FS, error) {
	if err := os.MkdirAll(filepath.Join(dataDir, sharesDirName), 0o755); err != nil {
		return nil, err
	}
	secret, err := loadOrCreateSecret(dataDir)
	if err != nil {
		return nil, err
	}
	f := &FS{dataDir: dataDir, secret: secret, DiskSpace: statfsSpace,
		shareLocks: map[string]*shareLock{}, pathLocks: map[string]*pathLock{},
		reservations: map[string]reservation{}}
	// Incoming staging left by a previous run must reach the sweep; the
	// flag is memory-only, so it is re-armed from one boot-time stat per kind.
	for _, kind := range []string{KindRestore, KindMigrate} {
		if fi, err := os.Stat(filepath.Join(dataDir, kind)); err == nil && fi.IsDir() {
			f.incomingDirty.Store(true)
		}
	}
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
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return os.OpenRoot(dir)
}

// SetReadOnly refuses every mutation while a migration cuts over.
func (f *FS) SetReadOnly(v bool) { f.readOnly.Store(v) }

// ReadOnly reports whether mutations are refused.
func (f *FS) ReadOnly() bool { return f.readOnly.Load() }

// SetImporting marks a migration import in progress, which suspends the
// sweeps that would mistake half-imported shares for abandoned ones.
func (f *FS) SetImporting(v bool) { f.importing.Store(v) }

// Importing reports whether a migration import is in progress.
func (f *FS) Importing() bool { return f.importing.Load() }

type pathLock struct {
	mu   sync.Mutex
	refs int
}

// lockPath serializes uploads to one {share, relpath} from part open through
// commit. Returns the unlock func.
func (f *FS) lockPath(id, rel string) func() {
	key := id + "\x00" + rel
	f.pathMu.Lock()
	l := f.pathLocks[key]
	if l == nil {
		l = &pathLock{}
		f.pathLocks[key] = l
	}
	l.refs++
	f.pathMu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		f.pathMu.Lock()
		if l.refs--; l.refs == 0 {
			delete(f.pathLocks, key)
		}
		f.pathMu.Unlock()
	}
}

type shareLock struct {
	mu   sync.RWMutex
	refs int
}

func (f *FS) shareLockFor(id string) *shareLock {
	f.shareMu.Lock()
	defer f.shareMu.Unlock()
	l := f.shareLocks[id]
	if l == nil {
		l = &shareLock{}
		f.shareLocks[id] = l
	}
	l.refs++
	return l
}

func (f *FS) shareLockDone(id string, l *shareLock) {
	f.shareMu.Lock()
	if l.refs--; l.refs == 0 {
		delete(f.shareLocks, id)
	}
	f.shareMu.Unlock()
}

// lockShare takes a share exclusively: RemoveShare holds it while the directory
// goes. Returns the release func.
func (f *FS) lockShare(id string) func() {
	l := f.shareLockFor(id)
	l.mu.Lock()
	return func() { l.mu.Unlock(); f.shareLockDone(id, l) }
}

// rlockShare takes a share's lock in shared mode: every writer of a share's bytes holds it, so
// none can recreate a directory RemoveShare is removing. Returns the release
// func.
func (f *FS) rlockShare(id string) func() {
	l := f.shareLockFor(id)
	l.mu.RLock()
	return func() { l.mu.RUnlock(); f.shareLockDone(id, l) }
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
