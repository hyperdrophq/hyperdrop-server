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
	partPathExt    = ".path"
	partMarkExt    = ".mark"
	stageDirName   = "stage"
	stageOwnerName = "owner"
	journalName    = "commit.json"

	// SidecarMaxBytes bounds one thumbnail or poster on the way in.
	SidecarMaxBytes = 4 << 20

	// DefaultAbandonedUpload is how long after its last byte an interrupted
	// upload is taken as abandoned: its staged part is deleted and the
	// pending row it belonged to goes with it. Long enough that a closed
	// laptop or a dropped connection still resumes mid-file, short enough
	// that a transfer nobody will finish stops holding disk.
	DefaultAbandonedUpload = 3 * time.Hour

	// DefaultStageMaxFiles bounds the distinct paths one publish stages: a
	// commit makes at most as many live.
	DefaultStageMaxFiles = 20000
	// DefaultStageLifetime is how long after it opened a publish is swept
	// however recently it was written, unless it holds a commit journal:
	// a stage kept alive by one small write now and then would hold disk
	// for good.
	DefaultStageLifetime = 24 * time.Hour
)

// stageMaxFiles is the FS's StageMaxFiles, or DefaultStageMaxFiles.
func (f *FS) stageMaxFiles() int {
	if f.StageMaxFiles > 0 {
		return f.StageMaxFiles
	}
	return DefaultStageMaxFiles
}

// stageLifetime is the FS's StageLifetime, or DefaultStageLifetime.
func (f *FS) stageLifetime() time.Duration {
	if f.StageLifetime > 0 {
		return f.StageLifetime
	}
	return DefaultStageLifetime
}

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

	// WriteWindow overrides defaultWriteWindow, the most of an admitted
	// write that is promised to other uploads at once; 0 keeps the default.
	WriteWindow int64

	// StageMaxFiles overrides DefaultStageMaxFiles; 0 keeps the default.
	StageMaxFiles int
	// StageLifetime overrides DefaultStageLifetime; 0 keeps the default.
	StageLifetime time.Duration

	// ReservePercent is the share of the disk kept free for the system,
	// FlatReserve for a flat 1 GiB, 0 for none;
	// uploads that would dip into it fail with ErrDiskFull. 0 keeps no
	// reserve and still admits uploads against the free space.
	ReservePercent int
	// DiskSpace probes free and total bytes of the filesystem holding dir.
	// Open sets the real Statfs probe; tests replace it.
	DiskSpace func(dir string) (free, total int64, err error)
	// DirSyncFault, when set, is asked before each directory a commit syncs
	// (its path inside the share's root, or "shares" for the shares/
	// directory itself), and an error it returns stands for that sync's
	// failure. Tests set it; it is nil otherwise.
	DirSyncFault func(dir string) error

	owedMu sync.Mutex
	owed   map[owedKey]Journal // marks a full or failing disk refused (OweJournal)
	// InodeSpace probes free and total inodes of that filesystem. Open sets the
	// real Statfs probe; tests replace it.
	InodeSpace func(dir string) (free, total int64, err error)

	secret []byte

	// inflight counts the bytes of ranged chunks still arriving (PartSize).
	inflight inflightBytes

	// shareLocks holds one RWMutex per share. Writers of a share's bytes
	// hold it shared; RemoveShare holds it exclusively, so a commit can
	// never recreate a directory the delete is removing.
	shareLocks keyedLocks[sync.RWMutex]
	// pathLocks holds one lock per {share, relpath} upload, plain or staged
	// in any publish.
	pathLocks keyedLocks[pathLock]
	// swapLocks holds one RWMutex per share, apart from shareLocks: a
	// publish's commit and a move hold it exclusively across their renames;
	// an upload's commit, a removal and a visitor's row read and open hold
	// it shared. readLocks holds one per path of a share, taken inside it:
	// exclusively by the commit or removal of that path, shared by a
	// visitor's read of it (WithSwap, lockWritten, ReadPath).
	swapLocks keyedLocks[sync.RWMutex]
	readLocks keyedLocks[sync.RWMutex]
	// treeLocks holds one RWMutex per share, taken last: shared by a commit
	// from making a file's folders until the file is in them, exclusively by
	// a removal of a file and the folders it empties, so neither takes a
	// folder, or a file stored under an emptied folder's name, from the other.
	treeLocks keyedLocks[sync.RWMutex]

	// durableDirs holds, per share, the folders on the way to a stored file
	// whose own entries a sync has made durable (undurable). A folder it
	// lacks costs a commit a sync, so anything that takes or moves a folder
	// drops it, and past maxDurableDirs it starts over.
	durableMu   sync.Mutex
	durableDirs map[string]map[string]bool
	durableN    int

	// unsettled holds the paths whose bytes may not be the ones their row
	// names (replacing.go), and committedSHA answers that row's hash; it is
	// set before the listener starts.
	unsettledMu  sync.RWMutex
	unsettled    map[string][]string
	verified     map[string]string // in a share unsettled whole, the hash a path was seen to have
	committedSHA func(id, rel string) (string, error)
	// replacingMade is whether the records' directory is durably there.
	replacingMu   sync.Mutex
	replacingMade bool

	resMu        sync.Mutex
	reservations map[string]reservation
	// holds are the writes admitted and still landing.
	holds map[*WriteHold]struct{}

	// stagedMu guards staged: the shares a part was staged in since boot, or
	// that the boot sweep left holding a part or skipped because a writer
	// held them (BootSweep). SweepStaleParts reads only these, so an idle
	// volume costs it no disk access.
	stagedMu sync.Mutex
	staged   map[string]bool

	// stagesMu guards stages: every open publish, by share and then
	// publish id, with its owner, its opening time and the bytes each of
	// its staged paths declared. OpenStage adds one, every removal of a
	// stage or a share forgets it, and the boot pass records the ones it
	// keeps; OpenPublishes and StagedBytes count an owner's from it.
	stagesMu sync.Mutex
	stages   map[string]map[string]*stageState
	// stageShares, under stagesMu, is every share that may hold a stage/
	// directory with something in it: the boot visit's shares that still
	// hold one, and every share OpenStage made one in since, until its last
	// publish is gone (dropStageShare). stagesSealed is set by CloseRecord,
	// which writes stageShares down for the next boot; OpenStage refuses once
	// it is set, so no stage/ is made that the record leaves out
	// (stagerecord.go).
	stageShares  map[string]bool
	stagesSealed bool
	// What keeps a share in stageShares beside its open publishes, under
	// stagesMu: stageOpening counts the OpenStage calls between noting the
	// share and returning, stageRetired holds the publishes retired and not
	// yet purged, and stagePinned the shares whose stage/ the boot visit
	// could not read, which stay noted for the process's life.
	stageOpening map[string]int
	stageRetired map[string]map[string]bool
	stagePinned  map[string]bool
	// listMu guards the stage list (stagelist.go): stageList, its append
	// handle, nil until BeginStageList and after CloseRecord, which sets
	// listEnded; listRun, the
	// run its header names; listLines, how many share lines the file
	// holds; and listPlaced, BeginStageList's placed. A share is noted and
	// dropped under it, so the file is rewritten from a stageShares no
	// OpenStage is halfway through adding to. Lock order: listMu, then
	// stagesMu.
	listMu     sync.Mutex
	stageList  *os.File
	listEnded  bool
	listRun    string
	listLines  int
	listPlaced func(path string)
	// parts, under stagesMu, is what each plain ranged part is charged
	// (ChargePart).
	parts map[partKey]partCharge

	// SidecarRoom, when set, is asked before a gallery tile or a poster adds
	// bytes to the disk: the share, its owner and how many bytes it adds. An
	// error refuses the write. Every writer passes through it, so a new route
	// cannot leave the quota out.
	SidecarRoom func(id, owner string, bytes int64) error
	// LostFile, when set, is told a path whose file a commit could not
	// put back after the commit's row was refused (the file it held is
	// gone, not restored), under the path's lock: a committed row naming
	// that path names nothing now, and the caller removes it there.
	LostFile func(id, rel string)
	// inodeLogged is when the inode shortage was last logged, in Unix
	// nanoseconds (inodesExhausted).
	inodeLogged atomic.Int64
	// sidecarMu guards sidecars: what each share's tiles and poster occupy
	// (sidecar.go).
	sidecarMu sync.Mutex
	sidecars  map[string]sidecarCount
	// posterMu guards posters, the shares that hold a poster as far as this
	// process has learnt: SetPoster, RemovePoster and a share's recount keep
	// it, each under the share's poster lock. postersKnown is set once a
	// recount of every share has finished (PostersKnown), from when
	// HasPoster answers from the set alone.
	posterMu     sync.RWMutex
	posters      map[string]struct{}
	postersKnown atomic.Bool

	// idleMu guards idleHeld, the shares whose idle hold is held, and
	// owners, each share's owner noted since its owner changed (idle.go).
	// It is taken last, inside resMu or stagesMu (HoldIdle holds both), and
	// never around them.
	idleMu   sync.Mutex
	idleHeld map[string]bool
	owners   map[string]string

	// foldsCase is whether the volume under shares/ matches names
	// case-insensitively (probeFoldsCase), read once at Open; simulated is
	// a test's SetFoldsCase, which compares names by key (SameName).
	foldsCase, simulated bool
}

// Open prepares the data directory: shares/ exists, the secret exists, the
// disk probe is armed. It neither lists shares/ nor reads a share; the boot
// scan does both (BootScan).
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
	if folds {
		shareid.PrepareFold()
	}
	f := &FS{dataDir: dataDir, secret: secret, DiskSpace: statfsSpace, InodeSpace: statfsInodes, foldsCase: folds,
		reservations: map[string]reservation{}, holds: map[*WriteHold]struct{}{}, staged: map[string]bool{},
		stages: map[string]map[string]*stageState{}, stageShares: map[string]bool{},
		stageOpening: map[string]int{}, stageRetired: map[string]map[string]bool{}, stagePinned: map[string]bool{}}
	return f, nil
}

// DirSyncs reports whether commits sync directories on this system
// (dirSyncs).
func (f *FS) DirSyncs() bool { return dirSyncs }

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
func partRel(rel string) string { return filepath.Join(partsDirName, partName(rel)) }

// partName is a relpath's staged file name: the hex SHA-256 of the relpath.
func partName(rel string) string {
	sum := sha256.Sum256([]byte(rel))
	return hex.EncodeToString(sum[:]) + ".part"
}

// partAt locates one upload's staged bytes: under parts/ for a plain upload,
// under stage/<pid>/ for a publish's (stage is the publish id). path is the
// part's location inside the share root.
type partAt struct{ stage, rel, path string }

// partKey names a plain ranged part in the charge ledger.
type partKey struct{ id, name string }

// partCharge is what one plain ranged part is charged to its owner, and when a
// chunk last reached it.
type partCharge struct {
	owner   string
	total   int64
	touched time.Time
}

func plainPart(rel string) partAt { return partAt{rel: rel, path: partRel(rel)} }

func stagedPart(pid, rel string) partAt {
	return partAt{stage: pid, rel: rel, path: stagedPartRel(pid, rel)}
}

// inflightKey keys the part's arriving bytes, so a staged upload's never
// count toward the plain upload of the same path.
func (p partAt) inflightKey(id string) string {
	if p.stage == "" {
		return inflightKey(id, p.rel)
	}
	return inflightKey(id, p.rel) + "\x00" + p.stage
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
	// Commit, CommitRanged, Discard, RemoveFileIf) and shared by ranged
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
	return f.pathLocks.acquire(id + "\x00" + f.pathKey(rel))
}

// pathKey is the name a relpath's lock goes by: folded on a volume that
// folds case.
func (f *FS) pathKey(rel string) string {
	if f.foldsCase {
		return shareid.FoldPath(rel)
	}
	return rel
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
