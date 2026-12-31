package sharefs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sync"
	"syscall"

	"hyperdrop/server/internal/mimetype"
	"hyperdrop/server/internal/shareid"
)

// Committed is what a staged part turned out to be, for the row.
type Committed struct {
	Size   int64
	SHA256 string
	Mime   string
}

// Record writes the row for a part Commit has just renamed into files/. It
// runs under the path's lock, so nothing else at that path (another commit,
// a removal, the stalled sweep) lands between the bytes and their row. An
// error it returns is the row refusing the bytes: they go, and whatever the
// path held before is put back.
type Record func(Committed) error

// hashPart reads the staged part once and returns its SHA-256, for a part
// whose digest sidecar is missing or stale.
func hashPart(r *os.Root, part string) (string, error) {
	src, err := r.Open(part)
	if err != nil {
		return "", err
	}
	defer src.Close()
	return sha256Of(src)
}

// sha256Of reads r to the end and returns the hex SHA-256 of what it read.
func sha256Of(r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := CopyBuffer(h, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Commit turns rel's staged part into its stored file: the hash comes from
// the digest sidecar when it covers the whole part and from one read of the
// part otherwise, the type is sniffed from the part, and the part is renamed
// into files/ with its parents created. The rename replaces an earlier file
// at the same path atomically, and record (when set) then writes the row
// under the same lock. The earlier file stays beside the new one (keepAside)
// until the row is written, so a refused row restores it rather than leaving
// the path with no bytes. A crash between the rename and the row leaves a
// pending row and a file nothing serves, which the client's retry
// overwrites and the stalled sweep removes. The rename's directory, and the
// parent of each directory the commit created, are synced before the row;
// a sync that fails answers ErrNotDurable with no row written, the file
// left under its pending row (or the file the path held put back), which
// the caller must not withdraw.
//
// expect is the size the caller was promised, and a part that differs is
// refused with ErrBadRequest and left staged for the caller to discard, so a
// truncated transfer is caught here rather than published as the whole
// file. A negative expect skips the check, for the callers that have no
// declared size to hold the part to. A ranged part (CommitRanged's) answers
// ErrNotFound: no part Write staged is there.
func (f *FS) Commit(id, rel string, expect int64, record Record) (Committed, error) {
	return f.CommitChecked(id, rel, expect, nil, record)
}

// CommitChecked is Commit with check, which runs under the path's lock
// before anything in files/ moves. An error it returns refuses the commit
// with the path untouched and the part still staged: a refusal that does
// not depend on the bytes (a path an anonymous upload must not replace) is
// decided there rather than by record, after the rename.
func (f *FS) CommitChecked(id, rel string, expect int64, check func() error, record Record) (Committed, error) {
	if !shareid.ValidNewRelPath(rel) {
		return Committed{}, ErrBadPath
	}
	unlock := f.lockPath(id, rel)
	defer unlock()
	release := f.rlockShare(id)
	defer release()
	root, err := f.root(id)
	if err != nil {
		return Committed{}, err
	}
	defer root.Close()
	// A ranged part is committed only by CommitRanged, which checks its
	// ranges: its sparse length can equal expect while it still has holes.
	if hasRangesSidecar(root, partRel(rel)) {
		return Committed{}, ErrNotFound
	}
	return f.commitPart(id, root, rel, expect, check, record)
}

// linkFile makes a hard link inside a root; a test stands in a filesystem
// without hard links.
var linkFile = func(r *os.Root, oldname, newname string) error { return r.Link(oldname, newname) }

// commitPart is Commit's work on an open root, with the path locked
// exclusively by the caller. check, when set, runs before the rename.
func (f *FS) commitPart(id string, root *os.Root, rel string, expect int64, check func() error, record Record) (Committed, error) {
	c, err := checkPart(root, rel, expect)
	if err != nil {
		return Committed{}, err
	}
	return f.commitAs(id, root, rel, c, check, record)
}

// commitAs is commitPart for a part already known to be c.
func (f *FS) commitAs(id string, root *os.Root, rel string, c Committed, check func() error, record Record) (Committed, error) {
	if check != nil {
		if err := check(); err != nil {
			return Committed{}, err
		}
	}
	defer f.lockReplaced(id, root, rel)()
	created, kept, err := f.placePart(id, root, rel, record != nil, nil)
	if err != nil {
		return Committed{}, err
	}
	// The row is durable the moment it is written, so the rename must be
	// durable first, or a power cut could leave a committed row naming
	// nothing: the rename with its directory, and every directory the
	// commit created with its parent. A sync that fails writes no row: the
	// file stays at its path under its pending row, or, where the path held
	// a file, that file is put back, as its row still describes it.
	if err := f.syncPlaced(id, root, rel, created); err != nil {
		if kept {
			f.unplace(id, root, rel, true)
		}
		return Committed{}, fmt.Errorf("%w: %w", ErrNotDurable, err)
	}
	if record == nil {
		return c, nil
	}
	if err := record(c); err != nil {
		f.unplace(id, root, rel, kept)
		return Committed{}, err
	}
	if f.recorded(id, rel, kept) {
		f.replaced(id, root, rel)
	}
	return c, nil
}

// checkPart reads what rel's whole staged part is, for its row: its size,
// held to expect (negative for no check) with ErrBadRequest; its hash, from
// the digest sidecar when that covers the whole part and from one read of
// the part otherwise; and its type, sniffed from the part. ErrNotFound when
// no part is staged.
func checkPart(root *os.Root, rel string, expect int64) (Committed, error) {
	part := partRel(rel)
	fi, err := root.Stat(part)
	if errors.Is(err, fs.ErrNotExist) {
		return Committed{}, ErrNotFound
	}
	if err != nil {
		return Committed{}, err
	}
	c := Committed{Size: fi.Size()}
	if expect >= 0 && c.Size != expect {
		return Committed{}, fmt.Errorf("%w: staged %d bytes, expected %d", ErrBadRequest, c.Size, expect)
	}
	if h := loadPartDigest(root, part, c.Size); h != nil {
		c.SHA256 = hex.EncodeToString(h.Sum(nil))
	} else if c.SHA256, err = hashPart(root, part); err != nil {
		return Committed{}, err
	}
	src, err := root.Open(part)
	if err != nil {
		return Committed{}, err
	}
	c.Mime = mimetype.Detect(src, path.Base(rel))
	src.Close()
	return c, nil
}

// placePart renames rel's staged part into files/, its parents created, and
// answers the folders on its way that are not durable yet (undurable). It removes the part's sidecars. With keep set
// the bytes the path held stay beside it (keepAside; kept reports them) for
// unplacePart to restore, or for the caller to drop once its row is written
// (replaced), and the path's replace record is written before the path
// changes, for a stop before either.
// A rename that fails puts the path back as it was. A directory dirs holds
// is taken as standing already, as a run's earlier renames left it.
func (f *FS) placePart(id string, root *os.Root, rel string, keep bool, dirs map[string]bool) (unsynced []string, kept bool, err error) {
	part := partRel(rel)
	final := fileRel(rel)
	dir := filepath.Dir(final)
	if !dirs[dir] {
		release := f.shareTree(id)
		err := root.MkdirAll(dir, 0o700)
		release()
		if err != nil {
			return nil, false, f.mapDiskErr(pathErr(err))
		}
	}
	prev := part + partPrevExt
	if keep {
		// It may settle the path, which takes the folders' lock itself.
		if err := f.beginReplacing(id, root, rel); err != nil {
			return nil, false, f.mapDiskErr(fmt.Errorf("recording the replacement of the file: %w", err))
		}
		replaceStep("recorded")
	}
	unlock := sync.OnceFunc(f.shareTree(id))
	defer unlock()
	if !dirs[dir] {
		// Again, in case a removal took them meanwhile.
		if err := root.MkdirAll(dir, 0o700); err != nil {
			if keep {
				f.placementFailed(id, root, rel)
			}
			return nil, false, f.mapDiskErr(pathErr(err))
		}
		unsynced = f.undurable(id, dir)
	}
	kept, movedAside, err := keepAside(root, final, prev, keep)
	if err != nil {
		if keep {
			f.placementFailed(id, root, rel)
		}
		return unsynced, false, f.mapDiskErr(err)
	}
	if kept {
		replaceStep("kept")
		err = syncKept(root)
	}
	if err == nil {
		err = root.Rename(part, final)
	}
	unlock()
	if err != nil {
		if movedAside {
			f.putBack(id, root, rel)
		} else {
			if kept {
				root.Remove(prev) // the path was not changed
				f.placementFailed(id, root, rel)
			}
			if f.recorded(id, rel, kept) {
				f.leftEmpty(id, root, rel)
			}
		}
		return unsynced, false, f.mapDiskErr(pathErr(err))
	}
	if kept {
		replaceStep("placed")
	}
	root.Remove(part + partHashExt)
	root.Remove(part + partSessionExt)
	root.Remove(part + partRangesExt)
	root.Remove(part + partMarkExt)
	return unsynced, kept, nil
}

// syncKept syncs parts/ and the share's directory naming it, so the earlier bytes keepAside put there are durable
// before the path changes. A system that syncs no directory answers nil.
func syncKept(root *os.Root) error {
	if !dirSyncs {
		return nil
	}
	for _, name := range []string{partsDirName, "."} {
		d, err := root.Open(name)
		if err != nil {
			return err
		}
		err = d.Sync()
		if cerr := d.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// unplace takes back a placed part whose row was refused: the bytes the
// path held before go back when they were kept (putBack), and otherwise the
// path is left with no file and its emptied parents pruned. Kept bytes that
// are gone leave no file at all, which LostFile is told under the path's
// lock the caller holds.
func (f *FS) unplace(id string, root *os.Root, rel string, kept bool) {
	if !kept {
		root.Remove(fileRel(rel))
		unplaceSeam()
		if f.recorded(id, rel, false) {
			f.leftEmpty(id, root, rel)
		}
		f.pruneEmpty(id, root, rel)
		return
	}
	if f.putBack(id, root, rel) && f.LostFile != nil {
		f.LostFile(id, rel)
	}
}

// syncPlaced syncs, with os.File.Sync, the directory rel was renamed into
// and the parent of every directory in unsynced, and answers the first sync
// that failed. A system that syncs no directory (dirSyncs) answers nil.
func (f *FS) syncPlaced(id string, root *os.Root, rel string, unsynced []string) error {
	if !dirSyncs {
		return nil
	}
	if err := f.syncParent(root, filepath.Dir(fileRel(rel)), (*os.File).Sync); err != nil {
		return err
	}
	for _, d := range f.createdParents(unsynced) {
		if err := f.syncParent(root, d, (*os.File).Sync); err != nil {
			return err
		}
	}
	f.dirsDurable(id, rel)
	return nil
}

// maxDurableDirs bounds durableDirs over all shares.
const maxDurableDirs = 1 << 14

// undurable answers dir and the folders above it whose own entries are not
// known to be durable, outermost first: this commit's new ones, those another
// made and has not synced, or could not, and any no commit has looked at
// since the start.
func (f *FS) undurable(id, dir string) []string {
	if !dirSyncs {
		return nil
	}
	f.durableMu.Lock()
	defer f.durableMu.Unlock()
	var out []string
	for d := dir; d != "." && d != "/"; d = filepath.Dir(d) {
		if !f.durableDirs[id][d] {
			out = append(out, d)
		}
	}
	slices.Reverse(out)
	return out
}

// dirsDurable records that every folder on the way to rel is durable. The
// caller holds rel's path lock and the share's swap lock, with the file in
// its place, so none of them can have been taken since they were synced.
func (f *FS) dirsDurable(id, rel string) {
	f.durableMu.Lock()
	defer f.durableMu.Unlock()
	if f.durableDirs == nil || f.durableN > maxDurableDirs {
		f.durableDirs, f.durableN = map[string]map[string]bool{}, 0
	}
	dirs := f.durableDirs[id]
	if dirs == nil {
		dirs = map[string]bool{}
		f.durableDirs[id] = dirs
	}
	for d := filepath.Dir(fileRel(rel)); d != "." && d != "/" && !dirs[d]; d = filepath.Dir(d) {
		dirs[d] = true
		f.durableN++
	}
}

// dirsChanged forgets every folder of share id, for a change of its tree or
// a folder removed: on a volume that folds case one folder may be held under
// several spellings.
func (f *FS) dirsChanged(id string) {
	f.durableMu.Lock()
	defer f.durableMu.Unlock()
	f.durableN -= len(f.durableDirs[id])
	delete(f.durableDirs, id)
}

// shareTree holds share id's folders as they are, and answers the release.
func (f *FS) shareTree(id string) func() {
	l, done := f.treeLocks.acquire(id)
	l.RLock()
	return func() { l.RUnlock(); done() }
}

// changeTree is shareTree held exclusively, for a removal of folders.
func (f *FS) changeTree(id string) func() {
	l, done := f.treeLocks.acquire(id)
	l.Lock()
	return func() { l.Unlock(); done() }
}

// createdParents is the directories holding the entries of the directories
// in created, each once: a share root's "." for files/ itself,
// and shares/ (as sharesParent) for the share's own directory, which the
// first upload made and which is durable from the commit that first
// creates files/ in it.
func (f *FS) createdParents(created []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, d := range created {
		p := filepath.Dir(d)
		if d == filesDirName {
			if !seen[sharesParent] {
				seen[sharesParent] = true
				out = append(out, sharesParent)
			}
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// sharesParent names, among the directories createdParents answers, the
// shares/ directory outside every share's root.
const sharesParent = "\x00shares"

// syncParent syncs, with sync, one directory createdParents answered: one
// inside the share's root, or shares/ itself.
func (f *FS) syncParent(root *os.Root, dir string, sync func(*os.File) error) error {
	if f.DirSyncFault != nil {
		name := dir
		if dir == sharesParent {
			name = sharesDirName
		}
		if err := f.DirSyncFault(name); err != nil {
			return err
		}
	}
	var d *os.File
	var err error
	if dir == sharesParent {
		d, err = os.Open(filepath.Join(f.dataDir, sharesDirName))
	} else {
		d, err = root.Open(dir)
	}
	if err != nil {
		return err
	}
	err = sync(d)
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// keepAside keeps the bytes final holds at prev while a commit replaces
// them, so a refused row can put them back: a hard link, which leaves the
// path served throughout, or on a filesystem without hard links a rename,
// which leaves the path without a file until the commit's own rename. A
// path with no file needs nothing kept, and neither does a commit with no
// row to refuse it. When neither can keep the bytes the commit is refused
// rather than run without the copy that would restore them. movedAside
// reports the rename, after which only prev holds the earlier bytes.
//
// prev is cleared first, except when final is missing while prev exists:
// that is a crash between the aside rename and the commit's, and prev is
// the path's only copy, so it goes back to final before anything else.
func keepAside(root *os.Root, final, prev string, want bool) (kept, movedAside bool, err error) {
	fi, ferr := root.Lstat(final)
	if errors.Is(ferr, fs.ErrNotExist) {
		if pfi, perr := root.Lstat(prev); perr == nil && pfi.Mode().IsRegular() {
			if err := root.Rename(prev, final); err != nil {
				return false, false, err
			}
			fi, ferr = pfi, nil
		}
	}
	root.Remove(prev)
	switch {
	case errors.Is(ferr, fs.ErrNotExist) || !want:
		return false, false, nil
	case ferr != nil:
		return false, false, ferr
	case !fi.Mode().IsRegular():
		return false, false, nil // the rename refuses what stands there
	}
	if linkFile(root, final, prev) == nil {
		return true, false, nil
	}
	if err := root.Rename(final, prev); err != nil {
		return false, false, fmt.Errorf("keeping the previous version of the file: %w", pathErr(err))
	}
	return true, true, nil
}

// pathErr maps the errors a relpath can provoke against what is already on
// disk (a file where a directory is needed, a directory where a file is)
// and against the filesystem's own name rules (its length limit, a name it
// cannot store) to ErrBadPath, and passes everything else through.
func pathErr(err error) error {
	if errors.Is(err, syscall.ENAMETOOLONG) {
		return fmt.Errorf("%w: name too long for the server's filesystem", ErrBadPath)
	}
	if errors.Is(err, syscall.EILSEQ) {
		return fmt.Errorf("%w: a name the server's filesystem cannot store", ErrBadPath)
	}
	if errors.Is(err, syscall.EISDIR) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST) {
		// The system's own error names where the server keeps its files,
		// which is no caller's to read.
		return fmt.Errorf("%w: a file or a folder of that name is in the way", ErrBadPath)
	}
	return err
}

// Open opens a stored file for serving. A Stat settles the type, the open is
// non-blocking, and the opened handle must be a regular file and the file
// that was stat'ed, so a FIFO swapped in between opens at once and is
// refused rather than holding the request until somebody writes to it.
// Anything that is not a regular file, and any path that leaves the share,
// answers ErrNotFound.
func (f *FS) Open(id, rel string) (*os.File, os.FileInfo, error) {
	if !shareid.ValidRelPath(rel) {
		return nil, nil, ErrNotFound
	}
	root, err := f.root(id)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	final := fileRel(rel)
	fi, err := root.Stat(final)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, nil, ErrNotFound
	}
	if afterTypeCheck != nil {
		afterTypeCheck()
	}
	fh, err := root.OpenFile(final, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, ErrNotFound
	}
	if ofi, err := fh.Stat(); err != nil || !ofi.Mode().IsRegular() || !os.SameFile(fi, ofi) {
		fh.Close()
		return nil, nil, ErrNotFound
	}
	return fh, fi, nil
}

// afterTypeCheck, when set, runs between Open's type check and its open: the
// window a test swaps a file in.
var afterTypeCheck func()

// readSidecar reads a served sidecar (a gallery tile, the poster and the
// slug it was taken from) the way Open reads a stored file: non-blocking,
// and only when the opened handle is a regular file, so a FIFO where one
// was answers fs.ErrNotExist at once. At most SidecarMaxBytes are read, the
// most any sidecar holds.
func readSidecar(root *os.Root, name string) ([]byte, error) {
	fh, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	if fi, err := fh.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, fs.ErrNotExist
	}
	return io.ReadAll(io.LimitReader(fh, SidecarMaxBytes))
}

// Stat answers a stored file's info without opening it: a regular file
// only, through the share's root, ErrNotFound for anything else.
func (f *FS) Stat(id, rel string) (os.FileInfo, error) {
	if !shareid.ValidRelPath(rel) {
		return nil, ErrNotFound
	}
	root, err := f.root(id)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	fi, err := root.Stat(fileRel(rel))
	if err != nil || !fi.Mode().IsRegular() {
		return nil, ErrNotFound
	}
	return fi, nil
}

// unplaceSeam runs between a refused file's removal and its folders'. The
// tests' seam.
var unplaceSeam = func() {}

// pruneSeam runs in a removal between the file and its emptied folders. The
// tests' seam.
var pruneSeam = func() {}

// pruneEmptyParents removes emptied directories above rel up to, never
// including, files/. The caller keeps commits out: it holds the swap lock
// exclusively, or changeTree.
func (f *FS) pruneEmptyParents(id string, r *os.Root, rel string) {
	for d := filepath.Dir(fileRel(rel)); d != filesDirName && d != "." && d != "/"; d = filepath.Dir(d) {
		// Remove takes a file too, which may stand where the folder was.
		if fi, err := r.Lstat(d); err != nil || !fi.IsDir() || r.Remove(d) != nil {
			return
		}
		f.dirsChanged(id)
	}
}

// removeFinal removes what stands at rel under files/: its file, or an empty
// folder by its name, which the share's durable folders then lack. The
// caller holds changeTree or the swap lock exclusively.
func (f *FS) removeFinal(id string, root *os.Root, rel string) error {
	if fi, err := root.Lstat(fileRel(rel)); err == nil && fi.IsDir() {
		f.dirsChanged(id)
	}
	return root.Remove(fileRel(rel))
}

// pruneEmpty is pruneEmptyParents for a caller that holds neither.
func (f *FS) pruneEmpty(id string, r *os.Root, rel string) {
	defer f.changeTree(id)()
	f.pruneEmptyParents(id, r, rel)
}

// RemoveFileIf unlinks rel's stored file and any staged part for it, pruning
// emptied parents. Absent is fine: rows are the truth, and the caller has
// already removed the row. It is for a caller deciding from a snapshot: cond,
// when set, runs under the path's lock and lockWritten's, none of which it may take, and the removal goes ahead only if it
// still answers true. A commit writes its row under the same lock, so cond
// sees either no commit of rel or the whole of one. It answers whether the
// removal ran.
func (f *FS) RemoveFileIf(id, rel string, cond func() bool) (bool, error) {
	return f.RemoveFileIfThen(id, rel, cond, nil)
}

// RemoveFileIfThen is RemoveFileIf running then, when set, once the file
// and part are gone, still under the same hold of the path's lock: what
// names the file (its row) goes after the file and before any other write
// of the path. An error then returns is answered with the removal done.
func (f *FS) RemoveFileIfThen(id, rel string, cond func() bool, then func() error) (bool, error) {
	if !shareid.ValidRelPath(rel) {
		return false, ErrBadPath
	}
	defer f.lockPath(id, rel)()
	// Held across cond and the removal: no move puts another file at the
	// path between them, and no visitor's read opens, under the row it read
	// before, what is stored there next.
	defer f.lockWritten(id, rel)()
	if cond != nil && !cond() {
		return false, nil
	}
	root, err := f.root(id)
	if errors.Is(err, ErrNotFound) {
		if then != nil {
			if err := then(); err != nil {
				return true, err
			}
		}
		return true, nil
	}
	if err != nil {
		return false, err
	}
	defer root.Close()
	unlock := sync.OnceFunc(f.changeTree(id))
	defer unlock()
	if err := f.removeFinal(id, root, rel); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	removePart(root, partRel(rel))
	root.Remove(partRel(rel) + partPrevExt)
	f.endReplacing(id, rel)
	f.forgetUnsettled(id, root, rel)
	pruneSeam()
	f.pruneEmptyParents(id, root, rel)
	unlock()
	if then != nil {
		if err := then(); err != nil {
			return true, err
		}
	}
	return true, nil
}

// RenameLocked moves a stored file or a whole subtree from one relpath to
// another, creating the target's parents and pruning the source's. The
// caller has already moved the rows and refused a taken target. It is for
// WithSwap's fn, which already holds the share lock shared: it takes no lock.
func (f *FS) RenameLocked(id, from, to string) error {
	if !shareid.ValidRelPath(from) || !shareid.ValidRelPath(to) {
		return ErrBadPath
	}
	root, err := f.root(id)
	if err != nil {
		return err
	}
	defer root.Close()
	// Before the look at the file: an unsettled path may hold none while its
	// kept copy waits under this name.
	if f.unsettledUnder(id, from) {
		return fmt.Errorf("moving %s: %w", from, errUnsettled)
	}
	if _, err := root.Stat(fileRel(from)); err != nil {
		return ErrNotFound
	}
	dir := filepath.Dir(fileRel(to))
	f.dirsChanged(id)
	if err := root.MkdirAll(dir, 0o700); err != nil {
		return pathErr(err)
	}
	if err := root.Rename(fileRel(from), fileRel(to)); err != nil {
		return pathErr(err)
	}
	if dirSyncs {
		// The rows have moved already, so a sync that fails refuses nothing.
		dirs := map[string]bool{dir: true, filepath.Dir(fileRel(from)): true}
		for _, d := range f.createdParents(f.undurable(id, dir)) {
			dirs[d] = d != sharesParent
		}
		for d, inside := range dirs {
			if inside {
				_ = f.syncDir(root, d)
			}
		}
	}
	f.pruneEmptyParents(id, root, from)
	return nil
}

// RemoveShare removes the share's directory, everything staged in it, its
// open publishes included, its reservation and its noted owner. It holds the share exclusively, so no commit can recreate the
// directory underneath it. The caller has already removed the rows, so the
// hold and the publishes go whether or not the directory did: nothing is left to upload
// into it, and a hold nobody can consume would pin disk from other shares
// until the idle sweep took it.
func (f *FS) RemoveShare(id string) error {
	dir, err := f.ShareDir(id)
	if err != nil {
		return err
	}
	release := f.lockShare(id)
	defer release()
	err = os.RemoveAll(dir)
	f.ReleaseReservation(id)
	f.forgetShareStages(id)
	f.dirsChanged(id)
	f.releaseShareCharges(id)
	f.forgetSidecars(id)
	f.forgetOwner(id)
	return err
}
