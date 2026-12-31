package sharefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"hyperdrop/server/internal/shareid"
)

// WithSwap runs a publish's commit in two steps: holding the locks of
// paths exclusively (each folded on a volume that folds case, taken once
// per key, in sorted order, so two commits never deadlock), then the share
// lock shared, it runs prepare; then, prepare having answered nil, it takes
// the share's swap lock exclusively and runs swap. The locks are released
// in reverse after swap, or after prepare when it fails. Under the path
// locks no upload, chunk, finish or removal of those paths runs; under the
// share lock RemoveShare waits; under the swap lock no visitor's read
// straddles swap's renames. prepare holds the reads and syncs that take
// time (StagedFiles, the journal), so visitors wait only for swap: the
// transaction, the renames (SwapIn) and RetireStageLocked. The swap lock
// is apart from the share lock, so readers never queue behind an
// unrelated upload's long hashing. A nil prepare is no step. Neither step
// may call anything that takes one of these locks again.
func (f *FS) WithSwap(id string, paths []string, prepare, swap func() error) error {
	if !shareid.ValidID(id) {
		return ErrNotFound
	}
	keys := make([]string, 0, len(paths))
	for _, rel := range paths {
		if !shareid.ValidRelPath(rel) {
			return ErrBadPath
		}
		keys = append(keys, f.pathKey(rel))
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	for _, k := range keys {
		l, done := f.pathLocks.acquire(id + "\x00" + k)
		l.mu.Lock()
		defer func() { l.mu.Unlock(); done() }()
	}
	release := f.rlockShare(id)
	defer release()
	if prepare != nil {
		if err := prepare(); err != nil {
			return err
		}
	}
	l, done := f.swapLocks.acquire(id)
	l.Lock()
	defer func() { l.Unlock(); done() }()
	return swap()
}

// lockWritten holds, for a write that changes the files at rels apart from
// their rows, what keeps the two together for everyone else, and answers its
// release: the share's swap lock shared, so no move carries the bytes away or
// puts others in their place, and each path's read lock exclusively, so no
// visitor's read of it (ReadPath) pairs a row with the other side's bytes.
// Reads of the share's other files go on. The caller holds the paths' locks,
// and the share lock if it takes it: WithSwap's order, read locks last.
func (f *FS) lockWritten(id string, rels ...string) func() {
	l, done := f.swapLocks.acquire(id)
	l.RLock()
	keys := make([]string, len(rels))
	for i, rel := range rels {
		keys[i] = f.pathKey(rel)
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	release := make([]func(), len(keys))
	for i, k := range keys {
		r, rdone := f.readLocks.acquire(id + "\x00" + k)
		r.Lock()
		release[i] = func() { r.Unlock(); rdone() }
	}
	return func() {
		for _, fn := range release {
			fn()
		}
		l.RUnlock()
		done()
	}
}

// lockReplaced is lockWritten for a commit that renames bytes to rels and
// writes their rows after. A path whose committed file is missing from the
// disk is marked unsettled until the commit decides it.
func (f *FS) lockReplaced(id string, root *os.Root, rels ...string) func() {
	unlock := f.lockWritten(id, rels...)
	var missing []string
	for _, rel := range rels {
		if f.emptyPath(root, rel) && f.committedMissing(id, rel) {
			f.setUnsettled(id, rel)
			missing = append(missing, rel)
		}
	}
	return func() {
		for _, rel := range missing {
			f.leftEmpty(id, root, rel) // not reached, or refused
		}
		unlock()
	}
}

// emptyPath reports whether rel holds neither a file nor a kept copy, which
// is the file when a crash left it alone (keepAside).
func (f *FS) emptyPath(root *os.Root, rel string) bool {
	_, err := root.Lstat(fileRel(rel))
	_, perr := root.Lstat(partRel(rel) + partPrevExt)
	return errors.Is(err, fs.ErrNotExist) && errors.Is(perr, fs.ErrNotExist)
}

// committedMissing reports whether a committed row names rel, whose file the
// caller found missing; so does a lookup that fails, which may hide one.
func (f *FS) committedMissing(id, rel string) bool {
	if f.committedSHA == nil {
		return false
	}
	sha, err := f.committedSHA(id, rel)
	return err != nil || sha != ""
}

// ReadPath is ReadSwapped for a visitor's read of the row at rel and the open
// of its bytes: it waits for an upload or a removal of that file too, and for
// none of another's.
func (f *FS) ReadPath(id, rel string, fn func() error) error {
	if !shareid.ValidRelPath(rel) {
		return ErrBadPath
	}
	return f.ReadSwapped(id, func() error {
		l, done := f.readLocks.acquire(id + "\x00" + f.pathKey(rel))
		l.RLock()
		defer func() { l.RUnlock(); done() }()
		return fn()
	})
}

// ReadSwapped runs fn holding the share's swap lock shared, so what it reads
// comes from one side of a publish or a move. fn must not transfer the bytes (an open
// descriptor keeps the version it opened) and must not take the swap lock
// again.
func (f *FS) ReadSwapped(id string, fn func() error) error {
	if !shareid.ValidID(id) {
		return ErrNotFound
	}
	l, done := f.swapLocks.acquire(id)
	l.RLock()
	defer func() { l.RUnlock(); done() }()
	return fn()
}

// SwapIn moves a committed publish's bytes into place: each removed
// path's stored file goes (its emptied folders pruned), then each staged
// part is renamed over its row's files/<relpath>, parents created and
// bytes no row names cleared from its way (clearWay). Removals
// go first so a path can turn from a file into a folder or back in one
// publish. The rows are already written, so a failure does not stop the
// rest; every failure is returned. It takes no lock: it runs in
// WithSwap's swap step, whose paths name every From, To and removed path. Running it again is safe: a
// part already renamed into place and a file already removed are done, and
// their folders are synced again. A folder that cannot be synced is a
// failure too: until it is, a power cut could take back what the rows name.
// Gallery tiles are the caller's (RemoveThumb).
func (f *FS) SwapIn(id, pid string, renames []Rename, removes []string) error {
	if !shareid.ValidPublishID(pid) {
		return ErrNoStage
	}
	for _, rn := range renames {
		if !shareid.ValidRelPath(rn.From) || !shareid.ValidRelPath(rn.To) {
			return ErrBadPath
		}
	}
	for _, rel := range removes {
		if !shareid.ValidRelPath(rel) {
			return ErrBadPath
		}
	}
	// The rows name the new bytes already, so until each is in place what
	// its path holds is not the row's.
	for _, rn := range renames {
		f.setUnsettled(id, rn.To)
	}
	root, err := f.root(id)
	if err != nil {
		return err
	}
	defer root.Close()
	f.dirsChanged(id)
	var errs []error
	dirs := map[string]bool{}
	placed := func(final string) {
		dirs[filepath.Dir(final)] = true
		for _, d := range f.createdParents(f.undurable(id, filepath.Dir(final))) {
			if d != sharesParent {
				dirs[d] = true
			}
		}
	}
	for _, rel := range removes {
		if err := root.Remove(fileRel(rel)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("removing %s: %w", rel, err))
			continue
		}
		f.forgetUnsettled(id, root, rel)
		dirs[filepath.Dir(fileRel(rel))] = true
		dirs[filesDirName] = true
		f.pruneEmptyParents(id, root, rel)
	}
	for _, rn := range renames {
		part, final := stagedPartRel(pid, rn.From), fileRel(rn.To)
		if _, err := root.Lstat(part); errors.Is(err, fs.ErrNotExist) {
			if fi, err := root.Lstat(final); err == nil && fi.Mode().IsRegular() {
				// Put in place by an earlier run, unless a replacement of
				// the path is recorded, whose bytes these may be.
				if _, err := os.Lstat(f.replacingPath(id, rn.To)); errors.Is(err, fs.ErrNotExist) {
					f.clearUnsettled(id, rn.To)
				}
				// The run that renamed it may have stopped before its sync.
				placed(final)
				continue
			}
			errs = append(errs, fmt.Errorf("%w: %s is neither staged nor stored", ErrNotFound, rn.From))
			continue
		}
		if err := clearWay(root, rn.To); err != nil {
			errs = append(errs, fmt.Errorf("clearing the way to %s: %w", rn.To, err))
			continue
		}
		if err := root.MkdirAll(filepath.Dir(final), 0o700); err != nil {
			errs = append(errs, f.mapDiskErr(pathErr(err)))
			continue
		}
		if err := root.Rename(part, final); err != nil {
			errs = append(errs, f.mapDiskErr(pathErr(err)))
			continue
		}
		f.forgetUnsettled(id, root, rn.To)
		placed(final)
	}
	for d := range dirs {
		if err := f.syncDir(root, d); err != nil {
			errs = append(errs, f.mapDiskErr(err))
		}
	}
	if err := f.syncDir(root, stageRel(pid)); err != nil {
		errs = append(errs, f.mapDiskErr(err))
	}
	return errors.Join(errs...)
}

// syncWays syncs every folder on the way to the stored files at rels, the
// share's root included. A folder that is gone needs none.
func (f *FS) syncWays(id string, rels []string) error {
	if len(rels) == 0 {
		return nil
	}
	root, err := f.root(id)
	if err != nil {
		return err
	}
	defer root.Close()
	dirs := map[string]bool{".": true}
	for _, rel := range rels {
		if !shareid.ValidRelPath(rel) {
			return ErrBadPath
		}
		for d := filepath.Dir(fileRel(rel)); d != "." && d != "/"; d = filepath.Dir(d) {
			dirs[d] = true
		}
	}
	var errs []error
	for d := range dirs {
		if err := f.syncDir(root, d); err != nil {
			errs = append(errs, f.mapDiskErr(err))
		}
	}
	return errors.Join(errs...)
}

// clearWay removes, inside the share root, what stands in the way of a
// file renamed to files/<rel> and that no row names: a non-directory at
// one of rel's ancestors, and a directory at rel itself. The rows of a
// committed publish hold a stored file at rel, so they hold none at any
// ancestor and none beneath it; such bytes are left by a removal whose
// rows went and whose bytes stayed.
func clearWay(root *os.Root, rel string) error {
	segs := strings.Split(rel, "/")
	for i := 1; i < len(segs); i++ {
		anc := fileRel(strings.Join(segs[:i], "/"))
		fi, err := root.Lstat(anc)
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			if err := root.Remove(anc); err != nil {
				return err
			}
			break
		}
	}
	if fi, err := root.Lstat(fileRel(rel)); err == nil && fi.IsDir() {
		return root.RemoveAll(fileRel(rel))
	}
	return nil
}
