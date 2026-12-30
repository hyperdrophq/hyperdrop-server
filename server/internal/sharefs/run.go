package sharefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"

	"hyperdrop/server/internal/shareid"
)

// RunEntry is one path of a run CommitRun commits: the part WriteUnsynced
// staged whole for Rel, the size its writer promised (Expect; negative
// skips the check, as Commit's expect does), and what WriteUnsynced
// answered for it (Written). The run commits that part and no other: a
// part staged over it since, by another upload of the path, is refused
// (ErrPartChanged) and left as that upload wrote it. The zero Written has
// the part, whatever it is, read as Commit reads it.
type RunEntry struct {
	Rel     string
	Expect  int64
	Written Written
}

// RunHooks is what CommitRun asks of its caller, each under the run's
// locks.
type RunHooks struct {
	// Committed answers, before any rename, which entries' paths hold a
	// committed file now. Such an entry commits in a run of its own, as
	// Commit commits a part replacing a file, so its bytes never stand
	// under that file's row beside other entries' renames. Nil answers none.
	Committed func(entries []RunEntry) ([]bool, error)
	// Record writes the rows of entries, whose bytes cs describe, in order:
	// it answers how many it wrote, always the first that many, and when
	// that is fewer than all, the refusal of the next.
	Record func(entries []RunEntry, cs []Committed) (int, error)
	// Drop is told each entry that did not commit and whose bytes the run
	// took back (its own part removed, or its file taken out of files/),
	// with own the error that stopped the run at that entry (nil for an
	// entry after it): a pending row its caller declared for it is the
	// caller's to remove. Nil drops nothing.
	Drop func(e RunEntry, own error)
}

// CommitRun commits a run of staged parts into share id as Commit commits
// each, with the syncs of the whole run done together and before any row.
// Under the locks of every path of the run (each folded on a volume that
// folds case, taken once per key in sorted order, as WithSwap takes them)
// and the share's lock shared, it asks which paths hold a committed file
// (hooks.Committed) and commits the run in segments, in order: an entry
// whose path holds a committed file alone, the entries between such
// entries together. A segment checks each part as Commit does (size, hash,
// type) and that it is still the part WriteUnsynced wrote, syncs every part,
// runSyncWorkers at a time, renames each into files/ with its parents
// created and the bytes the path held kept aside, syncs every directory a
// rename landed in and the parent of every directory it created, then, on a
// system whose plain sync leaves the bytes in the drive's cache, flushes the
// drive once (flushesDrive). Only then does hooks.Record write its rows. A
// committed row therefore never names bytes that are not on disk; until the
// rows are written, the bytes are in parts/ or at paths whose rows are
// pending, which nothing serves.
//
// The run stops at the first entry a step refuses (a path named twice, a
// part missing, of the wrong size or not the one written, a sync or rename
// that fails): the entries before it keep their rows. A directory sync or
// the drive's flush that fails writes no row of its segment and answers
// ErrNotDurable: each of its files stays at its path under its pending row
// (where the path held a file, that file is put back), and nothing of
// theirs is dropped. Otherwise every entry that did not commit is taken
// back while the locks are held, and told to hooks.Drop: a row Record
// refused takes its bytes back out and the bytes its path held back in, as
// Commit's refused row does, and an entry not renamed loses its part when
// it is still the one WriteUnsynced wrote. CommitRun answers the Committed
// of the entries recorded, in order, and the error of the first entry that
// did not commit, nil when every one did.
func (f *FS) CommitRun(id string, entries []RunEntry, hooks RunHooks) ([]Committed, error) {
	if !shareid.ValidID(id) {
		return nil, ErrNotFound
	}
	drop := func(e RunEntry, own error) {
		if hooks.Drop != nil {
			hooks.Drop(e, own)
		}
	}
	valid := len(entries)
	var stop error
	keys := make([]string, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	for i, e := range entries {
		key := f.pathKey(e.Rel)
		switch {
		case !shareid.ValidNewRelPath(e.Rel):
			stop = ErrBadPath
		case seen[key]:
			stop = fmt.Errorf("%w: a run names %q twice", ErrBadRequest, e.Rel)
		}
		if stop != nil {
			valid = i
			break
		}
		seen[key] = true
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, k := range keys {
		l, done := f.pathLocks.acquire(id + "\x00" + k)
		l.mu.Lock()
		defer func() { l.mu.Unlock(); done() }()
	}
	release := f.rlockShare(id)
	defer release()
	root, err := f.root(id)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// takeBack is the cleanup of the entries from i on, none of them
	// renamed: each loses its own part, and own is the error of entry i.
	takeBack := func(i int, own error) {
		for k := i; k < len(entries); k++ {
			if k < valid {
				removeOwnPart(root, entries[k])
			}
			if k == i {
				drop(entries[k], own)
			} else {
				drop(entries[k], nil)
			}
		}
	}

	held := make([]bool, valid)
	if hooks.Committed != nil && valid > 0 {
		h, err := hooks.Committed(entries[:valid])
		if err != nil {
			takeBack(0, err)
			return nil, err
		}
		copy(held, h)
	}
	var out []Committed
	for i := 0; i < valid; {
		j := i + 1
		for !held[i] && j < valid && !held[j] {
			j++
		}
		cs, err := f.commitSegment(id, root, entries[i:j], hooks, drop)
		out = append(out, cs...)
		if err != nil {
			// commitSegment settled its own entries; the ones after it
			// were never touched.
			takeBack(j, nil)
			return out, err
		}
		i = j
	}
	if valid < len(entries) {
		takeBack(valid, stop)
		return out, stop
	}
	return out, nil
}

// commitSegment is one segment of CommitRun, its locks held: it commits
// seg as CommitRun describes and takes back, and tells drop, each of its
// entries that did not commit, except the files a failed sync leaves at
// their paths. It answers the Committed of the entries recorded and the
// error of the first that was not.
func (f *FS) commitSegment(id string, root *os.Root, seg []RunEntry, hooks RunHooks, drop func(RunEntry, error)) ([]Committed, error) {
	k := len(seg) // the entries before k go on
	var stop error
	cut := func(i int, err error) {
		if i < k {
			k, stop = i, err
		}
	}
	cs := make([]Committed, 0, len(seg))
	for i, e := range seg {
		// A ranged part is CommitRanged's alone (CommitChecked).
		if hasRangesSidecar(root, partRel(e.Rel)) {
			cut(i, ErrNotFound)
			break
		}
		c, err := runPart(root, e)
		if err != nil {
			cut(i, err)
			break
		}
		cs = append(cs, c)
	}
	if i, err := syncEach(k, func(i int) error {
		runStep("sync part", seg[i].Rel)
		return syncWrittenAt(root, partRel(seg[i].Rel))
	}); err != nil {
		cut(i, f.mapDiskErr(err))
	}

	rels := make([]string, k)
	for i := range rels {
		rels[i] = seg[i].Rel
	}
	defer f.lockReplaced(id, root, rels...)()
	kept := make([]bool, 0, k)
	var dirs, unsynced []string
	inDirs := map[string]bool{}
	for i := 0; i < k; i++ {
		runStep("place", seg[i].Rel)
		made, kp, err := f.placePart(id, root, seg[i].Rel, true, inDirs)
		if err != nil {
			cut(i, err)
			break
		}
		unsynced = append(unsynced, made...)
		kept = append(kept, kp)
		if d := filepath.Dir(fileRel(seg[i].Rel)); !inDirs[d] {
			inDirs[d] = true
			dirs = append(dirs, d)
		}
	}
	for _, d := range f.createdParents(unsynced) {
		if !inDirs[d] {
			inDirs[d] = true
			dirs = append(dirs, d)
		}
	}
	cs = cs[:k]
	notTaken := func(from int) {
		for i := from; i < len(seg); i++ {
			removeOwnPart(root, seg[i])
			if i == from {
				drop(seg[i], stop)
			} else {
				drop(seg[i], nil)
			}
		}
	}
	durable := error(nil)
	if dirSyncs && k > 0 {
		if _, err := syncEach(len(dirs), func(i int) error {
			runStep("sync dir", dirs[i])
			return f.syncParent(root, dirs[i], syncWritten)
		}); err != nil {
			durable = err
		}
	}
	if durable == nil && flushesDrive && k > 0 {
		runStep("flush", "")
		durable = flushAt(root, fileRel(seg[k-1].Rel))
	}
	if durable == nil && dirSyncs {
		for i := range k {
			f.dirsDurable(id, seg[i].Rel)
		}
	}
	if durable != nil {
		// No row: each file stays at its path under its pending row, and
		// a path that held a file serves that file again, which its row
		// still describes.
		for i := 0; i < k; i++ {
			if kept[i] {
				f.unplace(id, root, seg[i].Rel, true)
			}
		}
		notTaken(k)
		return nil, fmt.Errorf("%w: %w", ErrNotDurable, durable)
	}

	n := 0
	var refused error
	if k > 0 {
		n, refused = hooks.Record(seg[:k], cs)
		n = max(0, min(n, k))
	}
	for i := 0; i < k; i++ {
		switch {
		case i < n:
			if f.recorded(id, seg[i].Rel, kept[i]) {
				f.replaced(id, root, seg[i].Rel)
			}
		default:
			f.unplace(id, root, seg[i].Rel, kept[i])
			if i == n {
				drop(seg[i], refused)
			} else {
				drop(seg[i], nil)
			}
		}
	}
	if n < k {
		if refused == nil {
			refused = fmt.Errorf("%w: the run's rows were not written", ErrBadRequest)
		}
		notTaken(k)
		return cs[:n], refused
	}
	notTaken(k)
	return cs, stop
}

// runPart is checkPart for a run's entry. A part WriteUnsynced or
// WriteOwned staged that it still owns is taken as described, with no read
// of it; a part it does not own is another upload's and refused with
// ErrPartChanged. An entry with no description has its part read as
// checkPart reads it.
func runPart(root *os.Root, e RunEntry) (Committed, error) {
	w := e.Written
	if w.token == "" {
		return checkPart(root, e.Rel, e.Expect)
	}
	part := partRel(e.Rel)
	if !w.owns(root, part) {
		return Committed{}, ErrPartChanged
	}
	fi, err := root.Stat(part)
	if errors.Is(err, fs.ErrNotExist) || err == nil && fi.Size() != w.Size {
		return Committed{}, ErrPartChanged
	}
	if err != nil {
		return Committed{}, err
	}
	if e.Expect >= 0 && w.Size != e.Expect {
		return Committed{}, fmt.Errorf("%w: staged %d bytes, expected %d", ErrBadRequest, w.Size, e.Expect)
	}
	return Committed{Size: w.Size, SHA256: w.SHA256, Mime: w.Mime}, nil
}

// removeOwnPart removes e's staged part and its sidecars when e's write
// still owns it, and leaves any other: a part another upload staged over
// it, and whatever stands at the path of an entry with no token (a write
// that failed has removed its own part already).
func removeOwnPart(root *os.Root, e RunEntry) {
	part := partRel(e.Rel)
	if !e.Written.owns(root, part) {
		return
	}
	removePart(root, part)
}

// DiscardWritten removes the part a WriteOwned or WriteUnsynced write
// staged for rel, as Discard does, while that write still owns it: w must
// carry its write's token, so the zero Written of a write that failed
// removes nothing.
func (f *FS) DiscardWritten(id, rel string, w Written) {
	if !shareid.ValidRelPath(rel) {
		return
	}
	unlock := f.lockPath(id, rel)
	defer unlock()
	root, err := f.root(id)
	if err != nil {
		return
	}
	defer root.Close()
	removeOwnPart(root, RunEntry{Rel: rel, Written: w})
}

// CommitWritten is CommitChecked for the part w's write staged, which it
// commits only while that write owns it: a part another upload staged over
// it since answers ErrPartChanged, untouched, and is not this commit's. A
// path the filesystem refuses (ErrBadPath) takes that part with it while
// the path's lock is held, and refused (when set) runs under the same lock,
// for the caller to remove a row of its own.
func (f *FS) CommitWritten(id, rel string, w Written, check func() error, record Record, refused func()) (Committed, error) {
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
	c, err := runPart(root, RunEntry{Rel: rel, Expect: w.Size, Written: w})
	if err != nil {
		return Committed{}, err
	}
	c, err = f.commitAs(id, root, rel, c, check, record)
	if errors.Is(err, ErrBadPath) {
		removeOwnPart(root, RunEntry{Rel: rel, Written: w})
		if refused != nil {
			refused()
		}
	}
	return c, err
}

// onRunStep, when set, is told each step of a run as CommitRun takes it, by
// name and the relpath or directory it is about; steps that run at once
// report from several goroutines. A test watches the order through it.
var onRunStep func(step, name string)

func runStep(step, name string) {
	if onRunStep != nil {
		onRunStep(step, name)
	}
}

// syncWrittenAt syncs the file at rel inside r with syncWritten.
func syncWrittenAt(r *os.Root, rel string) error { return syncAt(r, rel, syncWritten) }

// flushAt is the run's one full sync, of the file at rel inside r: the
// drive's cache flushed (flushesDrive).
func flushAt(r *os.Root, rel string) error { return syncAt(r, rel, (*os.File).Sync) }

// syncAt runs do, a sync, on the file at rel inside r. It opens the file for
// writing, which a sync needs on Windows.
func syncAt(r *os.Root, rel string, do func(*os.File) error) error {
	fh, err := r.OpenFile(rel, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	err = do(fh)
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	return err
}

// syncEach runs do for every index below n, runSyncWorkers at a time, and
// answers the lowest index whose do failed with its error, or n and nil.
func syncEach(n int, do func(i int) error) (int, error) {
	if n == 0 {
		return 0, nil
	}
	errs := make([]error, n)
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(runSyncWorkers, n) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= n {
					return
				}
				errs[i] = do(i)
			}
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			return i, err
		}
	}
	return n, nil
}
