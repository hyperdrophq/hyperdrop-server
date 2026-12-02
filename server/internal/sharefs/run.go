package sharefs

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"

	"hyperdrop/server/internal/shareid"
)

// RunEntry is one path of a run CommitRun commits: the part Write or
// WriteUnsynced staged whole for Rel, and the size its writer promised
// (Expect; negative skips the check, as Commit's expect does). Written is
// what WriteUnsynced answered for it, its hash and type taken as they are
// while the part is still that file; the zero value has the part read as
// Commit reads it.
type RunEntry struct {
	Rel     string
	Expect  int64
	Written Written
}

// RunRecord writes the rows of a run whose bytes are in place, one per
// entry of cs, in order, as Record writes one. It answers how many it wrote,
// always the first that many of cs, and when that is fewer than all, the
// refusal of the next.
type RunRecord func(cs []Committed) (int, error)

// CommitRun commits a run of staged parts into share id as Commit commits
// each, with the syncs of the whole run done together and before any row:
// under the locks of every path of the run (each folded on a volume that
// folds case, taken once per key in sorted order, as WithSwap takes them)
// and the share's lock shared, it checks each part as Commit does (size,
// hash, type), syncs every part, runSyncWorkers at a time, renames each into
// files/ with its parents created and the bytes the path held kept aside,
// syncs every directory a rename landed in and the parent of every
// directory it created, then, on a system whose plain sync leaves the bytes
// in the drive's cache, flushes the drive once (flushesDrive). Only then
// does record write the rows. A committed row therefore never names bytes
// that are not on disk; until record has written, the run's bytes are in
// parts/ or at paths whose rows are pending, which nothing serves.
//
// The run stops at the first entry a step refuses (a path named twice, a
// part missing or of the wrong size, a sync or rename that fails): the
// entries before it go on to their rows, and the entries from it on are
// left as they were, a part not yet renamed still staged for the caller to
// discard. A row record refuses takes its bytes back out, and the bytes
// its path held back in, as Commit's refused row does, and so do the rows
// after it, which record never wrote. CommitRun answers the Committed of the
// entries recorded, in order, and the error of the first entry that did
// not commit, nil when every one did.
func (f *FS) CommitRun(id string, entries []RunEntry, record RunRecord) ([]Committed, error) {
	if !shareid.ValidID(id) {
		return nil, ErrNotFound
	}
	var stop error
	cut := func(i int, err error) {
		entries, stop = entries[:i], err
	}
	keys := make([]string, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	for i, e := range entries {
		key := f.pathKey(e.Rel)
		switch {
		case !shareid.ValidNewRelPath(e.Rel):
			cut(i, ErrBadPath)
		case seen[key]:
			cut(i, fmt.Errorf("%w: a run names %q twice", ErrBadRequest, e.Rel))
		}
		if stop != nil {
			break
		}
		seen[key] = true
		keys = append(keys, key)
	}
	if len(entries) == 0 {
		return nil, stop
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

	cs := make([]Committed, 0, len(entries))
	for i, e := range entries {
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
	if i, err := syncEach(len(entries), func(i int) error {
		runStep("sync part", entries[i].Rel)
		return syncWrittenAt(root, partRel(entries[i].Rel))
	}); err != nil {
		cut(i, f.mapDiskErr(err))
	}

	kept := make([]bool, 0, len(entries))
	var dirs, created []string
	inDirs := map[string]bool{}
	for i, e := range entries {
		runStep("place", e.Rel)
		made, k, err := f.placePart(root, e.Rel, true, inDirs)
		created = append(created, made...)
		if err != nil {
			cut(i, err)
			break
		}
		kept = append(kept, k)
		if d := filepath.Dir(fileRel(e.Rel)); !inDirs[d] {
			inDirs[d] = true
			dirs = append(dirs, d)
		}
	}
	for _, d := range f.createdParents(created) {
		if !inDirs[d] {
			inDirs[d] = true
			dirs = append(dirs, d)
		}
	}
	cs = cs[:len(entries)]
	// A directory sync that fails leaves whole files either way, as
	// syncDir's does, so it is not an error.
	syncEach(len(dirs), func(i int) error {
		runStep("sync dir", dirs[i])
		f.syncParent(root, dirs[i], syncWritten)
		return nil
	})
	if flushesDrive && len(entries) > 0 {
		runStep("flush", "")
		if err := flushAt(root, fileRel(entries[len(entries)-1].Rel)); err != nil {
			for i, e := range entries {
				unplacePart(root, e.Rel, kept[i])
			}
			return nil, f.mapDiskErr(err)
		}
	}

	n := 0
	var refused error
	if len(entries) > 0 {
		n, refused = record(cs)
		n = max(0, min(n, len(entries)))
	}
	for i, e := range entries {
		if i < n {
			if kept[i] {
				root.Remove(partRel(e.Rel) + partPrevExt)
			}
			continue
		}
		unplacePart(root, e.Rel, kept[i])
	}
	if n < len(entries) {
		if refused == nil {
			refused = fmt.Errorf("%w: the run's rows were not written", ErrBadRequest)
		}
		return cs[:n], refused
	}
	return cs, stop
}

// runPart is checkPart for a run's entry: a part WriteUnsynced described
// that is still the same file of the same size is taken as described, with
// no read of it; any other is read as checkPart reads it.
func runPart(root *os.Root, e RunEntry) (Committed, error) {
	w := e.Written
	if w.part == nil {
		return checkPart(root, e.Rel, e.Expect)
	}
	fi, err := root.Stat(partRel(e.Rel))
	if err != nil || !os.SameFile(fi, w.part) || fi.Size() != w.Size || !fi.ModTime().Equal(w.part.ModTime()) {
		return checkPart(root, e.Rel, e.Expect)
	}
	if e.Expect >= 0 && w.Size != e.Expect {
		return Committed{}, fmt.Errorf("%w: staged %d bytes, expected %d", ErrBadRequest, w.Size, e.Expect)
	}
	return Committed{Size: w.Size, SHA256: w.SHA256, Mime: w.Mime}, nil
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

// syncWrittenAt syncs the file at rel inside r with syncWritten. It opens
// the file for writing, which a sync needs on Windows.
func syncWrittenAt(r *os.Root, rel string) error {
	fh, err := r.OpenFile(rel, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	err = syncWritten(fh)
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	return err
}

// flushAt is the run's one full sync, of the file at rel inside r: the
// drive's cache flushed (flushesDrive).
func flushAt(r *os.Root, rel string) error {
	fh, err := r.OpenFile(rel, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	err = fh.Sync()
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
