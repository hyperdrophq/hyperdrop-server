package sharefs

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"hyperdrop/server/internal/shareid"
)

// A commit over a file the path holds puts the new bytes there before it
// writes their row, so a stop between the two leaves the earlier row over
// the new bytes and the earlier bytes in parts/ (partPrevExt). The replace
// record is what lets the next start find that path: <data>/replacing/
// holds one file for every such commit under way, durable before the path
// changes and removed once the path durably holds the bytes its row names.
// FinishReplacements settles the ones a stop left, before the listener.
//
// A record says only where to look. What decides is the row's hash against
// the hash of the bytes at the path and of the kept ones, so a record that
// outlived its commit, or that a release without records passed over,
// changes nothing that is right.
//
// A path that could not be settled is unsettled: its bytes are served only
// when they are the row's (Settled), the kept copy and the record stay, and
// the next commit or move of the path, or the next start, settles it first.

// replacingDirName is the replace records' directory in the data directory.
const replacingDirName = "replacing"

// replaceRecord is one replace record: the path a commit replaces.
type replaceRecord struct {
	Share string `json:"share"`
	Path  string `json:"path"`
}

// errNeitherCopy is a path whose row names neither the bytes it holds nor
// the kept ones: nothing here can put the committed file back.
var errNeitherCopy = errors.New("neither copy of the file is the one its row names")

// errUnsettled refuses to take an unsettled path elsewhere.
var errUnsettled = errors.New("the file's last replacement is not settled")

// ErrShareUnsettled is errUnsettled for a share holding a record or a
// publish the last start could not read, which may be of any of its paths.
var ErrShareUnsettled = fmt.Errorf("%w: a record of the share could not be read", errUnsettled)

// onReplaceStep, when set, is told each step of a commit over a file as it
// is done. A test stops the commit there.
var onReplaceStep func(step string)

func replaceStep(step string) {
	if onReplaceStep != nil {
		onReplaceStep(step)
	}
}

// renameBack puts a kept copy back at its path; a test stands in a
// filesystem that refuses.
var renameBack = func(r *os.Root, oldname, newname string) error { return r.Rename(oldname, newname) }

func (f *FS) replacingPath(id, rel string) string {
	return filepath.Join(f.dataDir, replacingDirName, id+"."+partName(rel))
}

// unsettledKey is where the unsettled paths that may be rel are listed; ""
// stands for the share whole, for a record that could not be read.
func (f *FS) unsettledKey(id, rel string) string {
	if rel == "" {
		return id + "\x00"
	}
	return id + "\x00" + f.pathKey(rel)
}

func (f *FS) setUnsettled(id, rel string) {
	f.unsettledMu.Lock()
	defer f.unsettledMu.Unlock()
	if f.unsettled == nil {
		f.unsettled = map[string][]string{}
	}
	k := f.unsettledKey(id, rel)
	if !slices.Contains(f.unsettled[k], rel) {
		f.unsettled[k] = append(f.unsettled[k], rel)
	}
}

// UnsettleShare has every file of share id held to its row, for a record or
// journal of it that could not be read and may name any of them.
func (f *FS) UnsettleShare(id string) { f.setUnsettled(id, "") }

// Unsettle has rels, whose bytes may not be the ones their rows name,
// treated as unsettled until they are seen to be.
func (f *FS) Unsettle(id string, rels ...string) {
	for _, rel := range rels {
		f.setUnsettled(id, rel)
	}
}

func (f *FS) clearUnsettled(id string, rels ...string) {
	f.unsettledMu.Lock()
	defer f.unsettledMu.Unlock()
	for _, rel := range rels {
		k := f.unsettledKey(id, rel)
		left := slices.DeleteFunc(slices.Clone(f.unsettled[k]), func(r string) bool { return r == rel })
		if f.unsettled[k] = left; len(left) == 0 {
			delete(f.unsettled, k)
		}
	}
}

// unsettledAs answers the unsettled paths that may be the file at rel, as
// each was recorded: rel itself, and on a volume that folds case another
// spelling of it, which the volume decides (two names may share a key and
// be two files). A spelling with no file to compare may be rel: enough to
// refuse or to check the bytes, never to settle the path (provenAs).
func (f *FS) unsettledAs(id string, root *os.Root, rel string) []string {
	return f.unsettledNames(id, root, rel, func(aerr, berr error) bool {
		return aerr != nil || !errors.Is(berr, fs.ErrNotExist)
	})
}

// provenAs is unsettledAs without the paths that only may be the file at
// rel: a path left with no file has a kept copy waiting for that very name.
func (f *FS) provenAs(id string, root *os.Root, rel string) []string {
	return f.unsettledNames(id, root, rel, func(error, error) bool { return false })
}

// unsettledNames answers the unsettled paths of rel's key that are rel's
// spelling or its very file; undecided answers for two that cannot be
// compared, given why each could not be looked at.
func (f *FS) unsettledNames(id string, root *os.Root, rel string, undecided func(aerr, berr error) bool) []string {
	f.unsettledMu.RLock()
	names := slices.Clone(f.unsettled[f.unsettledKey(id, rel)])
	f.unsettledMu.RUnlock()
	return slices.DeleteFunc(names, func(name string) bool {
		if name == rel {
			return false
		}
		a, aerr := root.Lstat(fileRel(name))
		b, berr := root.Lstat(fileRel(rel))
		if aerr != nil || berr != nil {
			return !undecided(aerr, berr)
		}
		return !os.SameFile(a, b)
	})
}

// anyUnsettled reports whether id holds an unsettled path that may be rel:
// one of its key, or any when a record of the share could not be read.
func (f *FS) anyUnsettled(id, rel string) (keyed, whole bool) {
	f.unsettledMu.RLock()
	defer f.unsettledMu.RUnlock()
	if len(f.unsettled) == 0 {
		return false, false
	}
	return len(f.unsettled[f.unsettledKey(id, rel)]) > 0, len(f.unsettled[f.unsettledKey(id, "")]) > 0
}

// isUnsettled reports whether the file at rel is unsettled.
func (f *FS) isUnsettled(id string, root *os.Root, rel string) bool {
	keyed, whole := f.anyUnsettled(id, rel)
	return whole || keyed && len(f.unsettledAs(id, root, rel)) > 0
}

// unsettledUnder reports whether share id holds an unsettled path at or
// beneath rel, anywhere for "".
func (f *FS) unsettledUnder(id, rel string) bool {
	f.unsettledMu.RLock()
	defer f.unsettledMu.RUnlock()
	at := f.unsettledKey(id, rel)
	for k := range f.unsettled {
		if k == f.unsettledKey(id, "") || k == at || strings.HasPrefix(k, at+"/") || rel == "" && strings.HasPrefix(k, at) {
			return true
		}
	}
	return false
}

// SettleUnder settles every unsettled path at or beneath rel, for a move
// about to take them away: the kept copy of a path waits under its name. The
// caller holds the swap lock exclusively, so no commit is at any of them,
// and has changed no row. An error is a path that stays unsettled.
func (f *FS) SettleUnder(id, rel string, row func(id, rel string) (string, error)) error {
	if !f.unsettledUnder(id, rel) {
		return nil
	}
	if _, whole := f.anyUnsettled(id, rel); whole {
		return ErrShareUnsettled
	}
	root, err := f.root(id)
	if err != nil {
		return err
	}
	defer root.Close()
	at := f.unsettledKey(id, rel)
	var names []string
	f.unsettledMu.RLock()
	for k, rels := range f.unsettled {
		if k == at || strings.HasPrefix(k, at+"/") {
			names = append(names, rels...)
		}
	}
	f.unsettledMu.RUnlock()
	for _, name := range names {
		if err := f.settle(id, root, name, row); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		f.endReplacing(id, name)
		f.clearUnsettled(id, name)
	}
	return nil
}

// Settled reports whether the bytes at rel may be served under a row naming
// sha: always, but for an unsettled path, whose bytes are read and must be
// the row's. In a share unsettled whole each path's are read once for the hash
// they are to have. The caller reads the row and opens the file under
// one ReadPath.
func (f *FS) Settled(id, rel, sha string) bool {
	keyed, whole := f.anyUnsettled(id, rel)
	if !keyed && !whole {
		return true
	}
	root, err := f.root(id)
	if err != nil {
		return false
	}
	defer root.Close()
	if len(f.unsettledAs(id, root, rel)) == 0 {
		f.unsettledMu.RLock()
		whole = whole && f.verified[id+"\x00"+rel] != sha
		f.unsettledMu.RUnlock()
		if !whole {
			return true
		}
	}
	held, err := hashPart(root, fileRel(rel))
	if err != nil || held != sha {
		return false
	}
	f.clearUnsettled(id, f.provenAs(id, root, rel)...)
	if whole {
		f.unsettledMu.Lock()
		if f.verified == nil {
			f.verified = map[string]string{}
		}
		f.verified[id+"\x00"+rel] = sha
		f.unsettledMu.Unlock()
	}
	return true
}

// syncDataDir syncs one directory outside the shares' roots.
func syncDataDir(path string) error {
	if !dirSyncs {
		return nil
	}
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// beginReplacing readies a commit over the file at rel, over its kept
// copy alone (keepAside), or where a committed file is missing: an unsettled
// path is settled first, so the copy the commit keeps is the committed one,
// then the replace record is written and synced, its directory with it. A path that holds no file needs none.
// The caller holds the path's lock, the share lock and lockReplaced's.
func (f *FS) beginReplacing(id string, root *os.Root, rel string) error {
	names := f.unsettledAs(id, root, rel)
	if _, whole := f.anyUnsettled(id, rel); whole && !slices.Contains(names, rel) {
		names = append(names, rel)
	}
	for _, name := range names {
		if f.committedSHA == nil {
			break
		}
		switch err := f.settle(id, root, name, f.committedSHA); {
		case err == nil:
			f.clearUnsettled(id, name)
		case !errors.Is(err, errNeitherCopy):
			return err
		}
	}
	fi, err := root.Lstat(fileRel(rel))
	if errors.Is(err, fs.ErrNotExist) {
		fi, err = root.Lstat(partRel(rel) + partPrevExt)
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// Nothing to keep. lockReplaced marked the path when a committed row
		// names a file missing here: until the new row is written, what is
		// put there is not that row's.
		if !slices.Contains(f.unsettledAs(id, root, rel), rel) {
			return nil
		}
	case err != nil:
		return err
	case !fi.Mode().IsRegular():
		return nil // keepAside keeps nothing
	}
	data, err := json.Marshal(replaceRecord{Share: id, Path: rel})
	if err != nil {
		return err
	}
	dir := filepath.Join(f.dataDir, replacingDirName)
	if err := f.makeReplacingDir(dir); err != nil {
		return err
	}
	path := f.replacingPath(id, rel)
	if err := writeSynced(path+".tmp", data); err != nil {
		os.Remove(path + ".tmp")
		return err
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		os.Remove(path + ".tmp")
		return err
	}
	return syncDataDir(dir)
}

// makeReplacingDir makes the records' directory, durably, before the first
// record this process writes; a failure is tried again by the next.
func (f *FS) makeReplacingDir(dir string) error {
	f.replacingMu.Lock()
	defer f.replacingMu.Unlock()
	if f.replacingMade {
		return nil
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := syncDataDir(f.dataDir); err != nil {
		return err
	}
	f.replacingMade = true
	return nil
}

// writeSynced writes data to a file at path and syncs it.
func writeSynced(path string, data []byte) error {
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = fh.Write(data)
	if err == nil {
		err = fh.Sync()
	}
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	return err
}

// endReplacing removes rel's replace record, the path durably holding what
// its row names. The removal is not synced: a record that comes back finds
// a path with nothing to settle.
func (f *FS) endReplacing(id, rel string) { os.Remove(f.replacingPath(id, rel)) }

// recorded reports whether a commit of rel under way has a record to end:
// it kept the file it replaces, or found the committed one missing.
func (f *FS) recorded(id, rel string, kept bool) bool {
	keyed, _ := f.anyUnsettled(id, rel)
	return kept || keyed
}

// replaced drops what a commit over a file kept for its refusal, its row
// written: the earlier bytes, then the record.
func (f *FS) replaced(id string, root *os.Root, rel string) {
	root.Remove(partRel(rel) + partPrevExt)
	f.endReplacing(id, rel)
	f.forgetUnsettled(id, root, rel)
}

// forgetUnsettled settles the file at rel under every spelling recorded, its
// bytes being the row's now, or gone with it.
func (f *FS) forgetUnsettled(id string, root *os.Root, rel string) {
	for _, name := range f.provenAs(id, root, rel) {
		root.Remove(partRel(name) + partPrevExt)
		f.endReplacing(id, name)
		f.clearUnsettled(id, name)
	}
}

// putBack undoes a commit over a file: the kept bytes go back to the path,
// durably, before the record goes. lost reports a kept copy that is gone,
// the path then holding no file. A copy that is there and will not go back
// stays with the record, the path left without a file, unsettled.
func (f *FS) putBack(id string, root *os.Root, rel string) (lost bool) {
	final := fileRel(rel)
	prev := partRel(rel) + partPrevExt
	unlock := f.shareTree(id)
	root.MkdirAll(filepath.Dir(final), 0o700) // pruned, empty meanwhile, by another path's removal
	unsynced := f.undurable(id, filepath.Dir(final))
	err := renameBack(root, prev, final)
	unlock()
	if err != nil {
		release := f.changeTree(id)
		f.removeFinal(id, root, rel)
		release()
		if _, err := root.Lstat(prev); !errors.Is(err, fs.ErrNotExist) {
			f.setUnsettled(id, rel)
			return false
		}
		f.pruneEmpty(id, root, rel)
		f.endReplacing(id, rel)
		return true
	}
	// Two names of one file, when the path had not changed, survive a rename.
	root.Remove(prev)
	if f.syncPlaced(id, root, rel, unsynced) != nil {
		f.setUnsettled(id, rel) // looked at again, the record staying
		return false
	}
	f.placementFailed(id, root, rel)
	return false
}

// leftEmpty settles a path a commit left with no file and no kept copy:
// there are no bytes to mistake for the row's.
func (f *FS) leftEmpty(id string, root *os.Root, rel string) {
	if f.emptyPath(root, rel) {
		f.endReplacing(id, rel)
		f.clearUnsettled(id, rel)
	}
}

// placementFailed drops the record of a commit that left the path as it was,
// unless the path was unsettled before it and still is.
func (f *FS) placementFailed(id string, root *os.Root, rel string) {
	if !f.isUnsettled(id, root, rel) {
		f.endReplacing(id, rel)
	}
}

// settle leaves at rel the bytes its committed row names, as row answers: the ones there,
// or the kept ones, put back durably. A path with no committed row has
// nothing to settle, and its kept copy goes. errNeitherCopy changes nothing.
func (f *FS) settle(id string, root *os.Root, rel string, row func(id, rel string) (string, error)) error {
	sha, err := row(id, rel)
	if err != nil {
		return err
	}
	final := fileRel(rel)
	prev := partRel(rel) + partPrevExt
	drop := func() error {
		if err := root.Remove(prev); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	if sha == "" {
		return drop() // a file deleted since
	}
	held, err := hashPart(root, final)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err != nil || held != sha {
		kept, err := hashPart(root, prev)
		if errors.Is(err, fs.ErrNotExist) || err == nil && kept != sha {
			return errNeitherCopy
		}
		if err != nil {
			return err
		}
		// Its folder may have been pruned, empty without it.
		unlock := f.shareTree(id)
		err = root.MkdirAll(filepath.Dir(final), 0o700)
		if err == nil {
			err = renameBack(root, prev, final)
		}
		unlock()
		if err != nil {
			return err
		}
	}
	if err := f.syncPlaced(id, root, rel, f.undurable(id, filepath.Dir(final))); err != nil {
		return err
	}
	return drop()
}

// FinishReplacements settles the commits a stop cut short while they
// replaced a file, before the listener starts. row answers the hash the
// committed row at a path names, "" when there is none; the store keeps it
// for the paths a later commit settles. Each path that cannot be settled is
// unsettled, its record kept for the next start, and is named in the error.
// With another server live on the data directory (contended) a record may be
// its commit under way: nothing is touched and every recorded path is
// unsettled. fatal is an error that leaves the paths unknown.
func (f *FS) FinishReplacements(row func(id, rel string) (string, error), contended bool) (err, fatal error) {
	f.committedSHA = row
	dir := filepath.Join(f.dataDir, replacingDirName)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, e := range entries {
		id, part, _ := strings.Cut(e.Name(), ".")
		name := filepath.Join(dir, e.Name())
		if whole, ok := strings.CutSuffix(part, ".tmp"); ok && !contended && shareid.ValidID(id) && isPartName(whole) {
			os.Remove(name) // of a commit that had not changed its path
			continue
		}
		if !shareid.ValidID(id) || !isPartName(part) {
			continue // no record's name
		}
		data, err := os.ReadFile(name)
		if err != nil {
			if contended && errors.Is(err, fs.ErrNotExist) {
				continue
			}
			f.setUnsettled(id, "")
			errs = append(errs, err)
			continue
		}
		var rec replaceRecord
		if json.Unmarshal(data, &rec) != nil || rec.Share != id || !shareid.ValidRelPath(rec.Path) || partName(rec.Path) != part {
			f.setUnsettled(id, "")
			errs = append(errs, fmt.Errorf("%s: not a replace record", e.Name()))
			continue
		}
		if contended {
			f.setUnsettled(id, rec.Path)
			continue
		}
		if err := f.settleAlone(id, rec.Path); err != nil {
			f.setUnsettled(id, rec.Path)
			errs = append(errs, fmt.Errorf("%s/%s: %w", id, rec.Path, err))
			continue
		}
		os.Remove(name)
	}
	return errors.Join(errs...), nil
}

// isPartName reports whether name is one partName makes.
func isPartName(name string) bool {
	sum, ok := strings.CutSuffix(name, ".part")
	raw, err := hex.DecodeString(sum)
	return ok && err == nil && len(raw) == sha256.Size
}

// settleAlone is settle under the path's lock and the share lock.
func (f *FS) settleAlone(id, rel string) error {
	unlock := f.lockPath(id, rel)
	defer unlock()
	release := f.rlockShare(id)
	defer release()
	root, err := f.root(id)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	return f.settle(id, root, rel, f.committedSHA)
}
