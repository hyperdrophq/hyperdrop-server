package sharefs

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"hyperdrop/server/internal/shareid"
)

// cleanParts removes abandoned upload state from one share's parts/: parts
// past window, and digest, session or ranges sidecars whose part is gone,
// and interrupted sidecar writes. Fresh parts are the resume state of
// interrupted uploads and survive. Best effort; a share that never staged an
// upload has no parts/ at all.
func cleanParts(r *os.Root, window time.Duration) {
	d, err := r.Open(partsDirName)
	if err != nil {
		return
	}
	entries, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return
	}
	// Directory order is not lexical, so the entries are sorted: a part's
	// name is a prefix of its sidecars' names, and sorting puts the part
	// first, which is what lets a sidecar's own pass see the part gone.
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := filepath.Join(partsDirName, e.Name())
		switch {
		case strings.HasSuffix(e.Name(), ".part"):
			if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > window {
				r.Remove(name)
			}
		case strings.HasSuffix(e.Name(), ".part"+partHashExt):
			if _, err := r.Stat(strings.TrimSuffix(name, partHashExt)); err != nil {
				r.Remove(name)
			}
		case strings.HasSuffix(e.Name(), ".part"+partSessionExt):
			if _, err := r.Stat(strings.TrimSuffix(name, partSessionExt)); err != nil {
				r.Remove(name)
			}
		case strings.HasSuffix(e.Name(), ".part"+partRangesExt):
			if _, err := r.Stat(strings.TrimSuffix(name, partRangesExt)); err != nil {
				r.Remove(name)
			}
		case strings.HasSuffix(e.Name(), ".tmp"):
			// A sidecar replace interrupted between its write and its
			// rename. Only the boot pass runs this, when nothing writes.
			r.Remove(name)
		}
	}
}

// Orphans is the one pass over shares/, run at boot: a directory named like
// a share id that hasRow denies, untouched for the abandoned-upload window,
// is removed; every other share directory has its stale staging cleaned.
// Names that are not share ids are an operator's business and are left
// alone. The age guard is what makes the pass safe: a share directory is
// born by the first upload after its row exists, so a rowless directory is
// a delete that crashed between the rows and the directory, or an upload
// into a share deleted meanwhile, and either is safe to remove once nothing
// has written to it for the window.
func (f *FS) Orphans(hasRow func(id string) bool) (removed int, err error) {
	sharesDir := filepath.Join(f.dataDir, sharesDirName)
	entries, err := os.ReadDir(sharesDir)
	if err != nil {
		return 0, err
	}
	window := f.AbandonedUploadWindow()
	for _, e := range entries {
		id := e.Name()
		if !e.IsDir() || !shareid.ValidID(id) {
			continue
		}
		if hasRow(id) {
			if r, err := f.root(id); err == nil {
				cleanParts(r, window)
				r.Close()
			}
			continue
		}
		fi, err := e.Info()
		if err != nil || time.Since(fi.ModTime()) < window {
			continue
		}
		release := f.lockShare(id)
		if os.RemoveAll(filepath.Join(sharesDir, id)) == nil {
			removed++
		}
		release()
	}
	return removed, nil
}
