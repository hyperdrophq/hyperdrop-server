package sharefs

import (
	"os"
	"path/filepath"
)

// sidecarCount is what one share's tiles and poster occupy, and its owner.
type sidecarCount struct {
	owner string
	bytes int64
}

// SidecarBytes answers what owner's tiles and posters occupy across its shares,
// which the quota charges beside the committed bytes (QuotaHeld).
//
// The count lives in memory and comes from the disk: a row would mean a durable
// commit per tile, which a tile's own write skips on purpose (SetThumb), and the
// disk is what a rollback to an older server leaves correct. A process learns it
// from RecountSidecars, which the integrity loop runs at its start and after each
// later scan, so until the recount at a start this answers low, and the quota is
// lenient by that much. A delta landing during a share's recount can be lost
// until the next recount, by at most one tile's size.
func (f *FS) SidecarBytes(owner string) int64 {
	f.sidecarMu.Lock()
	defer f.sidecarMu.Unlock()
	var n int64
	for _, c := range f.sidecars {
		if c.owner == owner {
			n = addSat(n, c.bytes)
		}
	}
	return n
}

// RecountSidecars sets what share id's tiles and poster occupy from the disk,
// charged to owner, or to the share's noted owner when it has one
// (NoteOwner): a recount that read the share's owner before a change of
// owner does not hand the count back to the account that owned it. A share
// with no directory holds none. It also records whether the share holds a
// poster (HasPoster), under the share's poster lock, so a poster set or
// removed meanwhile is recorded after it or before it, never lost.
func (f *FS) RecountSidecars(id, owner string) {
	if noted := f.notedOwner(id); noted != "" {
		owner = noted
	}
	unlock := f.lockPoster(id)
	n := f.ShareSidecarBytes(id)
	f.notePoster(id, n > 0 && f.posterOnDisk(id))
	unlock()
	f.sidecarMu.Lock()
	defer f.sidecarMu.Unlock()
	f.setSidecarLocked(id, owner, n)
}

// ShareSidecarBytes measures what share id's tiles and poster occupy on the
// disk now, for a caller that must size them before copying them (a
// duplicate's quota check). A share with no directory holds none. A share
// with neither costs two lstats and no open, which is what the recount of
// every share at a start mostly meets.
func (f *FS) ShareSidecarBytes(id string) int64 {
	dir, err := f.ShareDir(id)
	if err != nil {
		return 0
	}
	var n int64
	if fi, err := os.Lstat(filepath.Join(dir, thumbsDirName)); err == nil && fi.IsDir() {
		if entries, err := f.thumbEntries(id); err == nil {
			for _, e := range entries {
				if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() {
					n = addSat(n, fi.Size())
				}
			}
		}
	}
	if fi, err := os.Lstat(filepath.Join(dir, posterFileName)); err == nil && fi.Mode().IsRegular() {
		n = addSat(n, fi.Size())
	}
	return n
}

// admitSidecar asks SidecarRoom for what writing size bytes over rel adds, and
// answers that change for noteSidecar once the write lands.
func (f *FS) admitSidecar(root *os.Root, id, owner, rel string, size int64) (int64, error) {
	delta := size - regularSize(root, rel)
	if delta > 0 && f.SidecarRoom != nil {
		if err := f.SidecarRoom(id, owner, delta); err != nil {
			return 0, err
		}
	}
	return delta, nil
}

// noteSidecar moves share id's count by delta. owner is "" for a removal, which
// does not know it: a share with no count yet has nothing to take from, and its
// recount reads what is left.
func (f *FS) noteSidecar(id, owner string, delta int64) {
	f.sidecarMu.Lock()
	defer f.sidecarMu.Unlock()
	c, ok := f.sidecars[id]
	if owner == "" {
		if !ok {
			return
		}
		owner = c.owner
	}
	f.setSidecarLocked(id, owner, max(c.bytes+delta, 0))
}

func (f *FS) setSidecarLocked(id, owner string, bytes int64) {
	if bytes == 0 {
		delete(f.sidecars, id)
		return
	}
	if f.sidecars == nil {
		f.sidecars = map[string]sidecarCount{}
	}
	f.sidecars[id] = sidecarCount{owner: owner, bytes: bytes}
}

// forgetSidecars drops a deleted share's count.
func (f *FS) forgetSidecars(id string) {
	f.sidecarMu.Lock()
	delete(f.sidecars, id)
	f.sidecarMu.Unlock()
	f.notePoster(id, false)
}

// regularSize is the size of the regular file at rel, 0 for anything else.
func regularSize(root *os.Root, rel string) int64 {
	fi, err := root.Lstat(rel)
	if err != nil || !fi.Mode().IsRegular() {
		return 0
	}
	return fi.Size()
}
