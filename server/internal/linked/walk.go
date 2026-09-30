package linked

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

type Entry struct {
	Rel     string
	Size    int64
	ModTime time.Time
}

const MaxWalk = 10000

// Hidden reports whether rel holds a segment a share never shows: any
// segment beginning ".", "@" or "#", at any depth. It is the ONE definition
// of that rule, and it is the same rule the root scan applies to a volume's
// top level, so the system directories a NAS is full of stay out of a
// listing whether they sit beside a shared folder or inside one: Synology
// keeps thumbnails in @eaDir, a shared folder's deleted files in #recycle
// and its snapshots in #snapshot. Walk skips these names, so every reader
// resolving a relpath must refuse them too, or a path the listing cannot
// produce still serves its bytes.
func Hidden(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		if strings.HasPrefix(seg, ".") || strings.HasPrefix(seg, "@") || strings.HasPrefix(seg, "#") {
			return true
		}
	}
	return false
}

// ReadDirCapped reads at most budget+1 listable entries of dir inside root,
// dropping the names Hidden refuses, and reports whether the directory held
// more than it returned. A directory is read a chunk at a time and never
// materialised whole, so a folder holding a million files costs the budget
// rather than the folder.
//
// Entries come back in DIRECTORY order, never sorted: a chunked read cannot
// sort what it has not read, so the caller sorts what it is given. A
// directory that fit entirely therefore orders exactly as a whole read
// would; one that did not fit orders the window it was handed.
func ReadDirCapped(root *os.Root, dir string, budget int) ([]fs.DirEntry, bool, error) {
	directory, err := openDirectory(root, dir)
	if err != nil {
		return nil, false, err
	}
	defer directory.Close()
	f, err := directory.Open(".")
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	want := budget + 1
	out := make([]fs.DirEntry, 0, min(want, 512))
	for len(out) < want {
		ents, err := f.ReadDir(want - len(out))
		for _, e := range ents {
			if !Hidden(e.Name()) {
				out = append(out, e)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out, false, nil
			}
			return nil, false, err
		}
		if len(ents) == 0 {
			return out, false, nil
		}
	}
	return out, true, nil
}

// Walk lists the files under sub inside root, depth-first, sorted by name at
// each level, skipping the names Hidden refuses, never entering a symlinked
// directory, stopping after max entries. A sub that is a regular file yields
// one Entry whose Rel is its base name.
//
// Only the source itself failing is an error: a subdirectory that cannot be
// read is skipped, so one folder whose permission was withdrawn leaves the
// rest of the share listed rather than making the whole share unreadable.
//
// Each directory is read a budget at a time (ReadDirCapped), so a folder far
// larger than max costs the cap rather than the folder. The sort is over
// what was read, which means a directory that overran the budget lists a
// window of itself, marked truncated, not the alphabetically first names in
// it.
func Walk(root *os.Root, sub string, max int) ([]Entry, bool, error) {
	st, err := root.Lstat(sub)
	if err != nil {
		return nil, false, err
	}
	if !st.IsDir() {
		if !st.Mode().IsRegular() {
			return nil, false, os.ErrNotExist
		}
		return []Entry{{Rel: path.Base(sub), Size: st.Size(), ModTime: st.ModTime()}}, false, nil
	}
	var out []Entry
	truncated := false
	var visit func(dir, rel string) error
	visit = func(dir, rel string) error {
		if len(out) >= max {
			truncated = true
			return nil
		}
		ents, more, err := ReadDirCapped(root, dir, max-len(out))
		if err != nil {
			return err
		}
		sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
		for _, e := range ents {
			// Checked before acting on the entry at all, so a directory entry
			// past the cap is never recursed into (no ReadDir on its subtree).
			if len(out) >= max {
				truncated = true
				return nil
			}
			name := e.Name()
			if e.Type()&fs.ModeSymlink != 0 {
				// A symlinked directory is never entered; a symlinked file is
				// left to Open, where os.Root decides whether it stays inside.
				info, err := root.Stat(path.Join(dir, name))
				if err != nil || info.IsDir() {
					continue
				}
				out = append(out, Entry{Rel: path.Join(rel, name), Size: info.Size(), ModTime: info.ModTime()})
				continue
			}
			if e.IsDir() {
				// An unreadable subdirectory is skipped, not fatal: the error
				// return belongs to the source itself.
				_ = visit(path.Join(dir, name), path.Join(rel, name))
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			out = append(out, Entry{Rel: path.Join(rel, name), Size: info.Size(), ModTime: info.ModTime()})
		}
		if more {
			truncated = true
		}
		return nil
	}
	if err := visit(sub, ""); err != nil {
		return nil, false, err
	}
	if out == nil {
		out = []Entry{}
	}
	return out, truncated, nil
}

// FolderDateBudget bounds how much of a folder FolderDate reads to date it.
const FolderDateBudget = 2048

// FolderDate is the date a listing shows for a folder: the newest
// modification time among the files directly inside it, or the folder's own
// when it holds no file. A folder's own mtime says when an entry was last
// added or removed, which on a NAS is whenever the indexer rewrote its
// thumbnail directory, so it tells nothing about what the folder holds; the
// files' dates do. Subfolders are not dated: one level down is what the
// listing shows, and dating a tree would read the whole tree. At most
// FolderDateBudget entries are read, so a folder of a million files costs
// the budget; a folder larger than that is dated by that window.
func FolderDate(root *os.Root, dir string, own time.Time) time.Time {
	ents, _, err := ReadDirCapped(root, dir, FolderDateBudget)
	if err != nil {
		return own
	}
	var newest time.Time
	for _, e := range ents {
		if e.IsDir() || e.Type()&fs.ModeSymlink != 0 {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().After(newest) {
			newest = info.ModTime()
		}
	}
	if newest.IsZero() {
		return own
	}
	return newest
}
