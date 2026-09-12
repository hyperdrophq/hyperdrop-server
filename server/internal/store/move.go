package store

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"hyperdrop/server/internal/linked"
)

// ErrIntoItself refuses a move whose destination is the moved folder or a
// path beneath it.
var ErrIntoItself = fmt.Errorf("%w: a folder cannot move into itself", ErrBadRequest)

// ErrPathTaken refuses a move whose destination already names an entry, or
// sits beneath an existing file.
var ErrPathTaken = fmt.Errorf("%w: path taken", ErrBadRequest)

// ErrMovePending refuses a move of an entry whose bytes are still arriving.
var ErrMovePending = fmt.Errorf("%w: file still uploading", ErrBadRequest)

// MoveEntries relocates one stored file, or every stored entry beneath one
// folder, to the same path with `from` replaced by `to`. An entry keeps its
// slug, its content hash, its dates and its type, so every link that was
// sent keeps working: a move changes where a file is listed, nothing else.
// When the share's entry page moves, the entry follows it.
//
// The bytes are hardlinked at the new path first, the meta is rewritten, and
// the old links are removed last, so a crash at any point leaves the share
// consistent: meta names one path and that path exists. A stray old link
// costs nothing (the blob stays alive under its other links). No thumbnail
// and no blob is dropped, since the slug and the content both survive.
//
// Refusals, in order: ErrBadPath for either relpath; ErrIntoItself when `to`
// equals `from` or sits beneath it; ErrNotFound when no stored entry is at or
// beneath `from`; ErrMovePending when a moved entry is still uploading;
// ErrPathTaken when a destination already exists, or sits beneath an existing
// file. Linked entries are the caller's to refuse: this store method sees
// stored entries only.
func (s *Store) MoveEntries(id, from, to string) (Share, error) {
	if !ValidRelPath(from) {
		return Share{}, fmt.Errorf("%w: %q", ErrBadPath, from)
	}
	if !ValidRelPath(to) {
		return Share{}, fmt.Errorf("%w: %q", ErrBadPath, to)
	}
	if linked.Under(to, from) {
		return Share{}, ErrIntoItself
	}
	defer s.lockShare(id)()
	sh, err := s.getRaw(id)
	if err != nil {
		return Share{}, err
	}
	moves, folders, err := planMoves(sh.Files, sh.Folders, from, to)
	if err != nil {
		return Share{}, err
	}
	// Bytes first: the new dirent exists before any record names it.
	for _, m := range moves {
		if sh.Files[m.idx].Pending {
			continue
		}
		oldPath, err := s.FilePath(id, m.from)
		if err != nil {
			return Share{}, err
		}
		newPath, err := s.FilePath(id, m.to)
		if err != nil {
			return Share{}, err
		}
		if err := os.MkdirAll(filepath.Dir(newPath), 0o755); err != nil {
			return Share{}, err
		}
		// A dirent no entry names is a leftover (a crash between the link
		// and the unlink of an earlier move); the entry must not adopt it.
		if err := os.Link(oldPath, newPath); os.IsExist(err) {
			_ = os.Remove(newPath)
			err = os.Link(oldPath, newPath)
		}
		if err != nil {
			return Share{}, fmt.Errorf("move %s: %w", m.from, err)
		}
	}
	for _, m := range moves {
		sh.Files[m.idx].Path = m.to
	}
	sh.Folders = folders
	if sh.Entry != "" && linked.Under(sh.Entry, from) {
		sh.Entry = to + strings.TrimPrefix(sh.Entry, from)
	}
	sh.markModified(time.Now())
	if err := s.writeMeta(id, sh); err != nil {
		return Share{}, err
	}
	for _, m := range moves {
		if p, err := s.FilePath(id, m.from); err == nil {
			_ = os.Remove(p)
			s.pruneEmptyDirs(id, path.Dir(m.from))
		}
	}
	return sh, nil
}

type entryMove struct {
	idx      int
	from, to string
}

// planMoves lists the entries at or beneath `from`, each with its path under
// `to`, answers the folder records with the same prefix rewritten, and
// refuses what the destination cannot take.
func planMoves(files []FileEntry, folderRecords []string, from, to string) ([]entryMove, []string, error) {
	var moves []entryMove
	moving := make(map[string]bool)
	// Every folder a destination sits in, so a staying FILE at one of those
	// paths is found by one lookup rather than a scan of the moves.
	needFolder := make(map[string]bool)
	for i, f := range files {
		if !linked.Under(f.Path, from) {
			continue
		}
		if f.Pending {
			return nil, nil, fmt.Errorf("%w: %s", ErrMovePending, f.Path)
		}
		dest := to + f.Path[len(from):]
		moves = append(moves, entryMove{idx: i, from: f.Path, to: dest})
		moving[f.Path] = true
		for dir := path.Dir(dest); dir != "." && dir != "/"; dir = path.Dir(dir) {
			needFolder[dir] = true
		}
	}
	folders := make([]string, 0, len(folderRecords))
	movedRecords := 0
	for _, d := range folderRecords {
		if linked.Under(d, from) {
			folders = append(folders, to+d[len(from):])
			movedRecords++
			continue
		}
		// A record that stays is a folder the destination cannot become or
		// sit inside as a file.
		if linked.Under(d, to) {
			return nil, nil, fmt.Errorf("%w: folder %s exists", ErrPathTaken, to)
		}
		folders = append(folders, d)
	}
	if len(moves) == 0 && movedRecords == 0 {
		return nil, nil, fmt.Errorf("%w: file %q", ErrNotFound, from)
	}
	// An entry that stays is what the destination can collide with: `to`
	// already a file or a folder (a folder is never merged into another),
	// or a file standing where a destination needs a folder.
	for _, f := range files {
		if moving[f.Path] {
			continue
		}
		if linked.Under(f.Path, to) {
			return nil, nil, fmt.Errorf("%w: %s", ErrPathTaken, to)
		}
		if needFolder[f.Path] {
			return nil, nil, fmt.Errorf("%w: %s is a file", ErrPathTaken, f.Path)
		}
	}
	sort.Strings(folders)
	return moves, folders, nil
}

// pruneEmptyDirs removes a moved entry's now-empty parent folders, up to but
// never including the share's files directory. A folder that still holds
// anything stops the climb.
func (s *Store) pruneEmptyDirs(id, rel string) {
	for rel != "." && rel != "" && rel != "/" {
		p, err := s.FilePath(id, rel)
		if err != nil {
			return
		}
		if err := os.Remove(p); err != nil {
			return
		}
		rel = path.Dir(rel)
	}
}
