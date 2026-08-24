package store

import (
	"fmt"
	"os"
)

// RemoveFiles deletes the named entries from the share: meta first, then the
// files on disk (blob GC reclaims content no other share hardlinks). Slugs
// die with their entries, so links to a removed file answer 404 while the
// share and its other links keep working. When the removed entry was the
// share's entry page, the link falls back to the file listing. An unknown
// path refuses the WHOLE call, so a partial delete never looks complete.
func (s *Store) RemoveFiles(id string, paths []string) (Share, error) {
	for _, p := range paths {
		if !ValidRelPath(p) {
			return Share{}, fmt.Errorf("%w: %q", ErrBadPath, p)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sh, err := s.getRaw(id)
	if err != nil {
		return Share{}, err
	}
	want := make(map[string]bool, len(paths))
	for _, p := range paths {
		want[p] = true
	}
	var kept, removed []FileEntry
	for _, f := range sh.Files {
		if want[f.Path] {
			removed = append(removed, f)
			delete(want, f.Path)
		} else {
			kept = append(kept, f)
		}
	}
	for p := range want {
		return Share{}, fmt.Errorf("%w: file %q", ErrNotFound, p)
	}
	if len(removed) == 0 {
		return sh, nil
	}
	// A gallery tile belongs to its file, so it goes with it. Best effort and
	// deliberately here rather than at the read: /thumb serves one request per
	// picture, and re-deriving the whole file list per tile to notice a
	// deleted one is what made that page quadratic.
	for _, f := range removed {
		if path, err := s.thumbPath(id, f.Slug); err == nil {
			_ = os.Remove(path)
		}
	}
	sh.Files = kept
	if sh.Entry != "" {
		entryKept := false
		for _, f := range kept {
			if f.Path == sh.Entry {
				entryKept = true
				break
			}
		}
		if !entryKept {
			sh.Entry = ""
		}
	}
	if err := s.writeMeta(id, sh); err != nil {
		return Share{}, err
	}
	for _, f := range removed {
		if p, err := s.FilePath(id, f.Path); err == nil {
			_ = os.Remove(p)
		}
		// A pending entry's staged bytes go with it.
		if p, err := s.partPath(id, f.Path); err == nil {
			_ = os.Remove(p)
		}
	}
	s.blobsDirty.Store(true)
	return sh, nil
}
