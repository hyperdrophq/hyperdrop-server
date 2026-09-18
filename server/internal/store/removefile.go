package store

import (
	"fmt"
	"os"
	"time"
)

// RemoveFiles deletes the named entries from the drop: meta first, then the
// files on disk (blob GC reclaims content no other drop hardlinks). Slugs
// die with their entries, so links to a removed file answer 404 while the
// drop and its other links keep working. When the removed entry was the
// drop's entry page, the link falls back to the file listing. An unknown
// path refuses the WHOLE call, so a partial delete never looks complete.
func (s *Store) RemoveFiles(id string, paths []string) (Drop, error) {
	for _, p := range paths {
		if !ValidRelPath(p) {
			return Drop{}, fmt.Errorf("%w: %q", ErrBadPath, p)
		}
	}
	defer s.lockDrop(id)()
	sh, err := s.getRaw(id)
	if err != nil {
		return Drop{}, err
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
		return Drop{}, fmt.Errorf("%w: file %q", ErrNotFound, p)
	}
	if len(removed) == 0 {
		return sh, nil
	}
	// A gallery tile belongs to its file, so it goes with it.
	for _, f := range removed {
		s.dropDerived(id, f.Slug)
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
	sh.markModified(time.Now())
	if err := s.writeMeta(id, sh); err != nil {
		return Drop{}, err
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
