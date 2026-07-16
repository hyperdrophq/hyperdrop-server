package store

import (
	"path"

	"hyperdrop/server/internal/mimetype"
)

// MigrateMimes backfills FileEntry.Mime for entries recorded before 2.9
// (schema step 2). Entries that already carry a mime are skipped, so after
// the first pass this is nearly free. Unreadable files are left alone —
// an empty mime reads as non-viewable downstream, which is the safe verdict.
func (s *Store) MigrateMimes() (int, error) {
	shares, err := s.List()
	if err != nil {
		return 0, err
	}
	migrated := 0
	for _, sh := range shares {
		mimes := map[string]string{} // relPath → detected mime
		for _, f := range sh.Files {
			if f.Mime != "" {
				continue
			}
			final, err := s.FilePath(sh.ID, f.Path)
			if err != nil {
				continue
			}
			if mt := mimetype.DetectPath(final, path.Base(f.Path)); mt != "" {
				mimes[f.Path] = mt
			}
		}
		if len(mimes) == 0 {
			continue
		}
		s.mu.Lock()
		if cur, err := s.Get(sh.ID); err == nil {
			for i := range cur.Files {
				if mt, ok := mimes[cur.Files[i].Path]; ok && cur.Files[i].Mime == "" {
					cur.Files[i].Mime = mt
				}
			}
			_ = s.writeMeta(cur)
		}
		s.mu.Unlock()
		migrated += len(mimes)
	}
	return migrated, nil
}
