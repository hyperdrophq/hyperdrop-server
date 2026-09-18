package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// galleryFileName holds the four facts about a media drop's files that no
// browser can learn without downloading them and that this server cannot
// learn at all: it decodes nothing. The app measures them and sends them, and
// they arrive as ONE file per drop rather than as fields on each FileEntry.
//
// One file, because merging per-file metadata into meta would cost a
// writeMeta per arrival, and writeMeta is O(files): a 2,000-photo gallery
// would spend O(files squared) recording its own dimensions. Keeping them
// here also keeps the whole feature out of the commit path, entries.jsonl,
// the creation manifest, backup and migration.
//
// The cost is that a REPLACED file keeps its slug and so inherits the old
// entry's numbers. The gallery treats a mismatch as "no metadata" and lets
// the media element size itself, so one tile's aspect is briefly wrong.
const galleryFileName = "gallery.json"

// GalleryItem is one file's gallery metadata, keyed by the file's public
// slug. Every field is optional: with none of them the grid falls back to
// square tiles and name ordering, which is what a drop created from a
// terminal gets.
type GalleryItem struct {
	Width      int        `json:"w,omitempty"`
	Height     int        `json:"h,omitempty"`
	DurationMS int        `json:"ms,omitempty"`
	TakenAt    *time.Time `json:"taken,omitempty"`
}

// galleryPath is where a drop's gallery sidecar lives (validated id).
func (s *Store) galleryPath(id string) (string, error) {
	if !ValidID(id) {
		return "", ErrNotFound
	}
	return filepath.Join(s.dropDir(id), galleryFileName), nil
}

// SetGallery records metadata for the slugs it names, MERGING with what the
// drop already holds rather than replacing it. The drop must exist; the caller
// owns validating that each slug names one of its files.
//
// Merge, because a client only ever knows the batch it just measured: files
// join a gallery a batch at a time, and a wholesale write would erase the
// dimensions and dates of everything already there, which is what the grid
// lays itself out from. A client that does know the whole drop sends the whole
// drop and gets the same result.
//
// Rows are pruned where an entry stops naming live content, not here:
// dropDerived is the one place that knows a slug has died, and the walk-free
// read this holds cannot see a linked drop's entries at all.
func (s *Store) SetGallery(id string, items map[string]GalleryItem) error {
	// The read-modify-write below is one drop's, so it takes that drop's
	// lock: two batches of a gallery arriving at once would otherwise each
	// merge onto the state before the other and the loser's rows vanish.
	defer s.lockDrop(id)()
	sh, err := s.getRaw(id)
	if err != nil {
		return err
	}
	path, err := s.galleryPath(id)
	if err != nil {
		return err
	}
	merged, err := s.Gallery(id)
	if err != nil || merged == nil {
		merged = map[string]GalleryItem{}
	}
	for slug, it := range items {
		merged[slug] = it
	}
	data, err := json.Marshal(merged)
	if err != nil {
		return err
	}
	// The sidecar writer, not fsatomic: gallery.json is a sidecar, and the
	// restore and migration paths write the same file. One durability rule
	// for the file, not one per route that happens to write it.
	if err := writeSidecarFile(path, data); err != nil {
		return err
	}
	s.changed(sh.Owner, id, false)
	return nil
}

// Gallery reads a drop's gallery metadata.
//
// A missing sidecar and an unparseable one both read as an empty map with no
// error: the metadata is decoration on a page that must render either way, so
// there is nothing here worth failing a public request over.
func (s *Store) Gallery(id string) (map[string]GalleryItem, error) {
	path, err := s.galleryPath(id)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]GalleryItem{}, nil
	}
	if err != nil {
		return nil, err
	}
	var items map[string]GalleryItem
	if json.Unmarshal(data, &items) != nil || items == nil {
		return map[string]GalleryItem{}, nil
	}
	return items, nil
}

// forgetGallery removes the metadata rows for slugs that no longer name live
// content. Called from dropDerived beside the tile removal, so one audited set
// of call sites covers both sidecars.
//
// Best effort, like the tile removal beside it: a row nothing can match is
// invisible to the page, so failing a delete here costs nothing but a few
// bytes on disk. Callers hold the drop lock.
func (s *Store) forgetGallery(id string, slugs ...string) {
	path, err := s.galleryPath(id)
	if err != nil {
		return
	}
	items, err := s.Gallery(id)
	if err != nil || len(items) == 0 {
		return
	}
	gone := false
	for _, slug := range slugs {
		if _, ok := items[slug]; ok {
			delete(items, slug)
			gone = true
		}
	}
	if !gone {
		return
	}
	if data, err := json.Marshal(items); err == nil {
		_ = writeSidecarFile(path, data)
	}
}
