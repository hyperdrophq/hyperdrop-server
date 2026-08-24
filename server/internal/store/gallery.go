package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// galleryFileName holds the four facts about a media share's files that no
// browser can learn without downloading them and that this server cannot
// learn at all: it decodes nothing. The app measures them and sends them, and
// they arrive as ONE file per share rather than as fields on each FileEntry.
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
// square tiles and name ordering, which is what a share created from a
// terminal gets.
type GalleryItem struct {
	Width      int        `json:"w,omitempty"`
	Height     int        `json:"h,omitempty"`
	DurationMS int        `json:"ms,omitempty"`
	TakenAt    *time.Time `json:"taken,omitempty"`
}

// galleryPath is where a share's gallery sidecar lives (validated id).
func (s *Store) galleryPath(id string) (string, error) {
	if !ValidID(id) {
		return "", ErrNotFound
	}
	return filepath.Join(s.shareDir(id), galleryFileName), nil
}

// SetGallery replaces a share's gallery metadata wholesale. The share must
// exist; the caller owns validating that each slug names one of its files.
func (s *Store) SetGallery(id string, items map[string]GalleryItem) error {
	sh, err := s.getRaw(id)
	if err != nil {
		return err
	}
	path, err := s.galleryPath(id)
	if err != nil {
		return err
	}
	data, err := json.Marshal(items)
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

// Gallery reads a share's gallery metadata.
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
