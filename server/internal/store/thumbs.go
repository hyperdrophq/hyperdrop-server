package store

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// thumbsDirName holds a media drop's gallery thumbnails, one JPEG per file
// slug, as SIDECARS beside meta.json rather than as file entries.
//
// Deliberately not entries, for the reason posterFileName gives: an entry
// would appear in the listing page, in the zip, in `list --json` and in the
// file count, it would take a public slug, and it would be charged to the
// owner's quota. A thumbnail is not one of the user's files. It is a picture
// the app derived from one so a gallery of 200 photos does not download 200
// originals to draw its grid.
const thumbsDirName = "thumbs"

// ErrNoThumb reports that a file has no thumbnail.
var ErrNoThumb = errors.New("no thumbnail")

// ValidSlug accepts only what NewUUID mints: 36 characters of lowercase hex
// and hyphens in the 8-4-4-4-12 shape.
//
// A slug reaches this package from a URL path and becomes a FILENAME, so the
// check is the same kind of boundary ValidID is: without it a caller could
// name ".." or "a/b" and write outside the drop.
func ValidSlug(slug string) bool {
	if len(slug) != 36 {
		return false
	}
	for i := 0; i < len(slug); i++ {
		c := slug[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !strings.ContainsRune("0123456789abcdef", rune(c)) {
			return false
		}
	}
	return true
}

// ThumbSidecarName is the sidecar a tile lives under, in the slash-separated
// naming the archive and the batch use. Exported because the api package
// composes it too, and the layout is the store's to know.
func ThumbSidecarName(slug string) string { return thumbsDirName + "/" + slug + ".jpg" }

// dropDerived forgets everything derived from slugs that no longer name live
// content: an entry that left the drop, and an entry whose slug was DONATED to
// different bytes. Both sidecars go, the tile and the gallery metadata row (a
// stale tile is worse than none, because it shows the picture that was
// replaced, and stale dimensions lay the new one out in the old one's shape).
//
// Best effort, and deliberately here rather than at the read: `/thumb` serves
// one request per picture, and re-deriving the whole file list per tile to
// notice a dead slug is what made that page quadratic. It is also the ONLY
// pruner of gallery.json, which SetGallery merges into rather than replaces.
// Every path that drops or re-points an entry owes a call, and every caller
// holds the drop lock.
func (s *Store) dropDerived(id string, slugs ...string) {
	for _, slug := range slugs {
		if path, err := s.thumbPath(id, slug); err == nil {
			_ = os.Remove(path)
		}
	}
	s.forgetGallery(id, slugs...)
}

// thumbPath is where one file's thumbnail lives (validated id and slug).
func (s *Store) thumbPath(id, slug string) (string, error) {
	if !ValidID(id) || !ValidSlug(slug) {
		return "", ErrNotFound
	}
	return filepath.Join(s.dropDir(id), thumbsDirName, slug+".jpg"), nil
}

// SetThumb stores (or replaces) one file's gallery thumbnail. `limit` bounds
// what is read, so a client cannot fill a drop directory with something no
// quota accounts for.
//
// One tile through the sidecar batch, which is where the slug, the JPEG and
// the drop's ownership of that slug are all checked. There is deliberately no
// second validated write path.
func (s *Store) SetThumb(id, slug string, r io.Reader, limit int64) error {
	b, err := s.OpenSidecars(id)
	if err != nil {
		return err
	}
	defer b.Close()
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit {
		return ErrBadRequest
	}
	return b.Put(ThumbSidecarName(slug), data)
}

// Thumb returns one file's stored thumbnail, or ErrNoThumb.
func (s *Store) Thumb(id, slug string) ([]byte, error) {
	path, err := s.thumbPath(id, slug)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoThumb
	}
	return data, err
}

// ThumbTimes reports which of a drop's files have a thumbnail and when each
// tile was written, so a caller can tell a tile older than the file it stands
// for (a linked file overwritten on the NAS) from a current one. A drop that
// never held one answers an empty map and no error.
func (s *Store) ThumbTimes(id string) (map[string]time.Time, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	entries, err := os.ReadDir(filepath.Join(s.dropDir(id), thumbsDirName))
	if errors.Is(err, os.ErrNotExist) {
		return map[string]time.Time{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := make(map[string]time.Time, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		slug, ok := strings.CutSuffix(e.Name(), ".jpg")
		if !ok || !ValidSlug(slug) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out[slug] = info.ModTime()
	}
	return out, nil
}

// ThumbSlugs reports which of a drop's files have a thumbnail. A drop that
// never held one answers an empty set and no error: the gallery asks this on
// every render, and "none yet" is the ordinary case, not a failure.
func (s *Store) ThumbSlugs(id string) (map[string]bool, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	entries, err := os.ReadDir(filepath.Join(s.dropDir(id), thumbsDirName))
	if errors.Is(err, os.ErrNotExist) {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		slug, ok := strings.CutSuffix(e.Name(), ".jpg")
		if ok && ValidSlug(slug) {
			out[slug] = true
		}
	}
	return out, nil
}
