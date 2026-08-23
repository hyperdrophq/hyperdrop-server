package store

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"hyperdrop/server/internal/fsatomic"
)

// thumbsDirName holds a media share's gallery thumbnails, one JPEG per file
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
// name ".." or "a/b" and write outside the share.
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

// thumbPath is where one file's thumbnail lives (validated id and slug).
func (s *Store) thumbPath(id, slug string) (string, error) {
	if !ValidID(id) || !ValidSlug(slug) {
		return "", ErrNotFound
	}
	return filepath.Join(s.shareDir(id), thumbsDirName, slug+".jpg"), nil
}

// SetThumb stores (or replaces) one file's gallery thumbnail. `limit` bounds
// what is read, so a client cannot fill a share directory with something no
// quota accounts for.
//
// The share must exist. Writing is atomic, so a grid rendering mid-replace
// sees the old picture rather than a truncated one.
func (s *Store) SetThumb(id, slug string, r io.Reader, limit int64) error {
	sh, err := s.getRaw(id)
	if err != nil {
		return err
	}
	path, err := s.thumbPath(id, slug)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit || len(data) == 0 {
		return ErrBadRequest
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := fsatomic.Write(path, data, 0o644); err != nil {
		return err
	}
	// A thumbnail is share-level state a replica needs to learn about, the
	// same way a poster is, so its arrival wakes the watchers.
	s.changed(sh.Owner, id, false)
	return nil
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

// ThumbSlugs reports which of a share's files have a thumbnail. A share that
// never held one answers an empty set and no error: the gallery asks this on
// every render, and "none yet" is the ordinary case, not a failure.
func (s *Store) ThumbSlugs(id string) (map[string]bool, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	entries, err := os.ReadDir(filepath.Join(s.shareDir(id), thumbsDirName))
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
