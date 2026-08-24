package store

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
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
// One tile through the batch below, which is where the slug, the JPEG and the
// share's ownership of that slug are all checked. There is deliberately no
// second validated write path.
func (s *Store) SetThumb(id, slug string, r io.Reader, limit int64) error {
	b, err := s.OpenThumbs(id)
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
	return b.Put(slug, data)
}

// ThumbBatch names a SidecarBatch's tiles by SLUG, which is what the gallery
// routes hold; everything it does is the sidecar batch's.
type ThumbBatch struct{ *SidecarBatch }

// OpenThumbs starts a tile batch against an existing share.
func (s *Store) OpenThumbs(id string) (*ThumbBatch, error) {
	b, err := s.OpenSidecars(id)
	if err != nil {
		return nil, err
	}
	return &ThumbBatch{SidecarBatch: b}, nil
}

// Put stores one tile. An invalid slug, a slug this share does not hold, an
// empty body or bytes that are not a decodable JPEG are all refused.
func (b *ThumbBatch) Put(slug string, data []byte) error {
	return b.SidecarBatch.Put(thumbsDirName+"/"+slug+".jpg", data)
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
