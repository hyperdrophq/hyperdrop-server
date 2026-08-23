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
// The share must exist. Writing is atomic, so a grid rendering mid-replace
// sees the old picture rather than a truncated one.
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

// ThumbBatch writes many of one share's thumbnails with ONE meta read and ONE
// change notification.
//
// Both matter at a gallery's scale. `getRaw` parses a meta.json holding every
// pending entry, so a read per tile is O(files squared) on the share this
// feature exists for; and 1,500 separate change notifications wake every
// watcher 1,500 times to say the same thing.
type ThumbBatch struct {
	s     *Store
	id    string
	owner string
	dir   string
	wrote int
}

// OpenThumbs starts a batch against an existing share.
func (s *Store) OpenThumbs(id string) (*ThumbBatch, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	sh, err := s.getRaw(id)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(s.shareDir(id), thumbsDirName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return &ThumbBatch{s: s, id: id, owner: sh.Owner, dir: dir}, nil
}

// Put stores one tile. An invalid slug or an empty body is ErrBadRequest;
// bounding the SIZE is the caller's, since only it knows the route's cap.
func (b *ThumbBatch) Put(slug string, data []byte) error {
	if !ValidSlug(slug) {
		return ErrNotFound
	}
	if len(data) == 0 {
		return ErrBadRequest
	}
	if err := writeThumbFile(filepath.Join(b.dir, slug+".jpg"), data); err != nil {
		return err
	}
	b.wrote++
	return nil
}

// Close wakes the watchers once, if anything was written.
func (b *ThumbBatch) Close() {
	if b.wrote > 0 {
		// A thumbnail is share-level state a replica needs to learn about, the
		// same way a poster is.
		b.s.changed(b.owner, b.id, false)
	}
	b.wrote = 0
}

// writeThumbFile is tmp + rename with NO fsync, unlike fsatomic.Write.
//
// The rename is what makes a replace atomic, so a grid rendering mid-write
// still sees a whole picture; the fsync only adds durability across a power
// loss, and a tile lost that way is re-derived from the file it came from. It
// is measurable at this scale: a gallery writes one tile per photo, and an
// fsync each is about 6 ms on APFS, which is nine seconds of a 1,500-photo
// gallery spent guaranteeing bytes nobody would miss.
func writeThumbFile(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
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
