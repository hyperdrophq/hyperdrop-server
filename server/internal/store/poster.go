package store

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"hyperdrop/server/internal/fsatomic"
)

// posterFileName is the share's link-preview image, stored as a SIDECAR beside
// meta.json rather than as a file entry.
//
// Deliberately not an entry: an entry would appear in the listing page, in the
// zip, in `list --json`, in the Finder mount and in the file count, and it
// would take a public slug. It is not one of the user's files. It is a
// thumbnail the app generated so a pasted link unfurls with a picture, and it
// belongs to the share the way meta.json does.
const posterFileName = "poster.jpg"

// ErrNoPoster reports that a share has no preview image.
var ErrNoPoster = errors.New("no poster")

// posterPath is where a share's poster lives (validated id).
func (s *Store) posterPath(id string) (string, error) {
	if !ValidID(id) {
		return "", ErrNotFound
	}
	return filepath.Join(s.shareDir(id), posterFileName), nil
}

// SetPoster stores (or replaces) the share's preview image. `limit` bounds what
// is read, so a client cannot fill a share directory with something no quota
// accounts for: a poster is not a file entry and is invisible to the usage
// index by design.
//
// The share must exist. Writing is atomic, so a card fetched mid-replace sees
// the old image rather than a truncated one.
func (s *Store) SetPoster(id string, r io.Reader, limit int64) error {
	sh, err := s.getRaw(id)
	if err != nil {
		return err
	}
	path, err := s.posterPath(id)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit {
		return ErrBadRequest
	}
	if len(data) == 0 {
		return ErrBadRequest
	}
	if err := fsatomic.Write(path, data, 0o644); err != nil {
		return err
	}
	// A poster is listing-visible state (hasPoster rides every row), so its
	// arrival must reach the watchers and the change journal like any other
	// share-level write; without this, a replica that recorded the share
	// before its poster landed never learns the thumbnail exists.
	s.changed(sh.Owner, id, false)
	return nil
}

// Poster returns the stored preview image, or ErrNoPoster.
func (s *Store) Poster(id string) ([]byte, error) {
	path, err := s.posterPath(id)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoPoster
	}
	return data, err
}

// HasPoster reports whether a preview image is stored, without reading it.
func (s *Store) HasPoster(id string) bool {
	path, err := s.posterPath(id)
	if err != nil {
		return false
	}
	st, err := os.Stat(path)
	return err == nil && st.Size() > 0
}
