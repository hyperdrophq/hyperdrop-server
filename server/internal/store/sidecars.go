package store

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// A share's SIDECARS: the derived files that live beside meta.json rather
// than as file entries. Today that is the link-preview poster, a media
// share's gallery metadata, and one gallery tile per file.
//
// They exist as a group because of what they are NOT. None is one of the
// user's files, so none takes a public slug, a listing row, a zip entry or a
// quota byte, and none rides the blob store. That is exactly why a backup and
// a server-to-server migration used to leave all of them behind: both carry
// the share RECORD plus its blobs, and a sidecar is neither. This file is the
// one place that knows how to enumerate and rewrite them, so the archive and
// the migration each need only stream what it names.
//
// A name arrives from an archive or from another server and becomes a path on
// disk, so validSidecarName is a boundary of the same kind as ValidID: only
// the three shapes the store itself writes are accepted, and everything else
// (meta.json, entries.jsonl, anything under files/ or parts/, any traversal)
// is refused.

// SidecarMaxBytes bounds one sidecar on the way in. The largest is a poster
// at 4 MiB; a tile is capped at 512 KiB and the gallery map at 4 MiB.
const SidecarMaxBytes = 4 << 20

// validSidecarName reports whether name is one of the three shapes, in the
// slash-separated form the archive uses.
func validSidecarName(name string) bool {
	switch name {
	case posterFileName, galleryFileName:
		return true
	}
	slug, ok := strings.CutPrefix(name, thumbsDirName+"/")
	if !ok {
		return false
	}
	slug, ok = strings.CutSuffix(slug, ".jpg")
	return ok && ValidSlug(slug)
}

// sidecarPath resolves a validated id and name to a path inside the share.
func (s *Store) sidecarPath(id, name string) (string, error) {
	if !ValidID(id) || !validSidecarName(name) {
		return "", ErrNotFound
	}
	return filepath.Join(s.shareDir(id), filepath.FromSlash(name)), nil
}

// SidecarNames lists the sidecars a share actually holds, in the archive's
// naming. A share with none answers an empty slice and no error: a backup
// asks this of every share, and holding none is the ordinary case.
func (s *Store) SidecarNames(id string) ([]string, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	dir := s.shareDir(id)
	var out []string
	for _, name := range []string{posterFileName, galleryFileName} {
		if st, err := os.Stat(filepath.Join(dir, name)); err == nil && st.Size() > 0 {
			out = append(out, name)
		}
	}
	slugs, err := s.ThumbSlugs(id)
	if err != nil {
		return out, err
	}
	for slug := range slugs {
		out = append(out, thumbsDirName+"/"+slug+".jpg")
	}
	return out, nil
}

// OpenSidecar opens one sidecar for streaming, with its size. The caller
// closes it.
func (s *Store) OpenSidecar(id, name string) (io.ReadCloser, int64, error) {
	path, err := s.sidecarPath(id, name)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, st.Size(), nil
}

// WriteSidecar puts one back. The share must exist; `limit` bounds what is
// read, since a sidecar is invisible to the usage index by design.
//
// It does NOT wake the watchers: a restore or a migration writes a whole
// share's sidecars in a burst, and the caller announces the share once when
// it is done (RestoreShare and the migration import both already do).
func (s *Store) WriteSidecar(id, name string, r io.Reader, limit int64) error {
	if _, err := s.getRaw(id); err != nil {
		return err
	}
	path, err := s.sidecarPath(id, name)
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
	// The same trade the tiles themselves make: the rename is what keeps a
	// reader from seeing a half-written picture, while an fsync would only
	// buy durability for a file that can be derived again.
	return writeThumbFile(path, data)
}
