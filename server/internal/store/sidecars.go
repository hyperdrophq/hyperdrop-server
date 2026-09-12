package store

import (
	"bytes"
	"errors"
	"hyperdrop/server/internal/linked"
	"image/jpeg"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// A share's SIDECARS: the derived files that live beside meta.json rather
// than as file entries. Today that is the link-preview poster, a media
// share's gallery metadata, one gallery tile per file, and a linked share's
// slug map.
//
// They exist as a group because of what they are NOT. None is one of the
// user's files, so none takes a public slug, a listing row, a zip entry or a
// quota byte, and none rides the blob store. A backup and a server-to-server
// migration carry the share RECORD plus its blobs, and a sidecar is neither,
// so a sidecar reaches a destination only by being NAMED. This file is the one
// place that knows how to enumerate and rewrite them, so the archive and the
// migration each need only stream what it names.
//
// A name arrives from an archive or from another server and becomes a path on
// disk, so validSidecarName is a boundary of the same kind as ValidID: only
// the shapes the store itself writes are accepted, and everything else
// (meta.json, entries.jsonl, anything under files/ or parts/, any traversal)
// is refused.

// SidecarMaxBytes bounds one sidecar on the way in. The largest is a poster
// at 4 MiB; a tile is capped at 512 KiB and the gallery map at 4 MiB.
const SidecarMaxBytes = 4 << 20

// validSidecarName reports whether name is one of those shapes, in the
// slash-separated form the archive uses.
func validSidecarName(name string) bool {
	switch name {
	case posterFileName, galleryFileName, linkedSlugsFileName:
		return true
	}
	_, ok := thumbSlug(name)
	return ok
}

// thumbSlug pulls the file slug out of a `thumbs/<slug>.jpg` name, or reports
// that the name is not a tile.
func thumbSlug(name string) (string, bool) {
	slug, ok := strings.CutPrefix(name, thumbsDirName+"/")
	if !ok {
		return "", false
	}
	slug, ok = strings.CutSuffix(slug, ".jpg")
	if !ok || !ValidSlug(slug) {
		return "", false
	}
	return slug, true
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
	// A linked share's slug map travels with the share: a destination that
	// re-minted slugs would break every per-file link ever copied out of it.
	if st, err := os.Stat(filepath.Join(dir, linkedSlugsFileName)); err == nil && st.Size() > 0 {
		if sh, err := s.readMeta(id); err == nil && sh.Linked() {
			out = append(out, linkedSlugsFileName)
		}
	}
	slugs, err := s.ThumbSlugs(id)
	if err != nil {
		return out, err
	}
	for slug := range slugs {
		out = append(out, ThumbSidecarName(slug))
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

// SidecarBatch writes many of one share's sidecars with ONE meta read, one
// mkdir and one change notification.
//
// All three matter at a gallery's scale, and the reason is measured: getRaw
// parses a meta.json holding every entry, so a read per sidecar is O(files
// squared) on exactly the shares this feature exists for (1,500 tiles took
// 10.8 s that way). A restore and a migration each move a WHOLE gallery in
// one request, so they are the paths that must not pay it.
//
// It is also where a tile is VALIDATED, rather than in the routes: three
// different writers reach this file (the per-slug PUT, the batched POST, and
// the sidecar restore/migration), and a check that lives in a route body is a
// check the other two do not make.
type SidecarBatch struct {
	s     *Store
	id    string
	owner string
	dir   string
	// held is the share's slug set, built once from the same read that
	// proved the share exists. A tile naming no file is what would otherwise
	// let a client fill the directory with bytes no quota counts.
	held  map[string]bool
	wrote int
}

// OpenSidecars starts a batch against an existing share.
func (s *Store) OpenSidecars(id string) (*SidecarBatch, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	sh, err := s.getRaw(id)
	if err != nil {
		return nil, err
	}
	// A linked entry's slug lives in slugs.json, not the entries log, and a
	// gallery of a server folder tiles exactly those entries: the walk is
	// what puts them in the held set. Outside any share lock, so the walk
	// may mint.
	if sh.Linked() {
		s.fillLinked(&sh, linked.MaxWalk)
	}
	held := make(map[string]bool, len(sh.Files))
	for _, f := range sh.Files {
		held[f.Slug] = true
	}
	dir := s.shareDir(id)
	if err := os.MkdirAll(filepath.Join(dir, thumbsDirName), 0o755); err != nil {
		return nil, err
	}
	return &SidecarBatch{s: s, id: id, owner: sh.Owner, dir: dir, held: held}, nil
}

// Put stores one sidecar under its archive name. An unknown name, an empty
// body, a tile naming no file in this share, a tile that is not a decodable
// JPEG, and a slug map that is not one are all refused: this is the last place
// that can tell, and what lands here is later served to strangers as
// image/jpeg or answered as a share's links.
func (b *SidecarBatch) Put(name string, data []byte) error {
	if !validSidecarName(name) {
		return ErrNotFound
	}
	if len(data) == 0 {
		return ErrBadRequest
	}
	if slug, ok := thumbSlug(name); ok {
		if !b.held[slug] {
			return ErrNotFound
		}
		if _, err := jpeg.DecodeConfig(bytes.NewReader(data)); err != nil {
			return ErrBadRequest
		}
	}
	if name == linkedSlugsFileName && !validSlugMap(data) {
		return ErrBadRequest
	}
	if err := writeSidecarFile(filepath.Join(b.dir, filepath.FromSlash(name)), data); err != nil {
		return err
	}
	b.wrote++
	return nil
}

// Close wakes the watchers once, if anything was written.
func (b *SidecarBatch) Close() {
	if b.wrote > 0 {
		// A sidecar is share-level state a replica needs to learn about, the
		// same way a poster is.
		b.s.changed(b.owner, b.id, false)
	}
	b.wrote = 0
}

// writeSidecarFile is tmp + rename with NO fsync, unlike fsatomic.Write, and
// it is the ONE writer behind SidecarBatch so its kinds cannot end up with
// different durability depending on which route wrote them.
//
// The rename is what makes a replace atomic, so a reader mid-write still sees
// a whole file; the fsync only buys durability across a power loss, and every
// sidecar is derived from a file the share still holds. It is measurable at
// this scale: a gallery writes one tile per photo, and an fsync each is about
// 6 ms on APFS, which is nine seconds of a 1,500-photo gallery spent
// guaranteeing bytes nobody would miss.
func writeSidecarFile(path string, data []byte) error {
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
