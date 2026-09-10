package store

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"time"

	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/mimetype"
)

// Linked shares: a share whose content is a folder or file already on the
// server's own disk (see Share.Source). It stores no bytes, keeps no entries
// log and charges its owner no quota; its file list is a walk of the source
// taken on every read, and its slugs live in one sidecar so a link outlives
// the file vanishing and coming back.

const linkedSlugsFileName = "slugs.json"

// SetLinkedRoots installs the roots linked shares read from. nil disables
// linked shares: every one of them reads as SourceMissing.
func (s *Store) SetLinkedRoots(r *linked.Roots) { s.linkedRoots.Store(r) }

// LinkedRoots answers the installed roots, nil when none are configured.
func (s *Store) LinkedRoots() *linked.Roots { return s.linkedRoots.Load() }

// slugMap is the on-disk shape of slugs.json: relpath to slug. A relpath
// keeps its slug for the life of the share, so a file that vanishes and
// returns serves under the same link.
type slugMap struct {
	Slugs map[string]string `json:"slugs"`
}

// validSlugMap reports whether data is a slug map a linked share could have
// written: at least one pair, every key a relpath the walk can produce, every
// value a slug a link can name. It is what a restore and a migration hand
// over, and the share serves whatever it says, so it is checked like a tile
// is. An empty map is refused because the store never writes one: it would
// replace a share's links with nothing.
func validSlugMap(data []byte) bool {
	var m slugMap
	if err := json.Unmarshal(data, &m); err != nil {
		return false
	}
	if len(m.Slugs) == 0 {
		return false
	}
	for rel, slug := range m.Slugs {
		if !ValidRelPath(rel) || !ValidSlug(slug) {
			return false
		}
	}
	return true
}

func (s *Store) readSlugMap(id string) (slugMap, error) {
	var m slugMap
	b, err := os.ReadFile(filepath.Join(s.shareDir(id), linkedSlugsFileName))
	if errors.Is(err, fs.ErrNotExist) {
		return slugMap{Slugs: map[string]string{}}, nil
	}
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, err
	}
	if m.Slugs == nil {
		m.Slugs = map[string]string{}
	}
	return m, nil
}

// fillLinked replaces sh.Files with the live walk of a linked share's
// source. Ordinary shares pass through untouched. A source that cannot be
// walked marks the share SourceMissing with an empty list rather than
// failing the read: the share still exists and its owner needs to see it.
//
// FileCount and TotalBytes cover the entries the walk RETURNED, which for a
// capped read is the window rather than the whole folder; Truncated is what
// says more exist. Totalling the rest would mean the full walk the cap
// refuses to pay for.
func (s *Store) fillLinked(sh *Share, max int) {
	if !sh.Linked() {
		return
	}
	sh.Files = []FileEntry{}
	sh.FileCount, sh.TotalBytes, sh.Truncated = 0, 0, false
	roots := s.LinkedRoots()
	root, sub, err := roots.Open(sh.Source)
	if err != nil {
		sh.SourceMissing = true
		return
	}
	defer root.Close()
	entries, truncated, err := linked.Walk(root, sub, max)
	if err != nil {
		sh.SourceMissing = true
		return
	}
	slugs, err := s.slugsFor(sh.ID, entries)
	if err != nil {
		sh.SourceMissing = true
		return
	}
	files := make([]FileEntry, 0, len(entries))
	for _, e := range entries {
		at := e.ModTime.UTC().Truncate(time.Second)
		files = append(files, FileEntry{Path: e.Rel, Size: e.Size, Slug: slugs[e.Rel],
			Mime: mimetype.ByName(path.Base(e.Rel)), CommittedAt: &at})
		sh.TotalBytes += e.Size
	}
	sh.Files = files
	sh.FileCount = len(files)
	sh.Truncated = truncated
}

// slugsFor answers a slug for every walked relpath, minting and persisting
// the missing ones under the share lock. The fast path reads without the
// lock; only a walk that saw a new file takes it, and re-reads first so two
// concurrent readers cannot mint two slugs for one path.
func (s *Store) slugsFor(id string, entries []linked.Entry) (map[string]string, error) {
	m, err := s.readSlugMap(id)
	if err != nil {
		return nil, err
	}
	missing := false
	for _, e := range entries {
		if _, ok := m.Slugs[e.Rel]; !ok {
			missing = true
			break
		}
	}
	if !missing {
		return m.Slugs, nil
	}
	if s.ReadOnly() {
		// A migration cutover keeps SERVING while it stops accepting writes.
		// The walk still owes a slug per file, so mint into the copy in hand
		// and persist nothing.
		for _, e := range entries {
			if _, ok := m.Slugs[e.Rel]; !ok {
				m.Slugs[e.Rel] = NewUUID()
			}
		}
		return m.Slugs, nil
	}
	unlock := s.lockShare(id)
	defer unlock()
	if m, err = s.readSlugMap(id); err != nil {
		return nil, err
	}
	for _, e := range entries {
		if _, ok := m.Slugs[e.Rel]; !ok {
			m.Slugs[e.Rel] = NewUUID()
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if err := writeFileSync(filepath.Join(s.shareDir(id), linkedSlugsFileName), b); err != nil {
		return nil, err
	}
	return m.Slugs, nil
}

// OpenFile opens one of a share's files for serving. A stored share opens
// its blob hardlink; a linked share opens through the os.Root of its source
// root, which refuses any symlink that would leave that root. Anything that
// is not a regular file, any path holding a segment the walk hides, and any
// invalid path answer os.ErrNotExist.
func (s *Store) OpenFile(sh Share, relPath string) (*os.File, os.FileInfo, error) {
	if !ValidRelPath(relPath) {
		return nil, nil, os.ErrNotExist
	}
	var f *os.File
	if sh.Linked() {
		root, sub, err := s.LinkedRoots().Open(sh.Source)
		if err != nil {
			return nil, nil, os.ErrNotExist
		}
		defer root.Close()
		st, err := root.Stat(sub)
		if err != nil {
			return nil, nil, os.ErrNotExist
		}
		target := path.Join(sub, relPath)
		// A source that is one FILE lists under its base name, which is the
		// only relpath it can serve, hidden or not: naming it is what the
		// share is for.
		if !st.IsDir() {
			if relPath != path.Base(sub) {
				return nil, nil, os.ErrNotExist
			}
			target = sub
		} else if linked.Hidden(relPath) {
			return nil, nil, os.ErrNotExist
		}
		// The TYPE is settled before the open, not after: opening a FIFO
		// blocks until somebody writes to it, which would hang the request.
		tst, err := root.Stat(target)
		if err != nil || !tst.Mode().IsRegular() {
			return nil, nil, os.ErrNotExist
		}
		if f, err = root.Open(target); err != nil {
			return nil, nil, os.ErrNotExist
		}
	} else {
		abs, err := s.FilePath(sh.ID, relPath)
		if err != nil {
			return nil, nil, err
		}
		if f, err = os.Open(abs); err != nil {
			return nil, nil, err
		}
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, nil, os.ErrNotExist
	}
	return f, fi, nil
}
