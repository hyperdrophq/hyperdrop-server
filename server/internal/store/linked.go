package store

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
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
	// The stored entries stay; the walk lands beside them. Sizes count
	// everything the share lists, so a reader sees the share's size; the
	// index row counts stored bytes alone (rowFor), which is what quota is.
	stored := sh.StoredFiles()
	sh.Files = stored
	sh.FileCount, sh.TotalBytes, sh.Truncated = len(stored), 0, false
	for _, f := range stored {
		if !f.Pending {
			sh.TotalBytes += f.Size
		}
	}
	entries, truncated, ok := s.walkSources(sh, max)
	if !ok {
		sh.SourceMissing = true
		return
	}
	// A stored file shadows a linked entry of its relpath: OpenFile serves
	// the upload for that path, so the listing names it once, as the upload.
	// (The source gained a file of the name after the upload, or a source
	// holding the name was added over it.)
	if len(stored) > 0 {
		storedPaths := make(map[string]bool, len(stored))
		for _, f := range stored {
			storedPaths[f.Path] = true
		}
		kept := entries[:0]
		for _, e := range entries {
			if !storedPaths[e.Rel] {
				kept = append(kept, e)
			}
		}
		entries = kept
	}
	slugs, err := s.slugsFor(sh.ID, entries)
	if err != nil {
		sh.SourceMissing = true
		return
	}
	files := make([]FileEntry, 0, len(stored)+len(entries))
	files = append(files, stored...)
	for _, e := range entries {
		at := e.ModTime.UTC().Truncate(time.Second)
		files = append(files, FileEntry{Path: e.Rel, Size: e.Size, Slug: slugs[e.Rel], Linked: true,
			Mime: mimetype.ByName(path.Base(e.Rel)), CommittedAt: &at})
		sh.TotalBytes += e.Size
	}
	sh.Files = files
	sh.FileCount = len(files)
	sh.Truncated = truncated
}

// AlignLinkedSlugs moves a one-folder share's slug map between its bare and
// its prefixed form to match what the share is ABOUT to be, so a link
// copied before the share gained an upload or a second source still serves
// the same file after. Called under the share lock by the writes that
// change the answer to LinkedPrefixed: an upload's commit, and a change of
// sources. `prefixed` is the state the share will be in after the write.
func (s *Store) alignLinkedSlugs(id string, sh Share, prefixed bool) error {
	sources := sh.SourceList()
	if len(sources) != 1 {
		return nil // several sources are always prefixed, and were from the start
	}
	roots := s.LinkedRoots()
	if roots == nil {
		return nil
	}
	root, sub, err := roots.Open(sources[0])
	if err != nil {
		return nil
	}
	st, err := root.Stat(sub)
	root.Close()
	if err != nil || !st.IsDir() {
		return nil // a file source lists as its own name either way
	}
	base := path.Base(sources[0]) + "/"
	m, err := s.readSlugMap(id)
	if err != nil {
		return err
	}
	moved := map[string]string{}
	changed := false
	for rel, slug := range m.Slugs {
		key := rel
		if prefixed && !strings.HasPrefix(rel, base) {
			key = base + rel
		} else if !prefixed && strings.HasPrefix(rel, base) {
			key = strings.TrimPrefix(rel, base)
		}
		if key != rel {
			changed = true
		}
		moved[key] = slug
	}
	if !changed {
		return nil
	}
	b, err := json.Marshal(slugMap{Slugs: moved})
	if err != nil {
		return err
	}
	return writeFileSync(filepath.Join(s.shareDir(id), linkedSlugsFileName), b)
}

// PrepareUploadInto is the upload's hook before its first byte lands in a
// linked share. A single-source share stays flat when it gains uploads and
// several sources were prefixed from the start, so there is nothing to
// realign; the hook stays for the callers and in case a future layout needs
// it again.
func (s *Store) PrepareUploadInto(id string) error {
	return nil
}

// UploadCollidesWithSource reports whether an upload at rel would list on
// top of, or beneath, something a source serves live: rel names an entry the
// source holds (a file or a folder) exactly, or a proper prefix of rel is a
// file the source holds, which can have nothing below it. A folder the source
// holds is not taken on its own: an upload inside it lists beside the folder's
// own files, the way it does inside a stored folder. In a prefixed share
// (several sources) rel's first segment picks the source by its base name and
// the rest is the path inside it; a name no source has is free at the top
// level. A single source is the whole of rel. A file source serves only its
// base name, so that name and anything below it are taken. A hidden segment
// is never served by the walk, so it collides with nothing here.
func (s *Store) UploadCollidesWithSource(sh Share, rel string) bool {
	sources := sh.SourceList()
	if len(sources) == 0 || rel == "" || linked.Hidden(rel) {
		return false
	}
	roots := s.LinkedRoots()
	if roots == nil {
		return false
	}
	source, inner := sources[0], rel
	if sh.LinkedPrefixed() {
		head, rest, _ := strings.Cut(rel, "/")
		source = ""
		for _, src := range sources {
			if path.Base(src) == head {
				source, inner = src, rest
				break
			}
		}
		if source == "" {
			return false
		}
		if inner == "" {
			return true // the source's own listing name, folder or file
		}
	}
	root, sub, err := roots.Open(source)
	if err != nil {
		return false
	}
	defer root.Close()
	st, err := root.Stat(sub)
	if err != nil {
		return false
	}
	if !st.IsDir() {
		if sh.LinkedPrefixed() {
			return true // below a file source's name
		}
		base := path.Base(sub)
		return inner == base || strings.HasPrefix(inner, base+"/")
	}
	// Down the path one segment at a time: a prefix the source does not have
	// means nothing of rel's exists below it, a prefix that is a file is
	// taken along with everything under it, and the whole path existing is
	// taken whatever it is.
	segs := strings.Split(inner, "/")
	for i := range segs {
		st, err := root.Stat(path.Join(sub, strings.Join(segs[:i+1], "/")))
		if err != nil {
			return false
		}
		if i == len(segs)-1 || !st.IsDir() {
			return true
		}
	}
	return false
}

// walkSources walks every source of a linked share within one budget. In a
// prefixed share (LinkedPrefixed) each folder's entries sit under the
// folder's base name and a file source lists as itself; a share that is one
// bare folder lists its entries bare, as it always did. A source that cannot be read is skipped the way an
// unreadable subfolder is; only NO source readable answers false, which is
// what marks the share SourceMissing.
func (s *Store) walkSources(sh *Share, max int) ([]linked.Entry, bool, bool) {
	roots := s.LinkedRoots()
	if roots == nil {
		return nil, false, false
	}
	var out []linked.Entry
	truncated, readable := false, false
	prefixed := sh.LinkedPrefixed()
	for _, source := range sh.SourceList() {
		if len(out) >= max {
			truncated = true
			break
		}
		root, sub, err := roots.Open(source)
		if err != nil {
			continue
		}
		st, err := root.Stat(sub)
		if err != nil {
			root.Close()
			continue
		}
		entries, more, err := linked.Walk(root, sub, max-len(out))
		root.Close()
		if err != nil {
			continue
		}
		readable = true
		truncated = truncated || more
		if prefixed && st.IsDir() {
			base := path.Base(source)
			for i := range entries {
				entries[i].Rel = base + "/" + entries[i].Rel
			}
		}
		out = append(out, entries...)
	}
	return out, truncated, readable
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
	stored := false
	for _, e := range sh.Files {
		if !e.Linked && e.Path == relPath {
			stored = true
			break
		}
	}
	if sh.Linked() && !stored {
		// In a prefixed share the relpath's first segment names the source
		// (its base name) and the rest is the path inside it; in a bare
		// one-folder share the whole relpath is inside the one source.
		source, rel := sh.Source, relPath
		if sh.LinkedPrefixed() {
			head, rest, _ := strings.Cut(relPath, "/")
			source = ""
			for _, src := range sh.Sources {
				if path.Base(src) == head {
					source, rel = src, rest
					break
				}
			}
			if source == "" {
				return nil, nil, os.ErrNotExist
			}
		}
		roots := s.LinkedRoots()
		if roots == nil {
			return nil, nil, os.ErrNotExist
		}
		root, sub, err := roots.Open(source)
		if err != nil {
			return nil, nil, os.ErrNotExist
		}
		defer root.Close()
		st, err := root.Stat(sub)
		if err != nil {
			return nil, nil, os.ErrNotExist
		}
		target := path.Join(sub, rel)
		// A source that is one FILE lists under its base name, which is the
		// only relpath it can serve, hidden or not: naming it is what the
		// share is for.
		if !st.IsDir() {
			if sh.LinkedPrefixed() {
				if rel != "" {
					return nil, nil, os.ErrNotExist
				}
			} else if relPath != path.Base(sub) {
				return nil, nil, os.ErrNotExist
			}
			target = sub
		} else if rel == "" || linked.Hidden(rel) {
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
