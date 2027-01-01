package sharefs

import (
	"bytes"
	"errors"
	"image/jpeg"
	"io/fs"
	"os"
	"path/filepath"
)

// SetPoster stores or replaces the share's link-preview image together with
// the note naming the entry it is taken from (sourceSlug, "" for a poster that
// names no entry), a sidecar beside the files rather than one of them: it
// takes no slug, no listing row and no zip entry. Bounded by SidecarMaxBytes, and
// only a decodable JPEG lands, because what lands here
// is served to strangers as image/jpeg, on the app origin as well as the file
// origin. A refused image changes neither file.
//
// The note is written before the image, and both under the share's poster
// lock, which RemovePoster holds too: an image never lands beside an older
// poster's note, nor beside no note after a removal ran between the two writes.
func (f *FS) SetPoster(id, owner, sourceSlug string, data []byte) error {
	if len(data) == 0 || len(data) > SidecarMaxBytes {
		return ErrBadRequest
	}
	if _, err := jpeg.DecodeConfig(bytes.NewReader(data)); err != nil {
		return ErrBadRequest
	}
	if sourceSlug != "" && !ValidSlug(sourceSlug) {
		return ErrBadRequest
	}
	defer f.lockPoster(id)()
	// What it adds to the disk spends owner's quota (SidecarRoom), and it is
	// admitted against owner's room above the disk reserve like any other write.
	hold, err := f.AdmitWrite(id, owner, int64(len(data)))
	if err != nil {
		return err
	}
	defer hold.Release()
	release := f.rlockShare(id)
	defer release()
	root, err := f.ensureRoot(id)
	if err != nil {
		return err
	}
	defer root.Close()
	delta, err := f.admitSidecar(root, id, owner, posterFileName, int64(len(data)))
	if err != nil {
		return err
	}
	if err := f.writePosterSource(root, sourceSlug); err != nil {
		return err
	}
	if err := f.replaceFile(root, posterFileName, data, false); err != nil {
		return err
	}
	f.noteSidecar(id, owner, delta)
	f.notePoster(id, true)
	return nil
}

// lockPoster takes the share's poster lock, which covers the image and its
// note as one: every writer of either holds it, so replaceFile's
// deterministic temporary names never interleave and the pair changes
// together. Returns the unlock func.
func (f *FS) lockPoster(id string) func() {
	return f.lockPath(id, posterFileName)
}

// Poster returns the stored preview image, or ErrNoPoster.
func (f *FS) Poster(id string) ([]byte, error) {
	root, err := f.root(id)
	if errors.Is(err, ErrNotFound) {
		return nil, ErrNoPoster
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	data, err := readSidecar(root, posterFileName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoPoster
	}
	return data, err
}

// HasPoster reports whether a preview image is stored, without reading it,
// which a listing page asks of every row. Once the process has recounted
// every share (PostersKnown) the answer is the set SetPoster, RemovePoster
// and the recount keep, with no read of the disk: on a volume larger than
// the file cache a row's lstat is a disk read, and a page asks 500. Until
// then it is one lstat of the poster's path, with no open of the share's
// directory. The last component is not followed, so only a regular file
// counts.
func (f *FS) HasPoster(id string) bool {
	if f.postersKnown.Load() {
		f.posterMu.RLock()
		_, ok := f.posters[id]
		f.posterMu.RUnlock()
		return ok
	}
	return f.posterOnDisk(id)
}

// posterOnDisk reads whether share id holds a poster from the disk.
func (f *FS) posterOnDisk(id string) bool {
	dir, err := f.ShareDir(id)
	if err != nil {
		return false
	}
	fi, err := os.Lstat(filepath.Join(dir, posterFileName))
	return err == nil && fi.Mode().IsRegular() && fi.Size() > 0
}

// notePoster records that share id holds a poster, or holds none. Its
// callers hold the share's poster lock, so the set follows the disk in the
// order the disk changed.
func (f *FS) notePoster(id string, held bool) {
	f.posterMu.Lock()
	defer f.posterMu.Unlock()
	if !held {
		delete(f.posters, id)
		return
	}
	if f.posters == nil {
		f.posters = map[string]struct{}{}
	}
	f.posters[id] = struct{}{}
}

// PostersKnown records that every share has been recounted (RecountSidecars)
// since this process started, so the set of shares holding a poster is
// complete and HasPoster answers from it.
func (f *FS) PostersKnown() { f.postersKnown.Store(true) }

// RemovePoster deletes the preview image and the note naming the entry it was
// taken from. A share with no poster, or no directory, is not an error.
func (f *FS) RemovePoster(id string) error {
	defer f.lockPoster(id)()
	release := f.rlockShare(id)
	defer release()
	root, err := f.root(id)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	size := regularSize(root, posterFileName)
	if err := root.Remove(posterFileName); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f.noteSidecar(id, "", -size)
	f.notePoster(id, false)
	return f.writePosterSource(root, "")
}
