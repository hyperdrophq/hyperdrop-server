package dropfs

import (
	"errors"
	"io/fs"
)

// SetPoster stores or replaces the drop's link-preview image, a sidecar
// beside the files rather than one of them: it takes no slug, no listing
// row, no zip entry and no quota byte. Bounded by SidecarMaxBytes so a
// client cannot fill a drop directory with something no quota accounts for.
func (f *FS) SetPoster(id string, data []byte) error {
	if f.ReadOnly() {
		return ErrReadOnly
	}
	if len(data) == 0 || len(data) > SidecarMaxBytes {
		return ErrBadRequest
	}
	// Two writers of the poster would otherwise interleave through
	// writeAtomic's deterministic temporary name.
	defer f.lockPath(id, posterFileName)()
	release := f.rlockDrop(id)
	defer release()
	root, err := f.ensureRoot(id)
	if err != nil {
		return err
	}
	defer root.Close()
	return writeAtomic(root, posterFileName, data)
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
	data, err := root.ReadFile(posterFileName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoPoster
	}
	return data, err
}

// HasPoster reports whether a preview image is stored, without reading it.
func (f *FS) HasPoster(id string) bool {
	root, err := f.root(id)
	if err != nil {
		return false
	}
	defer root.Close()
	fi, err := root.Stat(posterFileName)
	return err == nil && fi.Size() > 0
}

// RemovePoster forgets the preview image, best effort.
func (f *FS) RemovePoster(id string) {
	root, err := f.root(id)
	if err != nil {
		return
	}
	defer root.Close()
	root.Remove(posterFileName)
}
