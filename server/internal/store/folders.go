package store

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"hyperdrop/server/internal/linked"
)

// MaxFolders is how many explicit folder records one share may hold. The
// list lives in meta.json, which every share-level write rewrites whole, so
// it is bounded the way the entries log is not.
const MaxFolders = 1000

// ErrTooManyFolders refuses a folder record past MaxFolders.
var ErrTooManyFolders = fmt.Errorf("%w: too many folders", ErrBadRequest)

// ErrFolderNotEmpty refuses removing a folder record while a stored file
// sits at or beneath it. Nothing here deletes files.
var ErrFolderNotEmpty = errors.New("folder not empty")

// validFolders is the record check every write path runs: each folder is a
// clean relative path, and the list is within the cap.
func validFolders(id string, folders []string) error {
	if len(folders) > MaxFolders {
		return fmt.Errorf("%w: share %q holds %d folders, the cap is %d", ErrBadRequest, id, len(folders), MaxFolders)
	}
	for _, d := range folders {
		if !ValidRelPath(d) {
			return fmt.Errorf("%w: share %q folder %q is not a relative path", ErrBadRequest, id, d)
		}
	}
	return nil
}

// AddFolder records one explicit folder. Refused with ErrPathTaken when the
// path is a stored file, sits beneath a stored file, or is a folder that
// already exists, explicitly or because a file or an explicit folder sits
// beneath it. Parents are not recorded: a record at a/b makes a an implied
// folder exactly as a file at a/b/c would. Linked entries are the caller's
// to refuse: this method sees stored entries only.
func (s *Store) AddFolder(id, rel string) (Share, error) {
	if !ValidRelPath(rel) {
		return Share{}, fmt.Errorf("%w: %q", ErrBadPath, rel)
	}
	defer s.lockShare(id)()
	sh, err := s.getRaw(id)
	if err != nil {
		return Share{}, err
	}
	for _, f := range sh.Files {
		if linked.Under(rel, f.Path) {
			return Share{}, fmt.Errorf("%w: %s is a file", ErrPathTaken, f.Path)
		}
		if linked.Under(f.Path, rel) {
			return Share{}, fmt.Errorf("%w: folder %s exists", ErrPathTaken, rel)
		}
	}
	for _, d := range sh.Folders {
		if linked.Under(d, rel) {
			return Share{}, fmt.Errorf("%w: folder %s exists", ErrPathTaken, rel)
		}
	}
	if len(sh.Folders) >= MaxFolders {
		return Share{}, ErrTooManyFolders
	}
	sh.Folders = append(sh.Folders, rel)
	sort.Strings(sh.Folders)
	sh.markModified(time.Now())
	if err := s.writeMeta(id, sh); err != nil {
		return Share{}, err
	}
	return sh, nil
}

// RemoveFolder removes the explicit records at rel and beneath rel/.
// Refused with ErrFolderNotEmpty while any stored file sits at or beneath
// rel; ErrNotFound when no record is there.
func (s *Store) RemoveFolder(id, rel string) (Share, error) {
	if !ValidRelPath(rel) {
		return Share{}, fmt.Errorf("%w: %q", ErrBadPath, rel)
	}
	defer s.lockShare(id)()
	sh, err := s.getRaw(id)
	if err != nil {
		return Share{}, err
	}
	for _, f := range sh.Files {
		if linked.Under(f.Path, rel) {
			return Share{}, fmt.Errorf("%w: %s", ErrFolderNotEmpty, rel)
		}
	}
	kept := make([]string, 0, len(sh.Folders))
	for _, d := range sh.Folders {
		if !linked.Under(d, rel) {
			kept = append(kept, d)
		}
	}
	if len(kept) == len(sh.Folders) {
		return Share{}, fmt.Errorf("%w: folder %q", ErrNotFound, rel)
	}
	sh.Folders = kept
	sh.markModified(time.Now())
	if err := s.writeMeta(id, sh); err != nil {
		return Share{}, err
	}
	return sh, nil
}
