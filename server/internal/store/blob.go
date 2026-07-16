// Content-addressed blob storage: every committed file's bytes live once at
// <dataDir>/blobs/<hash[:2]>/<hash> and share paths are hardlinks to it, so
// duplicate uploads cost no extra disk. A blob whose nlink drops to 1 (only
// the blobs/ entry left) is garbage-collected.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *Store) blobPath(hash string) string {
	return filepath.Join(s.dataDir, "blobs", hash[:2], hash)
}

// linkInto hardlinks src at dst, atomically replacing whatever was there
// (plain link would EEXIST on re-upload).
func linkInto(src, dst string) error {
	tmp := dst + ".lnk"
	os.Remove(tmp)
	if err := os.Link(src, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// commitPart replaces the old rename-into-place: the completed .part is
// hashed, folded into the blob store (or dropped in favor of an existing
// identical blob), and hardlinked at final. Returns the content hash.
func (s *Store) commitPart(part, final string) (string, error) {
	hash, err := hashFile(part)
	if err != nil {
		return "", err
	}
	s.blobMu.Lock()
	defer s.blobMu.Unlock()
	blob := s.blobPath(hash)
	if err := os.MkdirAll(filepath.Dir(blob), 0o755); err != nil {
		return "", err
	}
	// EEXIST = a concurrent or earlier upload of identical content won; use its blob.
	if err := os.Link(part, blob); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	if err := linkInto(blob, final); err != nil {
		return "", err
	}
	os.Remove(part)
	return hash, nil
}

// GCBlobs removes blobs no share references anymore (nlink == 1: only the
// blobs/ entry itself). Serialized against commitPart/LinkExisting so a blob
// can't vanish between an existence check and a link.
func (s *Store) GCBlobs() (int, error) {
	s.blobMu.Lock()
	defer s.blobMu.Unlock()
	n := 0
	root := filepath.Join(s.dataDir, "blobs")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil // no blobs yet
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink == 1 {
			if os.Remove(p) == nil {
				n++
			}
		}
		return nil
	})
	return n, err
}
