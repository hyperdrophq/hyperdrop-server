package sharefs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hyperdrop/server/internal/shareid"
)

// validHash guards every path built from a caller-supplied hash: 64
// lowercase hex characters, which cannot hold a separator or a dot segment.
func validHash(hash string) bool {
	if len(hash) != 64 {
		return false
	}
	for i := 0; i < len(hash); i++ {
		c := hash[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// validOwnerSegment guards every staging path built from an account name.
func validOwnerSegment(owner string) bool {
	return owner != "" && owner != "." && !strings.ContainsAny(owner, "/\\") && filepath.IsLocal(owner)
}

// incomingPath is where verified content for hash waits; the partial is
// the same path with ".part". Migration staging carries no owner.
func (f *FS) incomingPath(kind, owner, hash string) (string, error) {
	if !validHash(hash) {
		return "", ErrBadHash
	}
	switch kind {
	case KindRestore:
		if !validOwnerSegment(owner) {
			return "", fmt.Errorf("%w: bad owner %q", ErrBadRequest, owner)
		}
		return filepath.Join(f.dataDir, kind, owner, hash[:2], hash), nil
	case KindMigrate:
		if owner != "" {
			return "", fmt.Errorf("%w: migration staging takes no owner", ErrBadRequest)
		}
		return filepath.Join(f.dataDir, kind, hash[:2], hash), nil
	}
	return "", fmt.Errorf("%w: unknown staging kind %q", ErrBadRequest, kind)
}

// HasIncoming reports whether verified content for hash is staged.
func (f *FS) HasIncoming(kind, owner, hash string) bool {
	done, err := f.incomingPath(kind, owner, hash)
	if err != nil {
		return false
	}
	fi, err := os.Stat(done)
	return err == nil && fi.Mode().IsRegular()
}

// IncomingOffset reports how many bytes of hash are staged partially: the
// resume point. 0 when nothing partial is staged.
func (f *FS) IncomingOffset(kind, owner, hash string) int64 {
	done, err := f.incomingPath(kind, owner, hash)
	if err != nil {
		return 0
	}
	fi, err := os.Stat(done + ".part")
	if err != nil {
		return 0
	}
	return fi.Size()
}

// StageIncoming appends r to the partial for hash at offset. total is the
// full length, and it is what tells a partial chunk from a finished one:
// the content is hashed and marked complete only once the staged file
// reaches it. A finished file that does not hash to its name is discarded
// so a retry starts clean; a failed copy leaves the partial for the resume.
// Content already complete is a no-op, so a retry after a lost response
// costs nothing.
func (f *FS) StageIncoming(kind, owner, hash string, r io.Reader, offset, total int64) (bool, error) {
	if f.ReadOnly() {
		return false, ErrReadOnly
	}
	done, err := f.incomingPath(kind, owner, hash)
	if err != nil {
		return false, err
	}
	// Staging for one hash is serialized, so a retry that races a verifying
	// call cannot append its remaining bytes into a part already renamed
	// to its final, verified name.
	unlock := f.lockPath("incoming\x00"+kind+"\x00"+owner, hash)
	defer unlock()
	if total <= 0 || offset < 0 || offset > total {
		return false, fmt.Errorf("%w: bad offset %d / total %d", ErrBadRequest, offset, total)
	}
	if f.HasIncoming(kind, owner, hash) {
		return true, nil
	}
	part := done + ".part"
	if err := os.MkdirAll(filepath.Dir(part), 0o755); err != nil {
		return false, err
	}
	f.incomingDirty.Store(true)
	if have := f.IncomingOffset(kind, owner, hash); offset != have {
		return false, fmt.Errorf("%w: have %d, got %d", ErrIncomingOffset, have, offset)
	}
	dst, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return false, err
	}
	n, err := f.copyToFile(dst, io.LimitReader(r, total-offset+1))
	if err != nil {
		return false, err
	}
	if offset+n > total {
		os.Remove(part)
		return false, fmt.Errorf("%w: body exceeds declared total %d", ErrBadRequest, total)
	}
	if offset+n < total {
		return false, nil
	}
	got, err := hashFileAt(part)
	if err != nil {
		return false, err
	}
	if got != hash {
		os.Remove(part)
		return false, ErrIncomingCorrupt
	}
	if err := os.Rename(part, done); err != nil {
		return false, err
	}
	return true, nil
}

// hashFileAt reads a file once and returns its SHA-256.
func hashFileAt(p string) (string, error) {
	fh, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer fh.Close()
	h := sha256.New()
	if _, err := CopyBuffer(h, fh); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// IncomingBytes sums the owner's staged bytes of one kind, partial and
// verified alike: what a restore's admission counts against the quota.
func (f *FS) IncomingBytes(kind, owner string) int64 {
	var dir string
	switch kind {
	case KindRestore:
		if !validOwnerSegment(owner) {
			return 0
		}
		dir = filepath.Join(f.dataDir, kind, owner)
	case KindMigrate:
		dir = filepath.Join(f.dataDir, kind)
	default:
		return 0
	}
	var sum int64
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if fi, err := d.Info(); err == nil {
			sum += fi.Size()
		}
		return nil
	})
	return sum
}

// Adopt copies the verified content for hash into the share as rel, through
// the share's root, staging in parts/ and renaming into files/ exactly as a
// commit does, so a reader never sees a half-copied file and a crash leaves
// a part the stale-part pass reclaims rather than a stray name under
// files/. The staged copy stays: another path may name the same hash, and
// the age sweep reclaims it.
//
// The share's lock is held shared only while the part opens and while the finish
// creates the parent under files/, never across the copy, so a delete of
// the share does not wait for it. A RemoveShare that wins that race unlinks
// the part, the copy finishes into an unlinked inode and the finish fails
// against a directory that is gone.
func (f *FS) Adopt(kind, owner, hash, id, rel string) (int64, error) {
	if f.ReadOnly() {
		return 0, ErrReadOnly
	}
	if !shareid.ValidRelPath(rel) {
		return 0, ErrBadPath
	}
	done, err := f.incomingPath(kind, owner, hash)
	if err != nil {
		return 0, err
	}
	src, err := os.Open(done)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	defer src.Close()
	unlock := f.lockPath(id, rel)
	defer unlock()
	// Anything staged for rel is discarded with the part's open: the
	// adoption replaces it, and its digest and session sidecars describe
	// bytes that are going. None is written for the copy, because the
	// content was verified against its hash on the way into staging.
	root, dst, err := f.stagePart(id, rel)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	n, err := f.copyToFile(dst, f.touching(id, src))
	if err != nil {
		removePart(root, rel)
		return 0, err
	}
	release := f.rlockShare(id)
	defer release()
	final := fileRel(rel)
	if err := root.MkdirAll(filepath.Dir(final), 0o755); err != nil {
		return 0, pathErr(err)
	}
	if err := root.Rename(partRel(rel), final); err != nil {
		return 0, pathErr(err)
	}
	return n, nil
}

// SweepIncoming removes staged files of both kinds older than maxAge and
// collapses emptied directories, reporting how many files went. It asks
// memory first: with no staging recorded since boot and none found at
// boot, it costs no syscalls.
func (f *FS) SweepIncoming(maxAge time.Duration) int {
	if !f.incomingDirty.Load() {
		return 0
	}
	n, live := 0, 0
	for _, kind := range []string{KindRestore, KindMigrate} {
		root := filepath.Join(f.dataDir, kind)
		var dirs []string
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if p != root {
					dirs = append(dirs, p)
				}
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return nil
			}
			if time.Since(fi.ModTime()) > maxAge {
				if os.Remove(p) == nil {
					n++
				}
				return nil
			}
			live++
			return nil
		})
		// Deepest first, so an emptied chain collapses.
		for i := len(dirs) - 1; i >= 0; i-- {
			os.Remove(dirs[i])
		}
		os.Remove(root)
	}
	if live == 0 {
		f.incomingDirty.Store(false)
	}
	return n
}
