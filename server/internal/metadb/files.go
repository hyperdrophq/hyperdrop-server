package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"hyperdrop/server/internal/dropid"
)

// CommitInput is what dropfs.Commit learned about the staged bytes plus who
// is committing. Anonymous marks the public catch PUT, which is capped by
// the drop's own limits as well as the owner's.
type CommitInput struct {
	DropID, Path  string
	Size          int64
	SHA256, Mime  string
	UploadSession string
	Anonymous     bool
}

// dropHead is the part of a drop the write paths consult before touching files.
type dropHead struct {
	owner    string
	catch    bool
	closed   bool
	maxBytes int64
	maxFiles int
	bytes    int64
	files    int
}

func readHead(tx *sql.Tx, id string) (dropHead, error) {
	if !dropid.ValidID(id) {
		return dropHead{}, ErrNotFound
	}
	var h dropHead
	err := tx.QueryRow(`SELECT owner, catch, closed, max_bytes, max_files, bytes, files FROM drops WHERE id = ?`, id).
		Scan(&h.owner, &h.catch, &h.closed, &h.maxBytes, &h.maxFiles, &h.bytes, &h.files)
	if errors.Is(err, sql.ErrNoRows) {
		return dropHead{}, ErrNotFound
	}
	return h, err
}

func touch(tx *sql.Tx, id string, now time.Time) error {
	_, err := tx.Exec(`UPDATE drops SET modified_at = ? WHERE id = ?`, toNS(now), id)
	return err
}

func scanFile(tx *sql.Tx, dropID, path string) (File, error) {
	var f File
	var sha sql.NullString
	var ca, aa sql.NullInt64
	err := tx.QueryRow(`SELECT path, slug, size, sha256, mime, pending, committed_at, added_at, upload_session
		FROM files WHERE drop_id = ? AND path = ?`, dropID, path).
		Scan(&f.Path, &f.Slug, &f.Size, &sha, &f.Mime, &f.Pending, &ca, &aa, &f.UploadSession)
	if errors.Is(err, sql.ErrNoRows) {
		return File{}, ErrNotFound
	}
	f.SHA256 = sha.String
	f.CommittedAt, f.AddedAt = fromNSPtr(ca), fromNSPtr(aa)
	return f, err
}

// DeclareFile adds a pending entry (an early link) to an existing drop. A
// path that already exists keeps its slug and its bytes; only a missing path
// gets a row.
func (db *DB) DeclareFile(dropID, path string, size int64) (f File, err error) {
	if !dropid.ValidRelPath(path) || size < 0 {
		return File{}, fmt.Errorf("%w: declare %q", ErrBadRequest, path)
	}
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, dropID)
		if err != nil {
			return err
		}
		if f, err = scanFile(tx, dropID, path); err == nil {
			return nil
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO files(drop_id, path, slug, size, pending) VALUES(?, ?, ?, ?, 1)`, dropID, path, newSlug(), size); err != nil {
			return err
		}
		if err := recordChange(tx, h.owner, dropID, false, time.Now()); err != nil {
			return err
		}
		f, err = scanFile(tx, dropID, path)
		return err
	})
	return
}

// checkLimits applies the owner's per-drop cap and quota, and for an
// anonymous catch upload the link's own caps, given the drop's counters
// before the commit and the size the path held before (0 for a new path).
func checkLimits(tx *sql.Tx, h dropHead, in CommitInput, oldSize int64, newPath bool) error {
	if in.Anonymous {
		if !h.catch {
			return fmt.Errorf("%w: not a catch", ErrBadRequest)
		}
		if h.closed {
			return fmt.Errorf("%w: catch is closed", ErrConflict)
		}
		if h.maxBytes > 0 && h.bytes-oldSize+in.Size > h.maxBytes {
			return fmt.Errorf("%w: this link accepts %d bytes in total", ErrCatchFull, h.maxBytes)
		}
		if newPath && h.maxFiles > 0 && h.files+1 > h.maxFiles {
			return fmt.Errorf("%w: this link accepts %d files", ErrCatchFull, h.maxFiles)
		}
	}
	var quota, maxDrop int64
	if err := tx.QueryRow(`SELECT quota_bytes, max_drop_bytes FROM users WHERE username = ?`, h.owner).Scan(&quota, &maxDrop); err != nil {
		return err
	}
	newTotal := h.bytes - oldSize + in.Size
	if maxDrop > 0 && newTotal > maxDrop {
		return fmt.Errorf("%w: this drop would be %d bytes and the limit for the account is %d per drop", ErrDropTooBig, newTotal, maxDrop)
	}
	if quota > 0 {
		var used int64
		if err := tx.QueryRow(`SELECT coalesce((SELECT bytes FROM owner_stats WHERE owner = ?), 0)`, h.owner).Scan(&used); err != nil {
			return err
		}
		if used-oldSize+in.Size > quota {
			return fmt.Errorf("%w: the account's quota is %d bytes", ErrQuota, quota)
		}
	}
	return nil
}

// CommitFile records that the bytes for one path are in place. An existing
// row (pending or committed) keeps its slug and addedAt; a new path gets
// both. The caller has already renamed the staged part into files/.
func (db *DB) CommitFile(in CommitInput) (f File, err error) {
	if !dropid.ValidRelPath(in.Path) || in.Size < 0 {
		return File{}, fmt.Errorf("%w: commit %q", ErrBadRequest, in.Path)
	}
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, in.DropID)
		if err != nil {
			return err
		}
		old, err := scanFile(tx, in.DropID, in.Path)
		newPath := errors.Is(err, ErrNotFound)
		if err != nil && !newPath {
			return err
		}
		var oldSize int64
		if !newPath && !old.Pending {
			oldSize = old.Size
		}
		if err := checkLimits(tx, h, in, oldSize, newPath); err != nil {
			return err
		}
		now := time.Now()
		ns := toNS(now)
		if newPath {
			_, err = tx.Exec(`INSERT INTO files(drop_id, path, slug, size, sha256, mime, pending, committed_at, added_at, upload_session)
				VALUES(?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`, in.DropID, in.Path, newSlug(), in.Size, in.SHA256, in.Mime, ns, ns, in.UploadSession)
		} else {
			added := toNSPtr(old.AddedAt)
			if added == nil {
				added = ns
			}
			_, err = tx.Exec(`UPDATE files SET size = ?, sha256 = ?, mime = ?, pending = 0, committed_at = ?, added_at = ?, upload_session = ?
				WHERE drop_id = ? AND path = ?`, in.Size, in.SHA256, in.Mime, ns, added, in.UploadSession, in.DropID, in.Path)
		}
		if err != nil {
			return err
		}
		if err := touch(tx, in.DropID, now); err != nil {
			return err
		}
		if err := recordChange(tx, h.owner, in.DropID, false, now); err != nil {
			return err
		}
		f, err = scanFile(tx, in.DropID, in.Path)
		return err
	})
	return
}

// RemoveFiles deletes rows; the caller removes the bytes afterwards. Every
// path must exist, or nothing is removed.
func (db *DB) RemoveFiles(dropID string, paths []string) (d Drop, err error) {
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, dropID)
		if err != nil {
			return err
		}
		for _, p := range paths {
			res, err := tx.Exec(`DELETE FROM files WHERE drop_id = ? AND path = ?`, dropID, p)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return fmt.Errorf("%w: %s", ErrNotFound, p)
			}
			if _, err := tx.Exec(`DELETE FROM gallery WHERE drop_id = ? AND slug NOT IN (SELECT slug FROM files WHERE drop_id = ?)`, dropID, dropID); err != nil {
				return err
			}
		}
		now := time.Now()
		if err := touch(tx, dropID, now); err != nil {
			return err
		}
		if err := recordChange(tx, h.owner, dropID, false, now); err != nil {
			return err
		}
		d, err = scanDrop(tx, dropID, 0)
		return err
	})
	return
}

// ResolveSlug answers the public routes: which stored file a slug names.
func (db *DB) ResolveSlug(dropID, slug string) (f File, err error) {
	if !dropid.ValidID(dropID) {
		return File{}, ErrNotFound
	}
	err = db.read(func(tx *sql.Tx) error {
		var path string
		err := tx.QueryRow(`SELECT path FROM files WHERE drop_id = ? AND slug = ?`, dropID, slug).Scan(&path)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		f, err = scanFile(tx, dropID, path)
		return err
	})
	return
}
