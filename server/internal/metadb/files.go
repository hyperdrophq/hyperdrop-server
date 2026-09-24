package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"path"
	"strings"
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
	text     bool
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
	err := tx.QueryRow(`SELECT owner, catch, text, closed, max_bytes, max_files, bytes, files FROM drops WHERE id = ?`, id).
		Scan(&h.owner, &h.catch, &h.text, &h.closed, &h.maxBytes, &h.maxFiles, &h.bytes, &h.files)
	if errors.Is(err, sql.ErrNoRows) {
		return dropHead{}, ErrNotFound
	}
	return h, err
}

// clearDanglingEntry clears an entry naming a path the drop no longer holds,
// so a drop cannot go on claiming it opens a page that is not there.
func clearDanglingEntry(tx *sql.Tx, dropID string) error {
	_, err := tx.Exec(`UPDATE drops SET entry = '' WHERE id = ? AND entry <> ''
		AND entry NOT IN (SELECT path FROM files WHERE drop_id = ?)`, dropID, dropID)
	return err
}

func touch(tx *sql.Tx, id string, now time.Time) error {
	_, err := tx.Exec(`UPDATE drops SET modified_at = ? WHERE id = ?`, toNS(now), id)
	return err
}

const fileCols = `path, slug, size, sha256, mime, pending, committed_at, added_at, upload_session`

// scanFileRow maps one files row selected in fileCols order onto a File.
// extra receives any columns the query selects after them.
func scanFileRow(sc rowScanner, extra ...any) (File, error) {
	var f File
	var sha sql.NullString
	var ca, aa sql.NullInt64
	dest := append([]any{&f.Path, &f.Slug, &f.Size, &sha, &f.Mime, &f.Pending, &ca, &aa, &f.UploadSession}, extra...)
	if err := sc.Scan(dest...); err != nil {
		return File{}, err
	}
	f.SHA256 = sha.String
	f.CommittedAt, f.AddedAt = fromNSPtr(ca), fromNSPtr(aa)
	return f, nil
}

func scanFile(tx *sql.Tx, dropID, path string) (File, error) {
	f, err := scanFileRow(tx.QueryRow(`SELECT `+fileCols+` FROM files WHERE drop_id = ? AND path = ?`, dropID, path))
	if errors.Is(err, sql.ErrNoRows) {
		return File{}, ErrNotFound
	}
	return f, err
}

// File answers one manifest entry, ErrNotFound when the drop does not hold
// that path. The bounded read the upload path wants: an admission check and
// a refused commit each need one row's size and state, and reading the
// whole file table for it would undo the windowed read they gate.
func (db *DB) File(dropID, path string) (f File, err error) {
	if !dropid.ValidID(dropID) || !dropid.ValidRelPath(path) {
		return File{}, ErrNotFound
	}
	err = db.read(func(tx *sql.Tx) error { f, err = scanFile(tx, dropID, path); return err })
	return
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
		now := time.Now()
		if _, err := tx.Exec(`INSERT INTO files(drop_id, path, slug, size, pending, declared_at) VALUES(?, ?, ?, ?, 1, ?)`, dropID, path, newSlug(), size, toNS(now)); err != nil {
			return err
		}
		if err := recordChange(tx, h.owner, dropID, false, now); err != nil {
			return err
		}
		f, err = scanFile(tx, dropID, path)
		return err
	})
	return
}

// checkLimits applies the owner's quota, and for an anonymous catch upload
// the link's own caps, given the drop's counters before the commit and the
// size the path held before (0 for a new path).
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
	var quota int64
	if err := tx.QueryRow(`SELECT quota_bytes FROM users WHERE username = ?`, h.owner).Scan(&quota); err != nil {
		return err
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
		// A hash the caller does not have is NULL, the one value the sha
		// index and the hash walks treat as absent.
		var sha any
		if in.SHA256 != "" {
			sha = in.SHA256
		}
		if newPath {
			_, err = tx.Exec(`INSERT INTO files(drop_id, path, slug, size, sha256, mime, pending, committed_at, added_at, upload_session)
				VALUES(?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`, in.DropID, in.Path, newSlug(), in.Size, sha, in.Mime, ns, ns, in.UploadSession)
		} else {
			added := toNSPtr(old.AddedAt)
			if added == nil {
				added = ns
			}
			_, err = tx.Exec(`UPDATE files SET size = ?, sha256 = ?, mime = ?, pending = 0, committed_at = ?, added_at = ?, upload_session = ?
				WHERE drop_id = ? AND path = ?`, in.Size, sha, in.Mime, ns, added, in.UploadSession, in.DropID, in.Path)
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
// path must exist, or nothing is removed. slugs holds the removed rows'
// slugs in paths order, for the caller to remove the tiles they named.
func (db *DB) RemoveFiles(dropID string, paths []string) (d Drop, slugs []string, err error) {
	err = db.commit(func(tx *sql.Tx) error {
		slugs = slugs[:0]
		h, err := readHead(tx, dropID)
		if err != nil {
			return err
		}
		for _, p := range paths {
			var slug string
			err := tx.QueryRow(`DELETE FROM files WHERE drop_id = ? AND path = ? RETURNING slug`, dropID, p).Scan(&slug)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: %s", ErrNotFound, p)
			}
			if err != nil {
				return err
			}
			slugs = append(slugs, slug)
		}
		if err := pruneGalleryRows(tx, dropID); err != nil {
			return err
		}
		if err := clearDanglingEntry(tx, dropID); err != nil {
			return err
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

func base(p string) string { return path.Base(p) }

// ReplaceEntry commits newPath, gives it oldPath's slug and addedAt, and
// deletes oldPath's row. oldPath == newPath is a no-op.
//
// The donated slug's gallery row goes with the old bytes: its width, height,
// duration and date describe the file that just left the drop, and keeping it
// would hand the new file's link the old one's measurements. The app re-sends
// the new bytes' metadata through PUT /api/drops/{id}/gallery.
func (db *DB) ReplaceEntry(dropID, newPath, oldPath string) (d Drop, err error) {
	if !dropid.ValidRelPath(newPath) || !dropid.ValidRelPath(oldPath) {
		return Drop{}, fmt.Errorf("%w: replace", ErrBadRequest)
	}
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, dropID)
		if err != nil {
			return err
		}
		if newPath == oldPath {
			d, err = scanDrop(tx, dropID, 0)
			return err
		}
		old, err := scanFile(tx, dropID, oldPath)
		if err != nil {
			return err
		}
		if _, err := scanFile(tx, dropID, newPath); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM files WHERE drop_id = ? AND path = ?`, dropID, oldPath); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM gallery WHERE drop_id = ? AND slug = ?`, dropID, old.Slug); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE files SET slug = ?, added_at = ? WHERE drop_id = ? AND path = ?`, old.Slug, toNSPtr(old.AddedAt), dropID, newPath); err != nil {
			return err
		}
		if err := pruneGalleryRows(tx, dropID); err != nil {
			return err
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

// ReplaceAll commits newPath and removes every other row. Exactly one
// removed file sharing newPath's base name donates its slug to newPath;
// failing that, a sole removed file donates; otherwise newPath keeps its
// fresh slug. A donated slug's gallery row goes with the bytes that left,
// the same way ReplaceEntry prunes one. If the drop's name equalled its single removed file's base
// name, the drop is renamed to newPath's base name.
func (db *DB) ReplaceAll(dropID, newPath string) (d Drop, err error) {
	if !dropid.ValidRelPath(newPath) {
		return Drop{}, fmt.Errorf("%w: replace-all", ErrBadRequest)
	}
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, dropID)
		if err != nil {
			return err
		}
		if _, err := scanFile(tx, dropID, newPath); err != nil {
			return err
		}
		cur, err := scanDrop(tx, dropID, 0)
		if err != nil {
			return err
		}
		var removed []File
		for _, f := range cur.Files {
			if f.Path != newPath {
				removed = append(removed, f)
			}
		}
		donor := ""
		var sameName []File
		for _, f := range removed {
			if base(f.Path) == base(newPath) {
				sameName = append(sameName, f)
			}
		}
		switch {
		case len(sameName) == 1:
			donor = sameName[0].Slug
		case len(removed) == 1:
			donor = removed[0].Slug
		}
		if _, err := tx.Exec(`DELETE FROM files WHERE drop_id = ? AND path <> ?`, dropID, newPath); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM folders WHERE drop_id = ?`, dropID); err != nil {
			return err
		}
		if donor != "" {
			// The donated slug now carries newPath's link, so the row measuring
			// the donor's own bytes goes before the UPDATE holds that slug and
			// the dangling prune below stops seeing it.
			if _, err := tx.Exec(`DELETE FROM gallery WHERE drop_id = ? AND slug = ?`, dropID, donor); err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE files SET slug = ? WHERE drop_id = ? AND path = ?`, donor, dropID, newPath); err != nil {
				return err
			}
		}
		if err := pruneGalleryRows(tx, dropID); err != nil {
			return err
		}
		if err := clearDanglingEntry(tx, dropID); err != nil {
			return err
		}
		if len(removed) == 1 && cur.Name == base(removed[0].Path) {
			if _, err := tx.Exec(`UPDATE drops SET name = ?, name_lower = lower(?) WHERE id = ?`, base(newPath), base(newPath), dropID); err != nil {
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

// under reports whether p is rel itself or lies beneath it.
func under(p, rel string) bool { return p == rel || strings.HasPrefix(p, rel+"/") }

// MoveEntries renames every file and folder record at or beneath from to
// the same relative path under to, and moves the drop's entry along with
// it when the entry lay under from.
func (db *DB) MoveEntries(dropID, from, to string) (d Drop, err error) {
	if !dropid.ValidRelPath(from) || !dropid.ValidRelPath(to) {
		return Drop{}, fmt.Errorf("%w: move", ErrBadRequest)
	}
	if under(to, from) {
		return Drop{}, ErrIntoItself
	}
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, dropID)
		if err != nil {
			return err
		}
		cur, err := scanDrop(tx, dropID, 0)
		if err != nil {
			return err
		}
		var moving []File
		for _, f := range cur.Files {
			if under(f.Path, from) {
				if f.Pending {
					return ErrMovePending
				}
				moving = append(moving, f)
			}
		}
		var movingFolders []string
		for _, p := range cur.Folders {
			if under(p, from) {
				movingFolders = append(movingFolders, p)
			}
		}
		if len(moving) == 0 && len(movingFolders) == 0 {
			return fmt.Errorf("%w: nothing at %s", ErrNotFound, from)
		}
		rename := func(p string) string { return to + strings.TrimPrefix(p, from) }
		for _, f := range cur.Files {
			if under(f.Path, from) {
				continue
			}
			for _, m := range moving {
				dest := rename(m.Path)
				if f.Path == dest || under(dest, f.Path) || under(f.Path, dest) {
					return fmt.Errorf("%w: %s", ErrPathTaken, dest)
				}
			}
			for _, p := range movingFolders {
				if under(f.Path, rename(p)) {
					return fmt.Errorf("%w: %s", ErrPathTaken, rename(p))
				}
			}
		}
		for _, p := range cur.Folders {
			if !under(p, from) && p == to {
				return fmt.Errorf("%w: %s", ErrPathTaken, to)
			}
		}
		for _, m := range moving {
			if _, err := tx.Exec(`UPDATE files SET path = ? WHERE drop_id = ? AND path = ?`, rename(m.Path), dropID, m.Path); err != nil {
				return err
			}
		}
		for _, p := range movingFolders {
			if _, err := tx.Exec(`UPDATE folders SET path = ? WHERE drop_id = ? AND path = ?`, rename(p), dropID, p); err != nil {
				return err
			}
		}
		if cur.Entry != "" && under(cur.Entry, from) {
			if _, err := tx.Exec(`UPDATE drops SET entry = ? WHERE id = ?`, rename(cur.Entry), dropID); err != nil {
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

// ResolveSlug answers the public routes: which stored file a slug names, in
// one seek down files_slug whatever the drop holds. ErrNotFound when no
// stored file of the drop carries it.
func (db *DB) ResolveSlug(dropID, slug string) (f File, err error) {
	if !dropid.ValidID(dropID) {
		return File{}, ErrNotFound
	}
	err = db.read(func(tx *sql.Tx) error { f, err = scanSlug(tx, dropID, slug); return err })
	return
}

func scanSlug(tx *sql.Tx, dropID, slug string) (File, error) {
	f, err := scanFileRow(tx.QueryRow(`SELECT `+fileCols+` FROM files WHERE drop_id = ? AND slug = ?`, dropID, slug))
	if errors.Is(err, sql.ErrNoRows) {
		return File{}, ErrNotFound
	}
	return f, err
}

// Progress is a drop's upload state as one snapshot: the counters, the
// declared size of the files still pending, the first files by path and,
// when asked for, the one file a slug names.
type Progress struct {
	Files, Committed int
	Bytes            int64  // committed bytes
	PendingBytes     int64  // what the pending files declared
	Window           []File // the first files by path, at most the window asked for
	Wanted           *File  // the file the slug names, nil when none does
}

// UploadProgress reads Progress for the waiting page's poll without reading
// the drop's whole file table: the counters come from the drop row, the
// window is one seek down the primary key stopped at window rows, and the
// slug is one seek down files_slug. PendingBytes is summed from the window
// when the window holds every file and otherwise by SQLite over the drop's
// rows, and only while a file is pending at all. An empty slug names no
// file. ErrNotFound when the drop does not exist.
func (db *DB) UploadProgress(dropID string, window int, slug string) (p Progress, err error) {
	if !dropid.ValidID(dropID) {
		return Progress{}, ErrNotFound
	}
	err = db.read(func(tx *sql.Tx) error {
		p = Progress{}
		err := tx.QueryRow(`SELECT files, committed, bytes FROM drops WHERE id = ?`, dropID).
			Scan(&p.Files, &p.Committed, &p.Bytes)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(`SELECT `+fileCols+` FROM files WHERE drop_id = ? ORDER BY path LIMIT ?`, dropID, window)
		if err != nil {
			return err
		}
		err = eachRow(rows, func() error {
			f, err := scanFileRow(rows)
			if err != nil {
				return err
			}
			p.Window = append(p.Window, f)
			if f.Pending {
				p.PendingBytes += f.Size
			}
			return nil
		})
		if err != nil {
			return err
		}
		if len(p.Window) < p.Files && p.Committed < p.Files {
			if err := tx.QueryRow(`SELECT coalesce(sum(size), 0) FROM files WHERE drop_id = ? AND pending = 1`,
				dropID).Scan(&p.PendingBytes); err != nil {
				return err
			}
		}
		if slug == "" {
			return nil
		}
		for i := range p.Window {
			if p.Window[i].Slug == slug {
				p.Wanted = &p.Window[i]
				return nil
			}
		}
		f, err := scanSlug(tx, dropID, slug)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err == nil {
			p.Wanted = &f
		}
		return err
	})
	return
}
