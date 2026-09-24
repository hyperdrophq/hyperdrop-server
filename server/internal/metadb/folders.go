package metadb

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"hyperdrop/server/internal/shareid"
)

func (db *DB) AddFolder(shareID, rel string) (d Share, err error) {
	if !shareid.ValidRelPath(rel) {
		return Share{}, fmt.Errorf("%w: folder %q", ErrBadRequest, rel)
	}
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, shareID)
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM files WHERE share_id = ? AND path = ?`, shareID, rel).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("%w: %s", ErrPathTaken, rel)
		}
		if err := tx.QueryRow(`SELECT count(*) FROM files WHERE share_id = ? AND substr(?, 1, length(path) + 1) = path || '/'`, shareID, rel).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("%w: %s", ErrPathTaken, rel)
		}
		if err := tx.QueryRow(`SELECT count(*) FROM folders WHERE share_id = ?`, shareID).Scan(&n); err != nil {
			return err
		}
		var exists int
		if err := tx.QueryRow(`SELECT count(*) FROM folders WHERE share_id = ? AND path = ?`, shareID, rel).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			if n >= MaxFolders {
				return ErrTooManyFolders
			}
			if _, err := tx.Exec(`INSERT INTO folders(share_id, path) VALUES(?, ?)`, shareID, rel); err != nil {
				return err
			}
			now := time.Now()
			if err := touch(tx, shareID, now); err != nil {
				return err
			}
			if err := recordChange(tx, h.owner, shareID, false, now); err != nil {
				return err
			}
		}
		d, err = scanShare(tx, shareID, 0)
		return err
	})
	return
}

// RemoveFolder deletes the folder record at rel and every record beneath it,
// which is what makes a folder that exists only through its children
// removable. It refuses while a stored file lies at or beneath rel.
func (db *DB) RemoveFolder(shareID, rel string) (d Share, err error) {
	if !shareid.ValidRelPath(rel) {
		return Share{}, fmt.Errorf("%w: folder %q", ErrBadRequest, rel)
	}
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, shareID)
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM files WHERE share_id = ? AND (path = ? OR path LIKE ? ESCAPE '\')`, shareID, rel, likePrefix(rel)+"/%").Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrFolderNotEmpty
		}
		res, err := tx.Exec(`DELETE FROM folders WHERE share_id = ? AND (path = ? OR path LIKE ? ESCAPE '\')`,
			shareID, rel, likePrefix(rel)+"/%")
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k == 0 {
			return fmt.Errorf("%w: folder %s", ErrNotFound, rel)
		}
		now := time.Now()
		if err := touch(tx, shareID, now); err != nil {
			return err
		}
		if err := recordChange(tx, h.owner, shareID, false, now); err != nil {
			return err
		}
		d, err = scanShare(tx, shareID, 0)
		return err
	})
	return
}

// likePrefix escapes LIKE metacharacters so a path is matched literally.
func likePrefix(p string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(p)
}
