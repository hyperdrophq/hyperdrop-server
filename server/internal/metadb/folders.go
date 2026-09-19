package metadb

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"hyperdrop/server/internal/dropid"
)

func (db *DB) AddFolder(dropID, rel string) (d Drop, err error) {
	if !dropid.ValidRelPath(rel) {
		return Drop{}, fmt.Errorf("%w: folder %q", ErrBadRequest, rel)
	}
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, dropID)
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM files WHERE drop_id = ? AND path = ?`, dropID, rel).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("%w: %s", ErrPathTaken, rel)
		}
		if err := tx.QueryRow(`SELECT count(*) FROM files WHERE drop_id = ? AND substr(?, 1, length(path) + 1) = path || '/'`, dropID, rel).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("%w: %s", ErrPathTaken, rel)
		}
		if err := tx.QueryRow(`SELECT count(*) FROM folders WHERE drop_id = ?`, dropID).Scan(&n); err != nil {
			return err
		}
		var exists int
		if err := tx.QueryRow(`SELECT count(*) FROM folders WHERE drop_id = ? AND path = ?`, dropID, rel).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			if n >= MaxFolders {
				return ErrTooManyFolders
			}
			if _, err := tx.Exec(`INSERT INTO folders(drop_id, path) VALUES(?, ?)`, dropID, rel); err != nil {
				return err
			}
			now := time.Now()
			if err := touch(tx, dropID, now); err != nil {
				return err
			}
			if err := recordChange(tx, h.owner, dropID, false, now); err != nil {
				return err
			}
		}
		d, err = scanDrop(tx, dropID, 0)
		return err
	})
	return
}

// RemoveFolder deletes the folder record at rel and every record beneath it,
// which is what makes a folder that exists only through its children
// removable. It refuses while a stored file lies at or beneath rel.
func (db *DB) RemoveFolder(dropID, rel string) (d Drop, err error) {
	if !dropid.ValidRelPath(rel) {
		return Drop{}, fmt.Errorf("%w: folder %q", ErrBadRequest, rel)
	}
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, dropID)
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM files WHERE drop_id = ? AND (path = ? OR path LIKE ? ESCAPE '\')`, dropID, rel, likePrefix(rel)+"/%").Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrFolderNotEmpty
		}
		res, err := tx.Exec(`DELETE FROM folders WHERE drop_id = ? AND (path = ? OR path LIKE ? ESCAPE '\')`,
			dropID, rel, likePrefix(rel)+"/%")
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k == 0 {
			return fmt.Errorf("%w: folder %s", ErrNotFound, rel)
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

// likePrefix escapes LIKE metacharacters so a path is matched literally.
func likePrefix(p string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(p)
}
