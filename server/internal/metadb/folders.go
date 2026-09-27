package metadb

import (
	"database/sql"
	"fmt"
	"strings"

	"hyperdrop/server/internal/shareid"
)

// AddFolder records one explicit folder at rel. A folder is always a NEW
// name: a file at, above or beneath rel, or a folder record at or beneath
// it, refuses with ErrPathTaken, because a client creating a folder is
// asking for one that did not exist and a silent success would leave it
// believing it made the name it typed.
func (db *DB) AddFolder(shareID, rel string) (d Share, err error) {
	if !shareid.ValidRelPath(rel) {
		return Share{}, fmt.Errorf("%w: folder %q", ErrBadRequest, rel)
	}
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, shareID)
		if err != nil {
			return err
		}
		beneath := likePrefix(rel) + "/%"
		var taken bool
		if err := tx.QueryRow(`SELECT
			EXISTS(SELECT 1 FROM files WHERE share_id = ?1 AND (path = ?2 OR path LIKE ?3 ESCAPE '\'
				OR substr(?2, 1, length(path) + 1) = path || '/'))
			OR EXISTS(SELECT 1 FROM folders WHERE share_id = ?1 AND (path = ?2 OR path LIKE ?3 ESCAPE '\'))`,
			shareID, rel, beneath).Scan(&taken); err != nil {
			return err
		}
		if taken {
			return pathTaken(rel)
		}
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM folders WHERE share_id = ?`, shareID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxFolders {
			return ErrTooManyFolders
		}
		if _, err := tx.Exec(`INSERT INTO folders(share_id, path) VALUES(?, ?)`, shareID, rel); err != nil {
			return err
		}
		d, err = finishShareWrite(tx, h, shareID)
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
			return notFound("folder " + rel)
		}
		d, err = finishShareWrite(tx, h, shareID)
		return err
	})
	return
}

// likePrefix escapes LIKE metacharacters so a path is matched literally.
func likePrefix(p string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(p)
}
