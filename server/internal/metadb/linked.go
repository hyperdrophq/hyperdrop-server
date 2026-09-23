package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"path"
	"time"

	"hyperdrop/server/internal/dropid"
)

// FilterEdit is one PATCH `linked` entry for one source, source-relative paths.
type FilterEdit struct {
	Source    string
	SetFixed  bool
	Fixed     bool
	FixedList []string // the walk the caller took now, stored when SetFixed && Fixed
	Hide      []string
	Show      []string
}

// Filter is what a source shows of its walk: a fixed list (nil = live) minus hidden paths.
type Filter struct {
	Fixed  *[]string
	Hidden []string
}

func sourceKnown(tx *sql.Tx, dropID, source string) (bool, error) {
	var n int
	err := tx.QueryRow(`SELECT count(*) FROM drop_sources WHERE drop_id = ? AND source = ?`, dropID, source).Scan(&n)
	return n > 0, err
}

func filterSize(tx *sql.Tx, dropID string) (int, error) {
	var n int
	err := tx.QueryRow(`SELECT count(*) FROM source_paths WHERE drop_id = ?`, dropID).Scan(&n)
	return n, err
}

// SetSources replaces the source list, in one transaction. Filters and slugs
// belonging to a source that stays are kept. A removed source's filter rows
// cascade away with its row, and its linked_slugs rows and the gallery rows
// keyed by them are deleted here, so a link copied before the removal does
// not revive when the source is added back. removed names the deleted slugs,
// whose thumbs/<slug>.jpg sidecars the caller removes after the commit (rows
// first, files after).
//
// A slug is keyed by the name the drop LISTED the entry under before the
// edit: under the source's base name (the name itself for a file, a path
// beneath it for a folder) when the drop held several sources, bare when it
// held one, in which case every key is that source's. The removed sources'
// keys go first, and only then does rekey (nil for none) move the staying
// entries onto the names the new list produces, so a staying entry whose new
// bare name reads like a removed source's prefix keeps its slug.
func (db *DB) SetSources(dropID string, sources []string, rekey func(rel string) string) (d Drop, removed []string, err error) {
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, dropID)
		if err != nil {
			return err
		}
		keep := map[string]bool{}
		for _, s := range sources {
			keep[s] = true
		}
		rows, err := tx.Query(`SELECT source FROM drop_sources WHERE drop_id = ?`, dropID)
		if err != nil {
			return err
		}
		had, err := scanStrings(rows)
		if err != nil {
			return err
		}
		var gone []string
		for _, s := range had {
			if !keep[s] {
				gone = append(gone, s)
			}
		}
		removed = nil
		for _, s := range gone {
			if _, err := tx.Exec(`DELETE FROM drop_sources WHERE drop_id = ? AND source = ?`, dropID, s); err != nil {
				return err
			}
			slugs, err := deleteSourceSlugs(tx, dropID, s, len(had) > 1)
			if err != nil {
				return err
			}
			removed = append(removed, slugs...)
		}
		if len(removed) > 0 {
			if err := pruneGalleryRows(tx, dropID); err != nil {
				return err
			}
		}
		if rekey != nil {
			if err := rekeySlugs(tx, dropID, rekey); err != nil {
				return err
			}
		}
		for i, s := range sources {
			if _, err := tx.Exec(`INSERT INTO drop_sources(drop_id, source, position) VALUES(?, ?, ?)
				ON CONFLICT(drop_id, source) DO UPDATE SET position = excluded.position`, dropID, s, i); err != nil {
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

// deleteSourceSlugs deletes the linked_slugs rows of one source: every row
// of an unprefixed drop, or the rows keyed at or below the source's base name
// (prefix-matched on a segment boundary) of a prefixed one. It answers the
// slugs it deleted.
func deleteSourceSlugs(tx *sql.Tx, dropID, source string, prefixed bool) ([]string, error) {
	var rows *sql.Rows
	var err error
	if !prefixed {
		rows, err = tx.Query(`DELETE FROM linked_slugs WHERE drop_id = ? RETURNING slug`, dropID)
	} else {
		// Under BINARY collation the keys beginning name+"/" are exactly those
		// at or above it and below name+"0", '0' being the byte after '/'.
		name := path.Base(source)
		rows, err = tx.Query(`DELETE FROM linked_slugs WHERE drop_id = ? AND (rel = ? OR (rel >= ? AND rel < ?)) RETURNING slug`,
			dropID, name, name+"/", name+"0")
	}
	if err != nil {
		return nil, err
	}
	return scanStrings(rows)
}

func (db *DB) EditFilter(dropID string, edits []FilterEdit) (d Drop, err error) {
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, dropID)
		if err != nil {
			return err
		}
		for _, e := range edits {
			known, err := sourceKnown(tx, dropID, e.Source)
			if err != nil {
				return err
			}
			if !known {
				return fmt.Errorf("%w: %s", ErrNotASource, e.Source)
			}
			if e.SetFixed {
				if _, err := tx.Exec(`DELETE FROM source_paths WHERE drop_id = ? AND source = ? AND kind = 'fixed'`, dropID, e.Source); err != nil {
					return err
				}
				if _, err := tx.Exec(`UPDATE drop_sources SET fixed = ? WHERE drop_id = ? AND source = ?`, e.Fixed, dropID, e.Source); err != nil {
					return err
				}
				if e.Fixed {
					for _, rel := range e.FixedList {
						if _, err := tx.Exec(`INSERT OR IGNORE INTO source_paths(drop_id, source, kind, rel) VALUES(?, ?, 'fixed', ?)`, dropID, e.Source, rel); err != nil {
							return err
						}
					}
				}
			}
			for _, rel := range e.Hide {
				if _, err := tx.Exec(`INSERT OR IGNORE INTO source_paths(drop_id, source, kind, rel) VALUES(?, ?, 'hidden', ?)`, dropID, e.Source, rel); err != nil {
					return err
				}
			}
			for _, rel := range e.Show {
				if _, err := tx.Exec(`DELETE FROM source_paths WHERE drop_id = ? AND source = ? AND kind = 'hidden' AND rel = ?`, dropID, e.Source, rel); err != nil {
					return err
				}
			}
		}
		n, err := filterSize(tx, dropID)
		if err != nil {
			return err
		}
		if n > MaxFilterPaths {
			return ErrLinkedFilterTooBig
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

func (db *DB) Filters(dropID string) (out map[string]Filter, err error) {
	if !dropid.ValidID(dropID) {
		return nil, ErrNotFound
	}
	out = map[string]Filter{}
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT source, fixed FROM drop_sources WHERE drop_id = ? ORDER BY position`, dropID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var s string
			var fixed bool
			if err := rows.Scan(&s, &fixed); err != nil {
				rows.Close()
				return err
			}
			f := Filter{}
			if fixed {
				empty := []string{}
				f.Fixed = &empty
			}
			out[s] = f
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = tx.Query(`SELECT source, kind, rel FROM source_paths WHERE drop_id = ? ORDER BY source, kind, rel`, dropID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s, kind, rel string
			if err := rows.Scan(&s, &kind, &rel); err != nil {
				return err
			}
			f := out[s]
			if kind == "fixed" && f.Fixed != nil {
				*f.Fixed = append(*f.Fixed, rel)
			} else if kind == "hidden" {
				f.Hidden = append(f.Hidden, rel)
			}
			out[s] = f
		}
		return rows.Err()
	})
	return
}

// Slugs returns the slug of every listed linked entry that HAS one, and
// answers nothing for the rest. It writes nothing, which is what a read-only
// server needs: a slug minted while the source is frozen would exist on the
// source alone, and a link handed out from it dies the moment the destination
// takes over.
func (db *DB) Slugs(dropID string, rels []string) (out map[string]string, err error) {
	out = make(map[string]string, len(rels))
	if !dropid.ValidID(dropID) {
		return nil, ErrNotFound
	}
	err = db.read(func(tx *sql.Tx) error {
		for _, rel := range rels {
			slug, ok, err := storedSlug(tx, dropID, rel)
			if err != nil {
				return err
			}
			if ok {
				out[rel] = slug
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// storedSlug reads one linked entry's stored slug, reporting whether the row
// exists at all.
func storedSlug(tx *sql.Tx, dropID, rel string) (string, bool, error) {
	var slug string
	err := tx.QueryRow(`SELECT slug FROM linked_slugs WHERE drop_id = ? AND rel = ?`, dropID, rel).Scan(&slug)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return slug, err == nil, err
}

// AssignSlugs returns the slug of every listed linked entry, minting and
// storing one for each entry that has none.
//
// The slugs already stored are read first, and the write transaction opens
// only for the rels that have none: every public read of a linked drop
// passes through here, so taking the write lock for a source whose entries
// all have slugs would serialize a gallery's tile requests behind one
// another. Each of those rels is read again INSIDE the write, so two
// listings racing on a new entry still mint one slug for it.
func (db *DB) AssignSlugs(dropID string, rels []string) (out map[string]string, err error) {
	out, err = db.Slugs(dropID, rels)
	if err != nil {
		return nil, err
	}
	var fresh []string
	for _, rel := range rels {
		if _, ok := out[rel]; !ok {
			fresh = append(fresh, rel)
		}
	}
	if len(fresh) == 0 {
		return out, nil
	}
	if err = db.write(func(tx *sql.Tx) error {
		for _, rel := range fresh {
			slug, ok, err := storedSlug(tx, dropID, rel)
			if err != nil {
				return err
			}
			if !ok {
				slug = newSlug()
				if _, err := tx.Exec(`INSERT INTO linked_slugs(drop_id, rel, slug) VALUES(?, ?, ?)`, dropID, rel, slug); err != nil {
					return err
				}
			}
			out[rel] = slug
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// rekeySlugs rewrites every linked entry's key through rekey, so a slug
// follows its file when the NAME the drop lists that file under changes. The
// caller owns the naming rule (which source a path belongs to, and whether
// the drop lists its sources under their base names) and the transaction;
// the whole map moves inside it.
//
// Keys that do not move are written first and a moving key lands on top of
// one, so an entry reachable under both names keeps the slug links were
// copied with. A slug whose key is overwritten is dropped: two names cannot
// share one entry.
func rekeySlugs(tx *sql.Tx, dropID string, rekey func(rel string) string) error {
	rows, err := tx.Query(`SELECT rel, slug FROM linked_slugs WHERE drop_id = ? ORDER BY rel`, dropID)
	if err != nil {
		return err
	}
	var rels, slugs []string
	for rows.Next() {
		var rel, slug string
		if err := rows.Scan(&rel, &slug); err != nil {
			rows.Close()
			return err
		}
		rels = append(rels, rel)
		slugs = append(slugs, slug)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	moved := make(map[string]string, len(rels))
	changed := false
	for i, rel := range rels {
		if rekey(rel) == rel {
			moved[rel] = slugs[i]
		}
	}
	for i, rel := range rels {
		key := rekey(rel)
		if key == rel {
			continue
		}
		changed = true
		moved[key] = slugs[i]
	}
	if !changed {
		return nil
	}
	if _, err := tx.Exec(`DELETE FROM linked_slugs WHERE drop_id = ?`, dropID); err != nil {
		return err
	}
	for rel, slug := range moved {
		if _, err := tx.Exec(`INSERT INTO linked_slugs(drop_id, rel, slug) VALUES(?, ?, ?)`, dropID, rel, slug); err != nil {
			return err
		}
	}
	return nil
}
