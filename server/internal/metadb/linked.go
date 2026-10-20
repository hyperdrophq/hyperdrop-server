package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"path"

	"hyperdrop/server/internal/shareid"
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

func sourceKnown(tx *sql.Tx, shareID, source string) (bool, error) {
	var n int
	err := tx.QueryRow(`SELECT count(*) FROM share_sources WHERE share_id = ? AND source = ?`, shareID, source).Scan(&n)
	return n > 0, err
}

func filterSize(tx *sql.Tx, shareID string) (int, error) {
	var n int
	err := tx.QueryRow(`SELECT count(*) FROM source_paths WHERE share_id = ?`, shareID).Scan(&n)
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
// A slug is keyed by the name the share LISTED the entry under before the
// edit: under the source's base name (the name itself for a file, a path
// beneath it for a folder) when the share held several sources, bare when it
// held one, in which case every key is that source's. The removed sources'
// keys go first, and only then does rekey (nil for none) move the staying
// entries onto the names the new list produces, so a staying entry whose new
// bare name reads like a removed source's prefix keeps its slug.
func (db *DB) SetSources(shareID string, sources []string, rekey func(rel string) string) (d Share, removed []string, err error) {
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, shareID)
		if err != nil {
			return err
		}
		removed, err = setSources(tx, shareID, sources, rekey)
		if err != nil {
			return err
		}
		d, err = finishShareWrite(tx, h, shareID)
		return err
	})
	return
}

// SetSourcesAndFilter publishes sources and their filters in one transaction.
// A filter refusal leaves sources, slugs and gallery rows unchanged.
func (db *DB) SetSourcesAndFilter(shareID string, sources []string, rekey func(string) string, edits []FilterEdit) (d Share, removed []string, err error) {
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, shareID)
		if err != nil {
			return err
		}
		removed, err = setSources(tx, shareID, sources, rekey)
		if err != nil {
			return err
		}
		if err := editFilter(tx, shareID, edits); err != nil {
			return err
		}
		d, err = finishShareWrite(tx, h, shareID)
		return err
	})
	if err != nil {
		removed = nil
	}
	return
}

func setSources(tx *sql.Tx, shareID string, sources []string, rekey func(string) string) (removed []string, err error) {
	keep := map[string]bool{}
	for _, s := range sources {
		keep[s] = true
	}
	rows, err := tx.Query(`SELECT source FROM share_sources WHERE share_id = ?`, shareID)
	if err != nil {
		return nil, err
	}
	had, err := scanStrings(rows)
	if err != nil {
		return nil, err
	}
	var gone []string
	for _, s := range had {
		if !keep[s] {
			gone = append(gone, s)
		}
	}
	removed = nil
	for _, s := range gone {
		if _, err := tx.Exec(`DELETE FROM share_sources WHERE share_id = ? AND source = ?`, shareID, s); err != nil {
			return nil, err
		}
		slugs, err := deleteSourceSlugs(tx, shareID, s, len(had) > 1)
		if err != nil {
			return nil, err
		}
		removed = append(removed, slugs...)
	}
	if len(removed) > 0 {
		if err := pruneGalleryRows(tx, shareID); err != nil {
			return nil, err
		}
	}
	if rekey != nil {
		if err := rekeySlugs(tx, shareID, rekey); err != nil {
			return nil, err
		}
	}
	for i, s := range sources {
		if _, err := tx.Exec(`INSERT INTO share_sources(share_id, source, position) VALUES(?, ?, ?)
				ON CONFLICT(share_id, source) DO UPDATE SET position = excluded.position`, shareID, s, i); err != nil {
			return nil, err
		}
	}
	return removed, nil
}

// deleteSourceSlugs deletes the linked_slugs rows of one source: every row
// of an unprefixed share, or the rows keyed at or below the source's base name
// (prefix-matched on a segment boundary) of a prefixed one. It answers the
// slugs it deleted.
func deleteSourceSlugs(tx *sql.Tx, shareID, source string, prefixed bool) ([]string, error) {
	var rows *sql.Rows
	var err error
	if !prefixed {
		rows, err = tx.Query(`DELETE FROM linked_slugs WHERE share_id = ? RETURNING slug`, shareID)
	} else {
		// Under BINARY collation the keys beginning name+"/" are exactly those
		// at or above it and below name+"0", '0' being the byte after '/'.
		name := path.Base(source)
		rows, err = tx.Query(`DELETE FROM linked_slugs WHERE share_id = ? AND (rel = ? OR (rel >= ? AND rel < ?)) RETURNING slug`,
			shareID, name, name+"/", name+"0")
	}
	if err != nil {
		return nil, err
	}
	return scanStrings(rows)
}

func (db *DB) EditFilter(shareID string, edits []FilterEdit) (d Share, err error) {
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, shareID)
		if err != nil {
			return err
		}
		if err := editFilter(tx, shareID, edits); err != nil {
			return err
		}
		d, err = finishShareWrite(tx, h, shareID)
		return err
	})
	return
}

func editFilter(tx *sql.Tx, shareID string, edits []FilterEdit) error {
	for _, e := range edits {
		known, err := sourceKnown(tx, shareID, e.Source)
		if err != nil {
			return err
		}
		if !known {
			return fmt.Errorf("%w: %s", ErrNotASource, e.Source)
		}
		if e.SetFixed {
			if _, err := tx.Exec(`DELETE FROM source_paths WHERE share_id = ? AND source = ? AND kind = 'fixed'`, shareID, e.Source); err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE share_sources SET fixed = ? WHERE share_id = ? AND source = ?`, e.Fixed, shareID, e.Source); err != nil {
				return err
			}
			if e.Fixed {
				for _, rel := range e.FixedList {
					if _, err := tx.Exec(`INSERT OR IGNORE INTO source_paths(share_id, source, kind, rel) VALUES(?, ?, 'fixed', ?)`, shareID, e.Source, rel); err != nil {
						return err
					}
				}
			}
		}
		for _, rel := range e.Hide {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO source_paths(share_id, source, kind, rel) VALUES(?, ?, 'hidden', ?)`, shareID, e.Source, rel); err != nil {
				return err
			}
		}
		for _, rel := range e.Show {
			if _, err := tx.Exec(`DELETE FROM source_paths WHERE share_id = ? AND source = ? AND kind = 'hidden' AND rel = ?`, shareID, e.Source, rel); err != nil {
				return err
			}
		}
	}
	n, err := filterSize(tx, shareID)
	if err != nil {
		return err
	}
	if n > MaxFilterPaths {
		return ErrLinkedFilterTooBig
	}
	return nil
}

func (db *DB) Filters(shareID string) (out map[string]Filter, err error) {
	if !shareid.ValidID(shareID) {
		return nil, ErrNotFound
	}
	out = map[string]Filter{}
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT source, fixed FROM share_sources WHERE share_id = ? ORDER BY position`, shareID)
		if err != nil {
			return err
		}
		err = eachRow(rows, func() error {
			var s string
			var fixed bool
			if err := rows.Scan(&s, &fixed); err != nil {
				return err
			}
			f := Filter{}
			if fixed {
				empty := []string{}
				f.Fixed = &empty
			}
			out[s] = f
			return nil
		})
		if err != nil {
			return err
		}
		rows, err = tx.Query(`SELECT source, kind, rel FROM source_paths WHERE share_id = ? ORDER BY source, kind, rel`, shareID)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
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
			return nil
		})
	})
	return
}

// Slugs returns the slug of every listed linked entry that HAS one, and
// answers nothing for the rest. It writes nothing, which is what a read-only
// server needs: a slug minted while the source is frozen would exist on the
// source alone, and a link handed out from it dies the moment the destination
// takes over.
func (db *DB) Slugs(shareID string, rels []string) (out map[string]string, err error) {
	out = make(map[string]string, len(rels))
	if !shareid.ValidID(shareID) {
		return nil, ErrNotFound
	}
	if len(rels) == 0 {
		return out, nil
	}
	want := make(map[string]bool, len(rels))
	for _, rel := range rels {
		want[rel] = true
	}
	// One read of the share's whole slug map rather than one seek per rel:
	// the table is keyed by share, and a listing asks for nearly every row.
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT rel, slug FROM linked_slugs WHERE share_id = ?`, shareID)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var rel, slug string
			if err := rows.Scan(&rel, &slug); err != nil {
				return err
			}
			if want[rel] {
				out[rel] = slug
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// LinkedRel answers the relpath a linked entry's slug was minted for, as the
// share lists it, ErrNotFound when no linked_slugs row holds the slug: one
// seek down linked_slugs_slug, for a route keyed by slug that must not walk
// the source to learn which entry it names.
func (db *DB) LinkedRel(shareID, slug string) (rel string, err error) {
	if !shareid.ValidID(shareID) || !shareid.ValidSlug(slug) {
		return "", ErrNotFound
	}
	err = db.read(func(tx *sql.Tx) error {
		err := tx.QueryRow(`SELECT rel FROM linked_slugs WHERE share_id = ? AND slug = ?`, shareID, slug).Scan(&rel)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return rel, err
}

// storedSlug reads one linked entry's stored slug, reporting whether the row
// exists at all.
func storedSlug(tx *sql.Tx, shareID, rel string) (string, bool, error) {
	var slug string
	err := tx.QueryRow(`SELECT slug FROM linked_slugs WHERE share_id = ? AND rel = ?`, shareID, rel).Scan(&slug)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return slug, err == nil, err
}

// AssignSlugs returns the slug of every listed linked entry, minting and
// storing one for each entry that has none.
//
// The slugs already stored are read first, and the write transaction opens
// only for the rels that have none: every public read of a linked share
// passes through here, so taking the write lock for a source whose entries
// all have slugs would serialize a gallery's tile requests behind one
// another. Each of those rels is read again INSIDE the write, so two
// listings racing on a new entry still mint one slug for it.
func (db *DB) AssignSlugs(shareID string, rels []string) (out map[string]string, err error) {
	out, err = db.Slugs(shareID, rels)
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
			slug, ok, err := storedSlug(tx, shareID, rel)
			if err != nil {
				return err
			}
			if !ok {
				slug = newSlug()
				if _, err := tx.Exec(`INSERT INTO linked_slugs(share_id, rel, slug) VALUES(?, ?, ?)`, shareID, rel, slug); err != nil {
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
// follows its file when the NAME the share lists that file under changes. The
// caller owns the naming rule (which source a path belongs to, and whether
// the share lists its sources under their base names) and the transaction;
// the whole map moves inside it.
//
// Keys that do not move are written first and a moving key lands on top of
// one, so an entry reachable under both names keeps the slug links were
// copied with. A slug whose key is overwritten is dropped: two names cannot
// share one entry.
func rekeySlugs(tx *sql.Tx, shareID string, rekey func(rel string) string) error {
	rows, err := tx.Query(`SELECT rel, slug FROM linked_slugs WHERE share_id = ? ORDER BY rel`, shareID)
	if err != nil {
		return err
	}
	var rels, slugs []string
	err = eachRow(rows, func() error {
		var rel, slug string
		if err := rows.Scan(&rel, &slug); err != nil {
			return err
		}
		rels = append(rels, rel)
		slugs = append(slugs, slug)
		return nil
	})
	if err != nil {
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
	if _, err := tx.Exec(`DELETE FROM linked_slugs WHERE share_id = ?`, shareID); err != nil {
		return err
	}
	for rel, slug := range moved {
		if _, err := tx.Exec(`INSERT INTO linked_slugs(share_id, rel, slug) VALUES(?, ?, ?)`, shareID, rel, slug); err != nil {
			return err
		}
	}
	return nil
}
