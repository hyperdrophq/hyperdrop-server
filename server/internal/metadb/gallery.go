package metadb

import (
	"database/sql"
	"time"

	"hyperdrop/server/internal/shareid"
)

// GalleryItem is one file's poster-side metadata, keyed by slug.
type GalleryItem struct {
	Width, Height, DurationMS int
	TakenAt                   *time.Time
}

// SetGallery merges items into the share's gallery metadata. A slug that
// names no file is ignored rather than refused: the app backfills tiles for
// files that may have been replaced meanwhile.
func (db *DB) SetGallery(shareID string, items map[string]GalleryItem) error {
	return db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, shareID)
		if err != nil {
			return err
		}
		for slug, it := range items {
			w, hh, ms := nullUnlessPositive(it.Width), nullUnlessPositive(it.Height), nullUnlessPositive(it.DurationMS)
			if _, err := tx.Exec(`INSERT INTO gallery(share_id, slug, width, height, duration_ms, taken_at)
				SELECT ?, ?, ?, ?, ?, ?
				WHERE EXISTS (SELECT 1 FROM files WHERE share_id = ? AND slug = ?)
				   OR EXISTS (SELECT 1 FROM linked_slugs WHERE share_id = ? AND slug = ?)
				ON CONFLICT(share_id, slug) DO UPDATE SET width = excluded.width, height = excluded.height,
				duration_ms = excluded.duration_ms, taken_at = excluded.taken_at`,
				shareID, slug, w, hh, ms, toNSPtr(it.TakenAt), shareID, slug, shareID, slug); err != nil {
				return err
			}
		}
		return recordChange(tx, h.owner, shareID, false, time.Now())
	})
}

// pruneGalleryRows removes every gallery row whose slug names nothing the share
// holds any more. A share holds two kinds of slug: its own files', and its
// linked entries', which are minted beside the walk and live in linked_slugs.
// A prune that read `files` alone would take a NAS gallery's rows with it the
// first time any file left the share.
func pruneGalleryRows(tx *sql.Tx, shareID string) error {
	_, err := tx.Exec(`DELETE FROM gallery WHERE share_id = ?
		AND slug NOT IN (SELECT slug FROM files WHERE share_id = ?)
		AND slug NOT IN (SELECT slug FROM linked_slugs WHERE share_id = ?)`, shareID, shareID, shareID)
	return err
}

func (db *DB) Gallery(shareID string) (items map[string]GalleryItem, err error) {
	if !shareid.ValidID(shareID) {
		return nil, ErrNotFound
	}
	items = map[string]GalleryItem{}
	err = db.read(func(tx *sql.Tx) error {
		got, err := exportGallery(tx, shareID)
		if got != nil {
			items = got
		}
		return err
	})
	return
}

// exportGallery answers the share's gallery metadata, or nil when it has none.
func exportGallery(tx *sql.Tx, id string) (map[string]GalleryItem, error) {
	rows, err := tx.Query(`SELECT slug, width, height, duration_ms, taken_at FROM gallery WHERE share_id = ? ORDER BY slug`, id)
	if err != nil {
		return nil, err
	}
	var out map[string]GalleryItem
	err = eachRow(rows, func() error {
		var slug string
		var w, h, ms, taken sql.NullInt64
		if err := rows.Scan(&slug, &w, &h, &ms, &taken); err != nil {
			return err
		}
		if out == nil {
			out = map[string]GalleryItem{}
		}
		out[slug] = GalleryItem{Width: int(w.Int64), Height: int(h.Int64), DurationMS: int(ms.Int64), TakenAt: fromNSPtr(taken)}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
