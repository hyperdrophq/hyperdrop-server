package metadb

import (
	"database/sql"
	"time"

	"hyperdrop/server/internal/dropid"
)

// GalleryItem is one file's poster-side metadata, keyed by slug.
type GalleryItem struct {
	Width, Height, DurationMS int
	TakenAt                   *time.Time
}

// SetGallery merges items into the drop's gallery metadata. A slug that
// names no file is ignored rather than refused: the app backfills tiles for
// files that may have been replaced meanwhile.
func (db *DB) SetGallery(dropID string, items map[string]GalleryItem) error {
	return db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, dropID)
		if err != nil {
			return err
		}
		for slug, it := range items {
			var w, hh, ms any
			if it.Width > 0 {
				w = it.Width
			}
			if it.Height > 0 {
				hh = it.Height
			}
			if it.DurationMS > 0 {
				ms = it.DurationMS
			}
			if _, err := tx.Exec(`INSERT INTO gallery(drop_id, slug, width, height, duration_ms, taken_at)
				SELECT ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM files WHERE drop_id = ? AND slug = ?)
				ON CONFLICT(drop_id, slug) DO UPDATE SET width = excluded.width, height = excluded.height,
				duration_ms = excluded.duration_ms, taken_at = excluded.taken_at`,
				dropID, slug, w, hh, ms, toNSPtr(it.TakenAt), dropID, slug); err != nil {
				return err
			}
		}
		return recordChange(tx, h.owner, dropID, false, time.Now())
	})
}

func (db *DB) Gallery(dropID string) (items map[string]GalleryItem, err error) {
	if !dropid.ValidID(dropID) {
		return nil, ErrNotFound
	}
	items = map[string]GalleryItem{}
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT slug, width, height, duration_ms, taken_at FROM gallery WHERE drop_id = ?`, dropID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var slug string
			var w, h, ms sql.NullInt64
			var taken sql.NullInt64
			if err := rows.Scan(&slug, &w, &h, &ms, &taken); err != nil {
				return err
			}
			items[slug] = GalleryItem{Width: int(w.Int64), Height: int(h.Int64), DurationMS: int(ms.Int64), TakenAt: fromNSPtr(taken)}
		}
		return rows.Err()
	})
	return
}
