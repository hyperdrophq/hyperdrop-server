package metadb

import (
	"database/sql"
	"errors"
	"slices"
	"time"

	"hyperdrop/server/internal/shareid"
)

// Where each account stopped in the videos and sounds it opened: one row for
// an account and a file, reached by that key alone. Nothing here writes a
// journal row, moves modified_at or wakes a watch: a place is asked for when
// its file is opened.

// PlaceKey names one account's place in one file.
type PlaceKey struct {
	Username, ShareID, Slug string
}

// PlayPlace is where the account stopped. Size and CommittedMS name the
// version of the file. AtMS is 0 for a file finished or started over, kept as
// a row so an older place a device still holds cannot take its place. Account
// is when the account that made it was created: a place whose account is gone
// is not written for another one made under its name. PlayPlace leaves it out.
type PlayPlace struct {
	PlaceKey
	Account                 time.Time
	Size, CommittedMS, AtMS int64
	SavedAt                 time.Time
}

// PlacesPerAccount is how many places an account keeps (TrimPlayPlaces), and
// PlacesFor how long one is kept (PrunePlayPlaces). PlaceBatchMax and
// PlaceBatchBudget bound every write here, so a write queued behind one waits
// for the budget and one row more; PlacePruneMax bounds the sweeps' deletes,
// which have no budget of their own and touch pages far apart, five for each
// row. Variables so a test can change them.
var (
	PlacesPerAccount = 2000
	PlaceBatchMax    = 500
	PlaceBatchBudget = 50 * time.Millisecond
	PlacePruneMax    = 100
)

const PlacesFor = 180 * 24 * time.Hour

// PlayPlace answers the place kept under k; ok is false when there is none.
func (db *DB) PlayPlace(k PlaceKey) (p PlayPlace, ok bool, err error) {
	if !shareid.ValidID(k.ShareID) || !shareid.ValidSlug(k.Slug) {
		return PlayPlace{}, false, nil
	}
	p.PlaceKey = k
	var saved int64
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT size, committed_ms, at_ms, saved_at FROM play_places
			WHERE username = ? AND share_id = ? AND slug = ?`, k.Username, k.ShareID, k.Slug).
			Scan(&p.Size, &p.CommittedMS, &p.AtMS, &saved)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return PlayPlace{}, false, nil
	}
	if err != nil {
		return PlayPlace{}, false, err
	}
	p.SavedAt = fromNS(saved)
	return p, true, nil
}

// PutPlayPlaces writes places in order in one transaction until PlaceBatchMax
// or PlaceBatchBudget, at least one whenever there is one, and answers how
// many it judged, so the caller continues at places[judged:]. A place no
// newer than the one kept changes nothing, and one whose account or share is
// gone is dropped alone. gained names, once each, the accounts that hold a
// place in one more file, which TrimPlayPlaces is owed for. An error rolls
// the whole batch back.
func (db *DB) PutPlayPlaces(places []PlayPlace) (judged int, gained []string, err error) {
	if len(places) == 0 {
		return 0, nil, nil
	}
	err = db.write(func(tx *sql.Tx) error {
		start := time.Now()
		for _, p := range places {
			if judged > 0 && (judged >= PlaceBatchMax || time.Since(start) >= PlaceBatchBudget) {
				return nil
			}
			judged++
			fresh, err := putPlace(tx, p)
			if err != nil {
				return err
			}
			if fresh && !slices.Contains(gained, p.Username) {
				gained = append(gained, p.Username)
			}
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return judged, gained, nil
}

// putPlace writes one place and reports whether its file is one more for the
// account.
func putPlace(tx *sql.Tx, p PlayPlace) (fresh bool, err error) {
	if !shareid.ValidID(p.ShareID) || !shareid.ValidSlug(p.Slug) {
		return false, nil
	}
	saved := toNS(p.SavedAt)
	res, err := tx.Exec(`UPDATE play_places SET size = ?1, committed_ms = ?2, at_ms = ?3, saved_at = ?4
		WHERE username = ?5 AND share_id = ?6 AND slug = ?7 AND saved_at < ?4
			AND EXISTS (SELECT 1 FROM users WHERE username = ?5 AND created_at = ?8)`,
		p.Size, p.CommittedMS, p.AtMS, saved, p.Username, p.ShareID, p.Slug, toNS(p.Account))
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		return false, err
	}
	res, err = tx.Exec(`INSERT OR IGNORE INTO play_places (username, share_id, slug, size, committed_ms, at_ms, saved_at)
		SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
		WHERE EXISTS (SELECT 1 FROM users WHERE username = ?1 AND created_at = ?8) AND EXISTS (SELECT 1 FROM shares WHERE id = ?2)`,
		p.Username, p.ShareID, p.Slug, p.Size, p.CommittedMS, p.AtMS, saved, toNS(p.Account))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// TrimPlayPlaces removes the account's oldest places past PlacesPerAccount,
// at most PlaceBatchMax of them, and answers how many: that many means there
// may be more. It reads the account's own places alone, newest first.
func (db *DB) TrimPlayPlaces(username string) (int, error) {
	return db.execCount(`DELETE FROM play_places WHERE (username, share_id, slug) IN (
		SELECT username, share_id, slug FROM play_places WHERE username = ? ORDER BY saved_at DESC LIMIT ? OFFSET ?)`,
		username, PlaceBatchMax, PlacesPerAccount)
}

// PrunePlayPlaces removes the places made before olderThan, the oldest first
// and at most PlacePruneMax, and reports whether another call may find more.
func (db *DB) PrunePlayPlaces(olderThan time.Time) (more bool, err error) {
	n, err := db.execCount(`DELETE FROM play_places WHERE (username, share_id, slug) IN (
		SELECT username, share_id, slug FROM play_places WHERE saved_at < ? ORDER BY saved_at LIMIT ?)`,
		toNS(olderThan), PlacePruneMax)
	return n >= PlacePruneMax, err
}

// queueGonePlaces notes, in the transaction that deletes a share, that the
// places people hold in it are to go; one that holds none is not queued. A
// popular share can hold one for each viewer and file, so its delete never
// removes them itself.
func queueGonePlaces(tx *sql.Tx, shareID string) error {
	_, err := tx.Exec(`INSERT OR IGNORE INTO play_places_gone (share_id)
		SELECT ?1 WHERE EXISTS (SELECT 1 FROM play_places WHERE share_id = ?1)`, shareID)
	return err
}

// PruneGonePlayPlaces removes at most PlacePruneMax places of one deleted
// share, and its queue entry with the last of them. more reports whether
// another call has work.
func (db *DB) PruneGonePlayPlaces() (more bool, err error) {
	const next = `SELECT share_id FROM play_places_gone WHERE share_id > '' ORDER BY share_id LIMIT 1`
	var id string
	err = db.read(func(tx *sql.Tx) error { return tx.QueryRow(next).Scan(&id) })
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	err = db.write(func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM play_places WHERE (username, share_id, slug) IN (
			SELECT username, share_id, slug FROM play_places WHERE share_id = ? LIMIT ?)`, id, PlacePruneMax)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n >= int64(PlacePruneMax) {
			more = true
			return nil
		}
		if _, err := tx.Exec(`DELETE FROM play_places_gone WHERE share_id = ?`, id); err != nil {
			return err
		}
		err = tx.QueryRow(next).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		more = err == nil
		return err
	})
	return more, err
}
