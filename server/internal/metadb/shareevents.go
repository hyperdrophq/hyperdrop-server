package metadb

import (
	"database/sql"
	"time"

	"hyperdrop/server/internal/shareid"
)

// ShareEventsRetention is how long a share's history keeps an event.
const ShareEventsRetention = 180 * 24 * time.Hour

// shareEventDetailMax is the most characters an event's detail keeps.
const shareEventDetailMax = 200

// The actions a share event records.
const (
	ShareEventGrant  = "grant"
	ShareEventChange = "change"
	ShareEventRemove = "remove"
	ShareEventOwner  = "owner"
	ShareEventUpload = "upload"
	ShareEventEdit   = "edit"
	ShareEventDelete = "delete"
)

// shareEventsLimit is the most events one ShareEvents page answers.
const shareEventsLimit = 200

// ShareEvent is one line of a share's history. Seq counts the share's own
// events from 1.
type ShareEvent struct {
	Seq                   int64
	At                    time.Time
	Actor, Action, Detail string
}

// recordEvent appends an event to the share's history inside the caller's
// transaction, its seq one past the share's newest and its detail cut to
// shareEventDetailMax characters.
func recordEvent(tx *sql.Tx, shareID, actor, action, detail string, now time.Time) error {
	if r := []rune(detail); len(r) > shareEventDetailMax {
		detail = string(r[:shareEventDetailMax])
	}
	_, err := tx.Exec(`INSERT INTO share_events(share_id, seq, at, actor, action, detail)
		VALUES(?, (SELECT coalesce(max(seq), 0) + 1 FROM share_events WHERE share_id = ?), ?, ?, ?, ?)`,
		shareID, shareID, toNS(now), actor, action, detail)
	return err
}

// RecordShareEvent appends an event to the share's history, or answers
// ErrNotFound for an id naming no share.
func (db *DB) RecordShareEvent(shareID, actor, action, detail string, now time.Time) error {
	return db.write(func(tx *sql.Tx) error {
		if _, err := readHead(tx, shareID); err != nil {
			return err
		}
		return recordEvent(tx, shareID, actor, action, detail, now)
	})
}

// ShareEvents answers up to limit of the share's events, newest first, those
// before beforeSeq when it is above 0, and nothing for an id naming no
// share. A limit outside 1 to 200 reads 200.
func (db *DB) ShareEvents(shareID string, beforeSeq int64, limit int) (out []ShareEvent, err error) {
	if limit <= 0 || limit > shareEventsLimit {
		limit = shareEventsLimit
	}
	if beforeSeq <= 0 {
		beforeSeq = 1 << 62
	}
	if !shareid.ValidID(shareID) {
		return nil, nil
	}
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT seq, at, actor, action, detail FROM share_events
			WHERE share_id = ? AND seq < ? ORDER BY seq DESC LIMIT ?`, shareID, beforeSeq, limit)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var e ShareEvent
			var when int64
			if err := rows.Scan(&e.Seq, &when, &e.Actor, &e.Action, &e.Detail); err != nil {
				return err
			}
			e.At = fromNS(when)
			out = append(out, e)
			return nil
		})
	})
	return out, err
}

// PruneShareEvents deletes every event written before olderThan and answers
// how many.
func (db *DB) PruneShareEvents(olderThan time.Time) (int, error) {
	return db.execCount(`DELETE FROM share_events WHERE at < ?`, toNS(olderThan))
}
