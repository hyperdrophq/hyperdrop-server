package metadb

import (
	"database/sql"
	"time"

	"hyperdrop/server/internal/shareid"
)

// The pusher's reads. Each is an owner-side read: nothing here is served on a
// public route. The statements are named so a test can check each one's
// query plan reaches its rows through an index.
const (
	inboxSummariesSQL = `SELECT s.id, s.name, s.notify_off, s.closed, s.seen_at,
		(SELECT max(f.committed_at) FROM files f WHERE f.share_id = s.id AND f.pending = 0)
		FROM shares s WHERE s.owner = ? AND s.inbox = 1 ORDER BY s.id`

	inboxFilesAfterSQL = `SELECT path, committed_at, upload_session FROM files
		WHERE share_id = ? AND pending = 0 AND committed_at > ? ORDER BY committed_at, path`

	// A closed inbox still counts what arrived before it closed; a muted one
	// counts nothing. A never-read inbox counts every committed file (-1 is
	// before any commit time), written as one range so files_committed
	// serves it.
	unseenInboxFilesSQL = `SELECT count(*) FROM shares s JOIN files f ON f.share_id = s.id
		WHERE s.owner = ? AND s.inbox = 1 AND s.notify_off = 0
		AND f.pending = 0 AND f.committed_at > coalesce(s.seen_at, -1)`

	revokedSourcesSQL = `SELECT s.id, s.name, ss.source, ss.revoked_at, ss.revoked_files
		FROM shares s JOIN share_sources ss ON ss.share_id = s.id
		WHERE s.owner = ? AND ss.revoked_at IS NOT NULL ORDER BY s.id, ss.position`
)

// InboxSummary is what the pusher knows of an inbox without reading its
// files.
type InboxSummary struct {
	ID, Name          string
	NotifyOff, Closed bool
	SeenAt, Newest    *time.Time // nil = never marked read / nothing committed
}

// InboxSummaries answers every inbox the owner has, open or closed, in id
// order.
func (db *DB) InboxSummaries(owner string) (out []InboxSummary, err error) {
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(inboxSummariesSQL, owner)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var s InboxSummary
			var seen, newest sql.NullInt64
			if err := rows.Scan(&s.ID, &s.Name, &s.NotifyOff, &s.Closed, &seen, &newest); err != nil {
				return err
			}
			s.SeenAt, s.Newest = fromNSPtr(seen), fromNSPtr(newest)
			out = append(out, s)
			return nil
		})
	})
	return out, err
}

// InboxFile is one committed file as the announcer weighs it.
type InboxFile struct {
	Path          string
	CommittedAt   time.Time
	UploadSession string // the sender's grouping (hdv_ visitor or the upload session)
}

// InboxFilesAfter answers the share's committed files committed strictly
// after after, oldest first.
func (db *DB) InboxFilesAfter(shareID string, after time.Time) (out []InboxFile, err error) {
	if !shareid.ValidID(shareID) {
		return nil, ErrNotFound
	}
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(inboxFilesAfterSQL, shareID, toNS(after))
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var f InboxFile
			var at int64
			if err := rows.Scan(&f.Path, &at, &f.UploadSession); err != nil {
				return err
			}
			f.CommittedAt = fromNS(at)
			out = append(out, f)
			return nil
		})
	})
	return out, err
}

// UnseenInboxFiles counts the files that arrived after their inbox was last
// marked read, over every inbox of the owner's that is not muted, closed ones
// included: the number the apps' Inboxes tab badge shows (InboxRules.tabBadge).
func (db *DB) UnseenInboxFiles(owner string) (n int, err error) {
	err = db.read(func(tx *sql.Tx) error {
		return tx.QueryRow(unseenInboxFilesSQL, owner).Scan(&n)
	})
	return n, err
}

// RevokedSource is one server folder an admin took away from a share.
type RevokedSource struct {
	ShareID, ShareName, Source string
	At                         time.Time
	Files                      *int // what the source listed when revoked; nil = unreadable then
}

// RevokedSources answers every revoked source of the owner's shares, by
// share id then the order the sources were added.
func (db *DB) RevokedSources(owner string) (out []RevokedSource, err error) {
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(revokedSourcesSQL, owner)
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			var r RevokedSource
			var at int64
			var files sql.NullInt64
			if err := rows.Scan(&r.ShareID, &r.ShareName, &r.Source, &at, &files); err != nil {
				return err
			}
			r.At = fromNS(at)
			if files.Valid {
				n := int(files.Int64)
				r.Files = &n
			}
			out = append(out, r)
			return nil
		})
	})
	return out, err
}
