package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"hyperdrop/core/sharenamerule"
	"hyperdrop/server/internal/shareid"
)

// The refusals of a duplicate. The API maps each to its 409 code.
var (
	ErrDuplicateUnsupported = errors.New("a Receive Inbox cannot be duplicated")
	ErrShareBusy            = errors.New("the share is still uploading: duplicate it once every file is in")
	ErrSourceRevoked        = errors.New("a server folder this share links is no longer allowed for its owner")
)

// copySuffix ends the name a duplicate takes when the caller names none.
const copySuffix = " copy"

// DuplicateOptions is what DuplicateShare needs beside the original's id.
type DuplicateOptions struct {
	NewID string // the copy's id, chosen by the caller as a create's is
	Name  string // "" = "<original's name> copy"
	// LinksOff overrides the original's links state; nil = the original's.
	LinksOff *bool
	Now      time.Time // zero = time.Now()
	// Reseal answers a sealed password copy (sealpw, bound to the ORIGINAL's
	// id beside hash) sealed again for NewID, or nil for none. It is called
	// for the share's copy and for a scheduled password's, and its error
	// creates nothing. A nil Reseal leaves the copy without readable
	// passwords: the hashes still verify, so the same password opens it.
	Reseal func(hash string, sealed []byte) ([]byte, error)
}

// CopyJob is one entry of the original the copy re-keys. A stored file
// (Linked false) is pending in the copy at the same Rel under NewSlug and
// its bytes are the worker's to copy; Size, SHA256 and Mime are the
// committed original's, for the commit. A linked entry (Linked true) has a
// linked_slugs row in the copy and copies no bytes; it is listed so the
// OldSlug -> NewSlug pairs cover every slug a gallery tile or poster names.
type CopyJob struct {
	Rel              string
	Size             int64
	OldSlug, NewSlug string
	SHA256, Mime     string
	Linked           bool
}

// copyName is the name a duplicate of name takes: name plus " copy",
// shortened so the whole still fits the share name rule's length.
func copyName(name string) string {
	room := sharenamerule.MaxLen - utf8.RuneCountInString(copySuffix)
	if utf8.RuneCountInString(name) > room {
		name = strings.TrimSpace(string([]rune(name)[:room]))
	}
	return name + copySuffix
}

// DuplicateShare copies the share srcID into a new share o.NewID of the same
// owner, in ONE transaction, rows first: the share row (marked copying_from =
// srcID until FinishCopy), its folders, a PENDING row at the same path under a
// new slug for every committed stored file, its sources with their filters,
// a new slug for every linked entry that has one, its scheduled changes and
// its gallery rows re-keyed onto the new slugs, and the journal row. Copied
// with it: the password (hash and generation; the sealed copies through
// Reseal), the expiry, the View answer and the text kind, the folder flag,
// the note and caps, and the links state unless o.LinksOff overrides it. Not
// copied: file links, visitors, the pin, the seen mark, the notification
// switch and the journal history.
//
// It refuses an inbox (ErrDuplicateUnsupported), a share with a pending file
// or itself still copying (ErrShareBusy) and a share with a revoked source
// (ErrSourceRevoked). Whether each source is still inside the owner's
// allowlist, an open publish, the quota and the share-count limit are the
// caller's to check first. The share answered carries editWindow files.
func (db *DB) DuplicateShare(srcID string, o DuplicateOptions) (d Share, jobs []CopyJob, err error) {
	if !shareid.ValidID(srcID) {
		return Share{}, nil, ErrNotFound
	}
	if !shareid.ValidID(o.NewID) {
		return Share{}, nil, fmt.Errorf("%w: invalid share id", ErrBadRequest)
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	err = db.commit(func(tx *sql.Tx) error {
		jobs = nil
		src, err := scanShareRow(tx.QueryRow(`SELECT `+shareCols+` FROM shares WHERE id = ?`, srcID))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if src.Inbox {
			return ErrDuplicateUnsupported
		}
		if src.CopyingFrom != "" || src.FileCount != src.Committed {
			return ErrShareBusy
		}
		var revoked int
		if err := tx.QueryRow(`SELECT count(*) FROM share_sources WHERE share_id = ? AND revoked_at IS NOT NULL`, srcID).Scan(&revoked); err != nil {
			return err
		}
		if revoked > 0 {
			return ErrSourceRevoked
		}
		var taken int
		if err := tx.QueryRow(`SELECT count(*) FROM shares WHERE id = ?`, o.NewID).Scan(&taken); err != nil {
			return err
		}
		if taken > 0 {
			return fmt.Errorf("%w: share %s exists", ErrConflict, o.NewID)
		}
		if err := insertCopyRow(tx, src, o, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO folders(share_id, path, fold_key)
			SELECT ?, path, fold_key FROM folders WHERE share_id = ?`, o.NewID, srcID); err != nil {
			return err
		}
		if jobs, err = copyFileRows(tx, srcID, o.NewID, src.Owner, now); err != nil {
			return err
		}
		linked, err := copyLinkedRows(tx, srcID, o.NewID)
		if err != nil {
			return err
		}
		jobs = append(jobs, linked...)
		if err := copyScheduled(tx, srcID, o.NewID, o.Reseal); err != nil {
			return err
		}
		if err := copyGallery(tx, srcID, o.NewID, jobs); err != nil {
			return err
		}
		if err := recordChange(tx, src.Owner, o.NewID, false, now); err != nil {
			return err
		}
		d, err = scanShare(tx, o.NewID, editWindow)
		return err
	})
	if err != nil {
		return Share{}, nil, err
	}
	return d, jobs, nil
}

// insertCopyRow writes the copy's shares row from the original's, with the
// columns CreateShare writes plus the password generation and copying_from.
func insertCopyRow(tx *sql.Tx, src Share, o DuplicateOptions, now time.Time) error {
	name := o.Name
	if name == "" {
		name = copyName(src.Name)
	}
	var sealed []byte
	if o.Reseal != nil && src.PasswordHash != "" && len(src.PasswordSealed) > 0 {
		var err error
		if sealed, err = o.Reseal(src.PasswordHash, src.PasswordSealed); err != nil {
			return err
		}
	}
	off := src.LinksOff()
	if o.LinksOff != nil {
		off = *o.LinksOff
	}
	var linksOff *time.Time
	if off {
		linksOff = &now
	}
	_, err := tx.Exec(`INSERT INTO shares(id, owner, name, name_lower, folder, entry, media, listing, inbox, text, note,
		closed, max_bytes, max_files, password_hash, password_gen, password_sealed, created_at, expires_at, links_off_at, copying_from)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		o.NewID, src.Owner, name, searchKey(name), src.Folder, src.Entry, src.Media, src.Listing, src.Text, src.Note,
		src.Closed, src.MaxBytes, src.MaxFiles, nullIfEmpty(src.PasswordHash), src.PasswordGen,
		sealedOrNull(sealed, src.PasswordHash), toNS(now), toNSPtr(src.ExpiresAt), toNSPtr(linksOff), src.ID)
	return err
}

// copyFileRows declares a pending row in dstID, under a new slug, for every
// committed stored file of srcID, after the owner's pending limit allows
// them all, and answers one job per row.
func copyFileRows(tx *sql.Tx, srcID, dstID, owner string, now time.Time) ([]CopyJob, error) {
	rows, err := tx.Query(`SELECT path, slug, size, coalesce(sha256, ''), mime FROM files
		WHERE share_id = ? AND pending = 0 ORDER BY path`, srcID)
	if err != nil {
		return nil, err
	}
	var jobs []CopyJob
	if err := eachRow(rows, func() error {
		var j CopyJob
		if err := rows.Scan(&j.Rel, &j.OldSlug, &j.Size, &j.SHA256, &j.Mime); err != nil {
			return err
		}
		jobs = append(jobs, j)
		return nil
	}); err != nil {
		return nil, err
	}
	if err := checkPendingLimit(tx, owner, len(jobs)); err != nil {
		return nil, err
	}
	for i := range jobs {
		jobs[i].NewSlug = newSlug()
		if err := insertPendingAs(tx, dstID, jobs[i].Rel, jobs[i].NewSlug, jobs[i].Size, now); err != nil {
			return nil, err
		}
	}
	return jobs, nil
}

// copyLinkedRows copies srcID's sources in their order with their fixed
// flags and filter rows, and gives each linked_slugs row a new slug in
// dstID, answering one Linked job per slug. revoked_at is not carried:
// DuplicateShare refused a share with a revoked source.
func copyLinkedRows(tx *sql.Tx, srcID, dstID string) ([]CopyJob, error) {
	if _, err := tx.Exec(`INSERT INTO share_sources(share_id, source, position, fixed)
		SELECT ?, source, position, fixed FROM share_sources WHERE share_id = ?`, dstID, srcID); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`INSERT INTO source_paths(share_id, source, kind, rel)
		SELECT ?, source, kind, rel FROM source_paths WHERE share_id = ?`, dstID, srcID); err != nil {
		return nil, err
	}
	rows, err := tx.Query(`SELECT rel, slug FROM linked_slugs WHERE share_id = ? ORDER BY rel`, srcID)
	if err != nil {
		return nil, err
	}
	var jobs []CopyJob
	if err := eachRow(rows, func() error {
		j := CopyJob{Linked: true, NewSlug: newSlug()}
		if err := rows.Scan(&j.Rel, &j.OldSlug); err != nil {
			return err
		}
		jobs = append(jobs, j)
		return nil
	}); err != nil {
		return nil, err
	}
	for _, j := range jobs {
		if _, err := tx.Exec(`INSERT INTO linked_slugs(share_id, rel, slug) VALUES(?, ?, ?)`, dstID, j.Rel, j.NewSlug); err != nil {
			return nil, err
		}
	}
	return jobs, nil
}

// copyScheduled copies srcID's scheduled changes, a scheduled password's
// sealed copy through reseal (none when reseal is nil).
func copyScheduled(tx *sql.Tx, srcID, dstID string, reseal func(string, []byte) ([]byte, error)) error {
	rows, err := tx.Query(`SELECT `+scheduledCols+` FROM scheduled WHERE share_id = ? ORDER BY kind`, srcID)
	if err != nil {
		return err
	}
	var all []Scheduled
	if err := eachRow(rows, func() error {
		s, err := scanScheduledRow(rows)
		if err == nil {
			all = append(all, s)
		}
		return err
	}); err != nil {
		return err
	}
	for _, s := range all {
		var sealed []byte
		if reseal != nil && s.PasswordHash != "" && len(s.PasswordSealed) > 0 {
			if sealed, err = reseal(s.PasswordHash, s.PasswordSealed); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`INSERT INTO scheduled(share_id, kind, apply_at, clear, password_hash, password_sealed, expires_at)
			VALUES(?, ?, ?, ?, ?, ?, ?)`, dstID, s.Kind, toNS(s.ApplyAt), s.Clear, nullIfEmpty(s.PasswordHash),
			sealedOrNull(sealed, s.PasswordHash), toNSPtr(s.ExpiresAt)); err != nil {
			return err
		}
	}
	return nil
}

// copyGallery copies each of srcID's gallery rows whose slug a job re-keys
// onto the job's new slug, one seek per job down the gallery key. The copy
// already holds every new slug, a pending file's included, so the rows it
// writes name only what the copy holds.
func copyGallery(tx *sql.Tx, srcID, dstID string, jobs []CopyJob) error {
	for _, j := range jobs {
		if _, err := tx.Exec(`INSERT INTO gallery(share_id, slug, width, height, duration_ms, taken_at)
			SELECT ?, ?, width, height, duration_ms, taken_at FROM gallery WHERE share_id = ? AND slug = ?`,
			dstID, j.NewSlug, srcID, j.OldSlug); err != nil {
			return err
		}
	}
	return nil
}

// FinishCopy marks a duplicate's copy finished: copying_from is cleared, so
// the empty sweep and the boot pass treat it as any other share. It is not
// an edit; the journal row tells every client to re-read the share.
func (db *DB) FinishCopy(id string) error {
	if !shareid.ValidID(id) {
		return ErrNotFound
	}
	return db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE shares SET copying_from = NULL WHERE id = ?`, id); err != nil {
			return err
		}
		return recordChange(tx, h.owner, id, false, time.Now())
	})
}

// CopyingShares answers every share whose copy has not finished, for the
// boot pass that deletes them: a worker dies with the process, so a share
// still marked at boot will never fill.
func (db *DB) CopyingShares() (ids []string, err error) {
	err = db.read(func(tx *sql.Tx) error {
		ids, err = queryStrings(tx, `SELECT id FROM shares WHERE copying_from IS NOT NULL ORDER BY id`)
		return err
	})
	return
}
