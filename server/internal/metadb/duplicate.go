package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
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
	// Owner is the original's owner as the caller read it: an original that
	// belongs to anyone else by the time the copy is made answers
	// ErrNotFound. "" checks nothing.
	Owner string
}

// copyPage is how many rows DuplicateShare reads at a time, so a share of any
// size is copied in a bounded slice of memory. A test pages it smaller.
var copyPage = 500

// CopyJob is one entry of the original the copy re-keys, as CopyJobs answers
// it. A stored file (Linked false) is pending in the copy at the same Rel
// under NewSlug and its bytes are the worker's to copy; Size, SHA256 and Mime
// are the committed original's, for the commit, and an OldSlug of "" means
// the original no longer holds a committed file at Rel. A linked entry
// (Linked true) has a linked_slugs row in the copy and copies no bytes; it is
// listed so the OldSlug -> NewSlug pairs cover every slug a gallery tile
// names.
type CopyJob struct {
	Rel              string
	Size             int64
	OldSlug, NewSlug string
	SHA256, Mime     string
	Linked           bool
}

// Cursor is what CopyJobs takes as after to answer the jobs past j.
func (j CopyJob) Cursor() string {
	if j.Linked {
		return "l" + j.Rel
	}
	return "f" + j.Rel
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
// switch and the journal history. The rows are read and written copyPage at a
// time, and the work they leave is read back with CopyJobs, so nothing holds
// a whole share's entries in memory.
//
// It refuses an original that is no longer o.Owner's (ErrNotFound), an inbox
// (ErrDuplicateUnsupported), a share with a pending file
// or itself still copying (ErrShareBusy) and a share with a revoked source
// (ErrSourceRevoked). Whether each source is still inside the owner's
// allowlist, an open publish, the quota and the share-count limit are the
// caller's to check first. The share answered carries editWindow files.
func (db *DB) DuplicateShare(srcID string, o DuplicateOptions) (d Share, err error) {
	if !shareid.ValidID(srcID) {
		return Share{}, ErrNotFound
	}
	if !shareid.ValidID(o.NewID) {
		return Share{}, fmt.Errorf("%w: invalid share id", ErrBadRequest)
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	err = db.commit(func(tx *sql.Tx) error {
		src, err := scanShareRow(tx.QueryRow(`SELECT `+shareCols+` FROM shares WHERE id = ?`, srcID))
		if errors.Is(err, sql.ErrNoRows) || err == nil && o.Owner != "" && src.Owner != o.Owner {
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
		if err := copyFileRows(tx, srcID, o.NewID, src.Owner, now); err != nil {
			return err
		}
		if err := copyLinkedRows(tx, srcID, o.NewID); err != nil {
			return err
		}
		if err := copyScheduled(tx, srcID, o.NewID, o.Reseal); err != nil {
			return err
		}
		if err := copyGallery(tx, srcID, o.NewID); err != nil {
			return err
		}
		if err := recordChange(tx, src.Owner, o.NewID, false, now); err != nil {
			return err
		}
		d, err = scanShare(tx, o.NewID, editWindow)
		return err
	})
	if err != nil {
		return Share{}, err
	}
	return d, nil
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
// them all, copyPage files at a time.
func copyFileRows(tx *sql.Tx, srcID, dstID, owner string, now time.Time) error {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM files WHERE share_id = ? AND pending = 0`, srcID).Scan(&n); err != nil {
		return err
	}
	if err := checkPendingLimit(tx, owner, n); err != nil {
		return err
	}
	type entry struct {
		path string
		size int64
	}
	after := ""
	for {
		rows, err := tx.Query(`SELECT path, size FROM files
			WHERE share_id = ? AND pending = 0 AND path > ? ORDER BY path LIMIT ?`, srcID, after, copyPage)
		if err != nil {
			return err
		}
		var page []entry
		if err := eachRow(rows, func() error {
			var e entry
			if err := rows.Scan(&e.path, &e.size); err != nil {
				return err
			}
			page = append(page, e)
			return nil
		}); err != nil {
			return err
		}
		for _, e := range page {
			if err := insertPendingAs(tx, dstID, e.path, newSlug(), e.size, now); err != nil {
				return err
			}
		}
		if len(page) < copyPage {
			return nil
		}
		after = page[len(page)-1].path
	}
}

// copyLinkedRows copies srcID's sources in their order with their fixed
// flags and filter rows, and gives each linked_slugs row a new slug in
// dstID, copyPage at a time. revoked_at is not carried: DuplicateShare
// refused a share with a revoked source.
func copyLinkedRows(tx *sql.Tx, srcID, dstID string) error {
	if _, err := tx.Exec(`INSERT INTO share_sources(share_id, source, position, fixed)
		SELECT ?, source, position, fixed FROM share_sources WHERE share_id = ?`, dstID, srcID); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO source_paths(share_id, source, kind, rel)
		SELECT ?, source, kind, rel FROM source_paths WHERE share_id = ?`, dstID, srcID); err != nil {
		return err
	}
	after := ""
	for {
		page, err := queryStrings(tx, `SELECT rel FROM linked_slugs WHERE share_id = ? AND rel > ? ORDER BY rel LIMIT ?`,
			srcID, after, copyPage)
		if err != nil {
			return err
		}
		for _, rel := range page {
			if _, err := tx.Exec(`INSERT INTO linked_slugs(share_id, rel, slug) VALUES(?, ?, ?)`, dstID, rel, newSlug()); err != nil {
				return err
			}
		}
		if len(page) < copyPage {
			return nil
		}
		after = page[len(page)-1]
	}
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

// copyGallery copies each of srcID's gallery rows onto the slug its entry
// has in dstID: a stored file's row follows its path, a linked entry's its
// rel. The copy already holds every new slug, a pending file's included, so
// the rows it writes name only what the copy holds.
func copyGallery(tx *sql.Tx, srcID, dstID string) error {
	if _, err := tx.Exec(`INSERT INTO gallery(share_id, slug, width, height, duration_ms, taken_at)
		SELECT ?, c.slug, g.width, g.height, g.duration_ms, g.taken_at FROM gallery g
		JOIN files s ON s.share_id = g.share_id AND s.slug = g.slug
		JOIN files c ON c.share_id = ? AND c.path = s.path
		WHERE g.share_id = ?`, dstID, dstID, srcID); err != nil {
		return err
	}
	_, err := tx.Exec(`INSERT INTO gallery(share_id, slug, width, height, duration_ms, taken_at)
		SELECT ?, c.slug, g.width, g.height, g.duration_ms, g.taken_at FROM gallery g
		JOIN linked_slugs s ON s.share_id = g.share_id AND s.slug = g.slug
		JOIN linked_slugs c ON c.share_id = ? AND c.rel = s.rel
		WHERE g.share_id = ?`, dstID, dstID, srcID)
	return err
}

// CopyJobs answers up to limit of the copy copyID's jobs past after (""
// for the first page, otherwise the Cursor of the last job a page
// answered): first each stored file still pending in the copy, in path
// order, paired by path with the original's committed row, then each linked
// entry, in rel order, paired by rel with the original's slug. A page
// shorter than limit is the last. A copy that has finished has none; a share
// that does not exist is ErrNotFound. The worker reads its work through it,
// so it never holds more than a page.
func (db *DB) CopyJobs(copyID, after string, limit int) (jobs []CopyJob, err error) {
	if !shareid.ValidID(copyID) {
		return nil, ErrNotFound
	}
	linkedPhase, rel := false, ""
	switch {
	case after == "":
	case after[0] == 'f':
		rel = after[1:]
	case after[0] == 'l':
		linkedPhase, rel = true, after[1:]
	default:
		return nil, fmt.Errorf("%w: unknown copy cursor", ErrBadRequest)
	}
	if limit <= 0 {
		limit = copyPage
	}
	err = db.read(func(tx *sql.Tx) error {
		jobs = nil
		srcID, err := copySource(tx, copyID)
		if err != nil || srcID == "" {
			return err
		}
		if !linkedPhase {
			rows, err := tx.Query(`SELECT c.path, c.slug, coalesce(s.slug, ''), coalesce(s.size, 0),
				coalesce(s.sha256, ''), coalesce(s.mime, '') FROM files c
				LEFT JOIN files s ON s.share_id = ? AND s.path = c.path AND s.pending = 0
				WHERE c.share_id = ? AND c.pending = 1 AND c.path > ? ORDER BY c.path LIMIT ?`,
				srcID, copyID, rel, limit)
			if err != nil {
				return err
			}
			if err := eachRow(rows, func() error {
				var j CopyJob
				if err := rows.Scan(&j.Rel, &j.NewSlug, &j.OldSlug, &j.Size, &j.SHA256, &j.Mime); err != nil {
					return err
				}
				jobs = append(jobs, j)
				return nil
			}); err != nil {
				return err
			}
			rel = ""
		}
		if len(jobs) == limit {
			return nil
		}
		rows, err := tx.Query(`SELECT c.rel, c.slug, s.slug FROM linked_slugs c
			JOIN linked_slugs s ON s.share_id = ? AND s.rel = c.rel
			WHERE c.share_id = ? AND c.rel > ? ORDER BY c.rel LIMIT ?`, srcID, copyID, rel, limit-len(jobs))
		if err != nil {
			return err
		}
		return eachRow(rows, func() error {
			j := CopyJob{Linked: true}
			if err := rows.Scan(&j.Rel, &j.NewSlug, &j.OldSlug); err != nil {
				return err
			}
			jobs = append(jobs, j)
			return nil
		})
	})
	return jobs, err
}

// CopiedSlug answers the slug the copy copyID gave the entry its original
// holds under oldSlug (a stored file paired by path, a linked entry by rel),
// for the poster, whose note names one entry: ErrNotFound when the original
// holds no such entry, the copy has none, or the copy has finished.
func (db *DB) CopiedSlug(copyID, oldSlug string) (slug string, err error) {
	if !shareid.ValidID(copyID) {
		return "", ErrNotFound
	}
	err = db.read(func(tx *sql.Tx) error {
		srcID, err := copySource(tx, copyID)
		if err != nil {
			return err
		}
		if srcID == "" {
			return ErrNotFound
		}
		err = tx.QueryRow(`SELECT c.slug FROM files s JOIN files c ON c.share_id = ? AND c.path = s.path
			WHERE s.share_id = ? AND s.slug = ?
			UNION ALL
			SELECT c.slug FROM linked_slugs s JOIN linked_slugs c ON c.share_id = ? AND c.rel = s.rel
			WHERE s.share_id = ? AND s.slug = ? LIMIT 1`,
			copyID, srcID, oldSlug, copyID, srcID, oldSlug).Scan(&slug)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return slug, err
}

// copySource answers the original a copy in progress reads from, "" for a
// share that is not copying, ErrNotFound for no share.
func copySource(tx *sql.Tx, copyID string) (string, error) {
	var src sql.NullString
	err := tx.QueryRow(`SELECT copying_from FROM shares WHERE id = ?`, copyID).Scan(&src)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return src.String, err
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
		ids, err = queryStrings(tx, copyingSharesSQL)
		return err
	})
	slices.Sort(ids)
	return
}

// copyingSharesSQL reads the partial index shares_copying, which holds only
// the duplicates still copying. It asks for no order: ordered by id the
// planner walks the whole shares table instead, half a minute on a volume
// of ten million shares.
const copyingSharesSQL = `SELECT id FROM shares WHERE copying_from IS NOT NULL`
