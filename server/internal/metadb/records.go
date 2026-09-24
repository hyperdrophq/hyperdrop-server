package metadb

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"sort"
	"strconv"
	"strings"
	"time"

	"hyperdrop/server/internal/shareid"
)

// ShareRecord is one share as a backup or a migration carries it: everything
// the rows hold, exported from them and imported back as given. Only
// committed files ride it; a pending row is a promise the other side cannot
// keep.
type ShareRecord struct {
	ID           string                 `json:"id"`
	Name         string                 `json:"name"`
	Owner        string                 `json:"owner"`
	Folder       bool                   `json:"folder,omitempty"`
	Entry        string                 `json:"entry,omitempty"`
	Media        bool                   `json:"media,omitempty"`
	Listing      bool                   `json:"listing,omitempty"`
	Inbox        bool                   `json:"receive,omitempty"`
	Text         bool                   `json:"text,omitempty"`
	Note         string                 `json:"note,omitempty"`
	Closed       bool                   `json:"closed,omitempty"`
	MaxBytes     int64                  `json:"maxBytes,omitempty"`
	MaxFiles     int                    `json:"maxFiles,omitempty"`
	NotifyOff    bool                   `json:"notifyOff,omitempty"`
	SeenAt       *time.Time             `json:"seenAt,omitempty"`
	PasswordHash string                 `json:"passwordHash,omitempty"`
	PasswordGen  int                    `json:"passwordGen"`
	CreatedAt    time.Time              `json:"createdAt"`
	ModifiedAt   *time.Time             `json:"modifiedAt,omitempty"`
	ExpiresAt    *time.Time             `json:"expiresAt,omitempty"`
	Files        []FileRecord           `json:"files"`
	Folders      []string               `json:"folders,omitempty"`
	Scheduled    []ScheduledRecord      `json:"scheduled,omitempty"`
	Sources      []SourceRecord         `json:"sources,omitempty"`
	Slugs        map[string]string      `json:"slugs,omitempty"` // linked entry relpath to slug
	Gallery      map[string]GalleryItem `json:"gallery,omitempty"`
}

// FileRecord is one committed file's row.
type FileRecord struct {
	Path          string     `json:"path"`
	Slug          string     `json:"slug"`
	Size          int64      `json:"size"`
	SHA256        string     `json:"sha256"`
	Mime          string     `json:"mime,omitempty"`
	CommittedAt   *time.Time `json:"committedAt,omitempty"`
	AddedAt       *time.Time `json:"addedAt,omitempty"`
	UploadSession string     `json:"uploadSession,omitempty"`
}

// ScheduledRecord is one scheduled change.
type ScheduledRecord struct {
	Kind         string     `json:"kind"`
	ApplyAt      time.Time  `json:"applyAt"`
	Clear        bool       `json:"clear,omitempty"`
	PasswordHash string     `json:"passwordHash,omitempty"`
	ExpiresAt    *time.Time `json:"expiresAt,omitempty"`
}

// SourceRecord is one linked source with its filter and, when the owner's
// allowlist no longer covers it, its revoke.
type SourceRecord struct {
	Path         string     `json:"path"`
	Fixed        *[]string  `json:"fixed,omitempty"`
	Hidden       []string   `json:"hidden,omitempty"`
	RevokedAt    *time.Time `json:"revokedAt,omitempty"`
	RevokedFiles *int       `json:"revokedFiles,omitempty"`
}

// Export reads one share into a record.
func (db *DB) Export(id string) (rec ShareRecord, err error) {
	err = db.read(func(tx *sql.Tx) error {
		d, err := scanShare(tx, id, 0)
		if err != nil {
			return err
		}
		rec = ShareRecord{
			ID: d.ID, Name: d.Name, Owner: d.Owner, Folder: d.Folder, Entry: d.Entry,
			Media: d.Media, Listing: d.Listing, Inbox: d.Inbox, Text: d.Text, Note: d.Note, Closed: d.Closed,
			MaxBytes: d.MaxBytes, MaxFiles: d.MaxFiles, NotifyOff: d.NotifyOff, SeenAt: d.SeenAt,
			PasswordHash: d.PasswordHash, PasswordGen: d.PasswordGen, CreatedAt: d.CreatedAt,
			ModifiedAt: d.ModifiedAt, ExpiresAt: d.ExpiresAt, Folders: d.Folders,
		}
		for _, f := range d.Files {
			if f.Pending {
				continue
			}
			rec.Files = append(rec.Files, FileRecord{Path: f.Path, Slug: f.Slug, Size: f.Size,
				SHA256: f.SHA256, Mime: f.Mime, CommittedAt: f.CommittedAt, AddedAt: f.AddedAt,
				UploadSession: f.UploadSession})
		}
		for _, s := range d.Scheduled {
			rec.Scheduled = append(rec.Scheduled, ScheduledRecord{Kind: s.Kind, ApplyAt: s.ApplyAt,
				Clear: s.Clear, PasswordHash: s.PasswordHash, ExpiresAt: s.ExpiresAt})
		}
		if len(d.Sources) > 0 {
			if rec.Sources, err = exportSources(tx, id, d.Sources); err != nil {
				return err
			}
		}
		if rec.Slugs, err = exportSlugs(tx, id); err != nil {
			return err
		}
		rec.Gallery, err = exportGallery(tx, id)
		return err
	})
	return
}

// exportSources fills each source's fixed and hidden lists, in the order the
// share lists its sources.
func exportSources(tx *sql.Tx, id string, sources []Source) ([]SourceRecord, error) {
	out := make([]SourceRecord, 0, len(sources))
	at := make(map[string]int, len(sources))
	for _, s := range sources {
		r := SourceRecord{Path: s.Path, RevokedAt: s.RevokedAt, RevokedFiles: s.RevokedFiles}
		if s.Fixed {
			r.Fixed = &[]string{}
		}
		at[s.Path] = len(out)
		out = append(out, r)
	}
	rows, err := tx.Query(`SELECT source, kind, rel FROM source_paths WHERE share_id = ? ORDER BY source, kind, rel`, id)
	if err != nil {
		return nil, err
	}
	err = eachRow(rows, func() error {
		var source, kind, rel string
		if err := rows.Scan(&source, &kind, &rel); err != nil {
			return err
		}
		i, ok := at[source]
		if !ok {
			return nil
		}
		if kind == "fixed" {
			if out[i].Fixed != nil {
				*out[i].Fixed = append(*out[i].Fixed, rel)
			}
			return nil
		}
		out[i].Hidden = append(out[i].Hidden, rel)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// exportSlugs answers the share's linked-entry slugs, or nil when it has none.
func exportSlugs(tx *sql.Tx, id string) (map[string]string, error) {
	rows, err := tx.Query(`SELECT rel, slug FROM linked_slugs WHERE share_id = ? ORDER BY rel`, id)
	if err != nil {
		return nil, err
	}
	var out map[string]string
	err = eachRow(rows, func() error {
		var rel, slug string
		if err := rows.Scan(&rel, &slug); err != nil {
			return err
		}
		if out == nil {
			out = map[string]string{}
		}
		out[rel] = slug
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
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

// validateRecord applies the rules CreateShare and CommitFile apply, so a
// record can never write a row those paths would have refused.
func validateRecord(rec ShareRecord) error {
	if !shareid.ValidID(rec.ID) {
		return fmt.Errorf("%w: invalid share id %q", ErrBadRequest, rec.ID)
	}
	if rec.Owner == "" {
		return fmt.Errorf("%w: owner is required", ErrBadRequest)
	}
	if rec.Entry != "" && !shareid.ValidRelPath(rec.Entry) {
		return fmt.Errorf("%w: entry %q is not a relative path", ErrBadRequest, rec.Entry)
	}
	seen := map[string]bool{}
	for _, f := range rec.Files {
		if !shareid.ValidRelPath(f.Path) {
			return fmt.Errorf("%w: file path %q", ErrBadRequest, f.Path)
		}
		if f.Size < 0 {
			return fmt.Errorf("%w: file size for %q", ErrBadRequest, f.Path)
		}
		if !shareid.ValidSlug(f.Slug) {
			return fmt.Errorf("%w: slug %q of %q", ErrBadRequest, f.Slug, f.Path)
		}
		if seen[f.Path] {
			return fmt.Errorf("%w: duplicate file path %q", ErrBadRequest, f.Path)
		}
		seen[f.Path] = true
	}
	for _, p := range rec.Folders {
		if !shareid.ValidRelPath(p) {
			return fmt.Errorf("%w: folder %q", ErrBadRequest, p)
		}
	}
	for _, s := range rec.Scheduled {
		if !validKind(s.Kind) {
			return fmt.Errorf("%w: scheduled kind %q", ErrBadRequest, s.Kind)
		}
	}
	for rel, slug := range rec.Slugs {
		if !shareid.ValidRelPath(rel) || !shareid.ValidSlug(slug) {
			return fmt.Errorf("%w: linked slug %q of %q", ErrBadRequest, slug, rel)
		}
	}
	for slug := range rec.Gallery {
		if !shareid.ValidSlug(slug) {
			return fmt.Errorf("%w: gallery slug %q", ErrBadRequest, slug)
		}
	}
	return nil
}

// Import writes a record as given. An existing share of that id is replaced
// (its rows cascade away first); the owner must exist, or the write fails
// with ErrConflict. Every path, slug and hash is validated as CreateShare and
// CommitFile validate them. The change journal records the share once.
func (db *DB) Import(rec ShareRecord) error {
	if err := validateRecord(rec); err != nil {
		return err
	}
	return db.commit(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM shares WHERE id = ?`, rec.ID); err != nil {
			return err
		}
		if err := insertShareRecord(tx, rec); err != nil {
			return err
		}
		return recordChange(tx, rec.Owner, rec.ID, false, time.Now())
	})
}

// insertShareRecord writes the share and every child row it carries. The
// counters are left to the triggers, so the file rows settle them.
func insertShareRecord(tx *sql.Tx, rec ShareRecord) error {
	var pw any
	if rec.PasswordHash != "" {
		pw = rec.PasswordHash
	}
	if _, err := tx.Exec(`INSERT INTO shares(id, owner, name, name_lower, folder, entry, media, listing, inbox, text, note,
		closed, max_bytes, max_files, notify_off, seen_at, password_hash, password_gen, created_at, modified_at, expires_at)
		VALUES(?, ?, ?, lower(?), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.Owner, rec.Name, rec.Name, rec.Folder, rec.Entry, rec.Media, rec.Listing, rec.Inbox, rec.Text, rec.Note,
		rec.Closed, rec.MaxBytes, rec.MaxFiles, rec.NotifyOff, toNSPtr(rec.SeenAt), pw, rec.PasswordGen,
		toNS(rec.CreatedAt), toNSPtr(rec.ModifiedAt), toNSPtr(rec.ExpiresAt)); err != nil {
		if strings.Contains(err.Error(), "FOREIGN KEY") {
			return fmt.Errorf("%w: owner %q does not exist", ErrConflict, rec.Owner)
		}
		return checkErr(err)
	}
	for _, f := range rec.Files {
		var sha any
		if f.SHA256 != "" {
			sha = f.SHA256
		}
		committed := toNSPtr(f.CommittedAt)
		if _, err := tx.Exec(`INSERT INTO files(share_id, path, slug, size, sha256, mime, pending, committed_at,
			added_at, upload_session, declared_at) VALUES(?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)`,
			rec.ID, f.Path, f.Slug, f.Size, sha, f.Mime, committed, toNSPtr(f.AddedAt), f.UploadSession, committed); err != nil {
			return err
		}
	}
	for _, p := range rec.Folders {
		if _, err := tx.Exec(`INSERT INTO folders(share_id, path) VALUES(?, ?)`, rec.ID, p); err != nil {
			return err
		}
	}
	for _, s := range rec.Scheduled {
		var hash any
		if s.PasswordHash != "" {
			hash = s.PasswordHash
		}
		if _, err := tx.Exec(`INSERT INTO scheduled(share_id, kind, apply_at, clear, password_hash, expires_at)
			VALUES(?, ?, ?, ?, ?, ?)`, rec.ID, s.Kind, toNS(s.ApplyAt), s.Clear, hash, toNSPtr(s.ExpiresAt)); err != nil {
			return err
		}
	}
	for i, s := range rec.Sources {
		var files any
		if s.RevokedFiles != nil {
			files = *s.RevokedFiles
		}
		if _, err := tx.Exec(`INSERT INTO share_sources(share_id, source, position, fixed, revoked_at, revoked_files)
			VALUES(?, ?, ?, ?, ?, ?)`, rec.ID, s.Path, i, s.Fixed != nil, toNSPtr(s.RevokedAt), files); err != nil {
			return err
		}
		if s.Fixed != nil {
			for _, rel := range *s.Fixed {
				if _, err := tx.Exec(`INSERT OR IGNORE INTO source_paths(share_id, source, kind, rel) VALUES(?, ?, 'fixed', ?)`,
					rec.ID, s.Path, rel); err != nil {
					return err
				}
			}
		}
		for _, rel := range s.Hidden {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO source_paths(share_id, source, kind, rel) VALUES(?, ?, 'hidden', ?)`,
				rec.ID, s.Path, rel); err != nil {
				return err
			}
		}
	}
	for rel, slug := range rec.Slugs {
		if _, err := tx.Exec(`INSERT INTO linked_slugs(share_id, rel, slug) VALUES(?, ?, ?)`, rec.ID, rel, slug); err != nil {
			return err
		}
	}
	for slug, it := range rec.Gallery {
		var w, h, ms any
		if it.Width > 0 {
			w = it.Width
		}
		if it.Height > 0 {
			h = it.Height
		}
		if it.DurationMS > 0 {
			ms = it.DurationMS
		}
		if _, err := tx.Exec(`INSERT INTO gallery(share_id, slug, width, height, duration_ms, taken_at) VALUES(?, ?, ?, ?, ?, ?)`,
			rec.ID, slug, w, h, ms, toNSPtr(it.TakenAt)); err != nil {
			return err
		}
	}
	return nil
}

// Fingerprint identifies the state a migration is supposed to reproduce:
// a change that matters changes it, nothing else does.
type Fingerprint string

// fingerprintWriter feeds one share's canonical fields to a hash. A record
// and the rows it came from go through this one definition, so the two
// cannot drift.
type fingerprintWriter struct{ h hash.Hash }

func newFingerprintWriter() *fingerprintWriter { return &fingerprintWriter{h: sha256.New()} }

func (w *fingerprintWriter) head(id, name, owner string, folder bool, entry, passwordHash string,
	passwordGen int, createdAt time.Time, expiresAt *time.Time) {
	fmt.Fprintf(w.h, "%s\n%s\n%s\n%t\n%s\n%s\n%d\n%d\n", id, name, owner, folder, entry,
		passwordHash, passwordGen, createdAt.UnixNano())
	if expiresAt != nil {
		fmt.Fprintf(w.h, "exp:%d\n", expiresAt.UnixNano())
	} else {
		w.h.Write([]byte("exp:-\n"))
	}
}

func (w *fingerprintWriter) source(path string) { fmt.Fprintf(w.h, "src:%s\n", path) }

func (w *fingerprintWriter) file(path string, size int64, slug, sha string, committedAt *time.Time) {
	var at int64
	if committedAt != nil {
		at = committedAt.UnixNano()
	}
	fmt.Fprintf(w.h, "%s\n%d\n%s\n%s\n%d\n", path, size, slug, sha, at)
}

func (w *fingerprintWriter) sum() Fingerprint { return Fingerprint(hex.EncodeToString(w.h.Sum(nil))) }

// FingerprintOf hashes a record's canonical fields and its files in path
// order. A record exported from a share and the same share read by
// Fingerprints answer the same value, so a destination can compare what it
// holds with what a source reports.
func FingerprintOf(rec ShareRecord) Fingerprint {
	w := newFingerprintWriter()
	w.head(rec.ID, rec.Name, rec.Owner, rec.Folder, rec.Entry, rec.PasswordHash, rec.PasswordGen,
		rec.CreatedAt, rec.ExpiresAt)
	for _, s := range rec.Sources {
		if s.RevokedAt != nil {
			w.source(s.Path + "\x00" + strconv.FormatInt(toNS(*s.RevokedAt), 10))
		} else {
			w.source(s.Path)
		}
	}
	files := append([]FileRecord(nil), rec.Files...)
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	for _, f := range files {
		w.file(f.Path, f.Size, f.Slug, f.SHA256, f.CommittedAt)
	}
	return w.sum()
}

// Fingerprints answers every share's fingerprint: the shares in id order,
// their sources in the order each share lists them, and their committed
// files in share then path order.
func (db *DB) Fingerprints() (map[string]Fingerprint, error) {
	out := map[string]Fingerprint{}
	writers := map[string]*fingerprintWriter{}
	err := db.read(func(tx *sql.Tx) error {
		var ids []string
		rows, err := tx.Query(`SELECT id, name, owner, folder, entry, password_hash, password_gen, created_at, expires_at
			FROM shares ORDER BY id`)
		if err != nil {
			return err
		}
		err = eachRow(rows, func() error {
			var id, name, owner, entry string
			var folder bool
			var pw sql.NullString
			var gen int
			var created int64
			var expires sql.NullInt64
			if err := rows.Scan(&id, &name, &owner, &folder, &entry, &pw, &gen, &created, &expires); err != nil {
				return err
			}
			w := newFingerprintWriter()
			w.head(id, name, owner, folder, entry, pw.String, gen, fromNS(created), fromNSPtr(expires))
			writers[id] = w
			ids = append(ids, id)
			return nil
		})
		if err != nil {
			return err
		}
		rows, err = tx.Query(`SELECT share_id, source, revoked_at FROM share_sources ORDER BY share_id, position`)
		if err != nil {
			return err
		}
		err = eachRow(rows, func() error {
			var id, source string
			var revoked sql.NullInt64
			if err := rows.Scan(&id, &source, &revoked); err != nil {
				return err
			}
			if w := writers[id]; w != nil {
				if revoked.Valid {
					w.source(source + "\x00" + strconv.FormatInt(revoked.Int64, 10))
				} else {
					w.source(source)
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		rows, err = tx.Query(`SELECT share_id, path, size, slug, sha256, committed_at FROM files
			WHERE pending = 0 ORDER BY share_id, path`)
		if err != nil {
			return err
		}
		err = eachRow(rows, func() error {
			var id, path, slug string
			var size int64
			var sha sql.NullString
			var committed sql.NullInt64
			if err := rows.Scan(&id, &path, &size, &slug, &sha, &committed); err != nil {
				return err
			}
			if w := writers[id]; w != nil {
				w.file(path, size, slug, sha.String, fromNSPtr(committed))
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, id := range ids {
			out[id] = writers[id].sum()
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// HashLocation names one committed file of owner carrying hash ("" owner:
// any account), for a restore or a migration that already holds the bytes
// under another path. Rows of exceptShare ("" none) do not count, which is
// how a caller asks for a second copy once the first location turns out to
// name a file whose bytes are gone. ErrNotFound when nobody holds it.
func (db *DB) HashLocation(owner, hash, exceptShare string) (shareID, path string, err error) {
	err = db.read(func(tx *sql.Tx) error {
		err := tx.QueryRow(`SELECT f.share_id, f.path FROM files f JOIN shares d ON d.id = f.share_id
			WHERE f.pending = 0 AND f.sha256 = ? AND (? = '' OR d.owner = ?) AND (? = '' OR f.share_id <> ?)
			ORDER BY f.share_id, f.path LIMIT 1`, hash, owner, owner, exceptShare, exceptShare).Scan(&shareID, &path)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return
}
