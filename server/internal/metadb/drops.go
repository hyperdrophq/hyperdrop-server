package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"hyperdrop/server/internal/dropid"
)

// File is one manifest entry, committed or still pending an upload.
type File struct {
	Path, Slug           string
	Size                 int64
	SHA256, Mime         string
	Pending              bool
	CommittedAt, AddedAt *time.Time
	UploadSession        string
}

// Scheduled is one scheduled change; Kind is "password" or "expiry".
type Scheduled struct {
	Kind         string
	ApplyAt      time.Time
	Clear        bool
	PasswordHash string
	ExpiresAt    *time.Time
}

// Source is a linked drop's source and its filter state. RevokedAt is set
// while the owner's allowlist no longer covers the source: the drop then
// lists and serves nothing from it, and RevokedFiles is how many entries it
// listed at that moment (nil when the folder could not be read then).
type Source struct {
	Path         string
	Fixed        bool
	Hidden       int
	RevokedAt    *time.Time
	RevokedFiles *int
}

func (s Source) Revoked() bool { return s.RevokedAt != nil }

// Drop is one drop and everything the metadata store knows about it.
type Drop struct {
	ID, Name, Owner       string
	Folder                bool
	Entry                 string
	Media, Listing, Catch bool
	Text                  bool // one text file, opened as that file; never a catch, never another View answer
	Note                  string
	Closed                bool
	MaxBytes              int64
	MaxFiles              int
	NotifyOff             bool
	SeenAt                *time.Time
	PasswordHash          string
	PasswordGen           int
	CreatedAt             time.Time
	ModifiedAt, ExpiresAt *time.Time
	Bytes                 int64
	Committed, FileCount  int // the counters, always filled
	Visitors              int // distinct visitor tokens, kept by the visitors triggers
	Files                 []File
	Truncated             bool // Files may be a window; then Truncated is true
	Folders               []string
	Scheduled             []Scheduled
	Sources               []Source
}

func (d Drop) Linked() bool      { return len(d.Sources) > 0 }
func (d Drop) HasPassword() bool { return d.PasswordHash != "" }

// PendingFile is one file a caller declares up front, before it uploads.
type PendingFile struct {
	Path string
	Size int64
}

// CreateOptions is what CreateDrop needs to create a drop.
type CreateOptions struct {
	ID                    string // "" mints one; restore and migration pass the original
	Name, Owner           string
	Folder                bool
	Entry                 string
	PasswordHash          string
	ExpiresAt             *time.Time
	Media, Listing, Catch bool
	Text                  bool
	Note                  string
	MaxBytes              int64
	MaxFiles              int
	Sources               []string
	Files                 []PendingFile
	CreatedAt             time.Time // zero = now; restore and migration keep the original
}

// newSlug mints a UUIDv4, the public token of one file.
func newSlug() string { return dropid.NewSlug() }

const dropCols = `id, owner, name, folder, entry, media, listing, catch, note, closed, max_bytes, max_files,
	notify_off, seen_at, password_hash, password_gen, created_at, modified_at, expires_at, bytes, committed, files, visitors, text`

// rowScanner is what *sql.Row and *sql.Rows have in common, so one column
// mapping serves a single-row read and a batched one.
type rowScanner interface{ Scan(dest ...any) error }

// scanDropRow maps one drops row selected in dropCols order onto a Drop.
// The child rows (files, folders, scheduled, sources) are the caller's.
func scanDropRow(sc rowScanner) (Drop, error) {
	var d Drop
	var seen, modified, expires sql.NullInt64
	var pw sql.NullString
	var created int64
	if err := sc.Scan(
		&d.ID, &d.Owner, &d.Name, &d.Folder, &d.Entry, &d.Media, &d.Listing, &d.Catch, &d.Note, &d.Closed,
		&d.MaxBytes, &d.MaxFiles, &d.NotifyOff, &seen, &pw, &d.PasswordGen, &created, &modified, &expires,
		&d.Bytes, &d.Committed, &d.FileCount, &d.Visitors, &d.Text); err != nil {
		return Drop{}, err
	}
	d.SeenAt, d.ModifiedAt, d.ExpiresAt = fromNSPtr(seen), fromNSPtr(modified), fromNSPtr(expires)
	d.PasswordHash = pw.String
	d.CreatedAt = fromNS(created)
	return d, nil
}

// scheduledCols selects one scheduled row; scanScheduledRow maps it.
const scheduledCols = `kind, apply_at, clear, password_hash, expires_at`

func scanScheduledRow(sc rowScanner, extra ...any) (Scheduled, error) {
	var s Scheduled
	var applyAt int64
	var hash sql.NullString
	var exp sql.NullInt64
	dest := append([]any{&s.Kind, &applyAt, &s.Clear, &hash, &exp}, extra...)
	if err := sc.Scan(dest...); err != nil {
		return Scheduled{}, err
	}
	s.ApplyAt, s.PasswordHash, s.ExpiresAt = fromNS(applyAt), hash.String, fromNSPtr(exp)
	return s, nil
}

// sourceCols selects one source of the drop_sources rows aliased s, with the
// count of paths hidden under it; scanSourceRow maps it.
const sourceCols = `s.source, s.fixed,
	(SELECT count(*) FROM source_paths p WHERE p.drop_id = s.drop_id AND p.source = s.source AND p.kind = 'hidden'),
	s.revoked_at, s.revoked_files`

func scanSourceRow(sc rowScanner, extra ...any) (Source, error) {
	var src Source
	var revokedAt, revokedFiles sql.NullInt64
	dest := append([]any{&src.Path, &src.Fixed, &src.Hidden, &revokedAt, &revokedFiles}, extra...)
	if err := sc.Scan(dest...); err != nil {
		return Source{}, err
	}
	if revokedAt.Valid {
		at := fromNS(revokedAt.Int64)
		src.RevokedAt = &at
	}
	if revokedFiles.Valid {
		n := int(revokedFiles.Int64)
		src.RevokedFiles = &n
	}
	return src, nil
}

// scanDrop reads a drop and its child rows. maxFiles <= 0 reads every file.
func scanDrop(tx *sql.Tx, id string, maxFiles int) (Drop, error) {
	if !dropid.ValidID(id) {
		return Drop{}, ErrNotFound
	}
	d, err := scanDropRow(tx.QueryRow(`SELECT `+dropCols+` FROM drops WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Drop{}, ErrNotFound
	}
	if err != nil {
		return Drop{}, err
	}

	q := `SELECT ` + fileCols + ` FROM files WHERE drop_id = ? ORDER BY path`
	args := []any{id}
	if maxFiles > 0 {
		q += ` LIMIT ?`
		args = append(args, maxFiles)
	}
	rows, err := tx.Query(q, args...)
	if err != nil {
		return Drop{}, err
	}
	for rows.Next() {
		f, err := scanFileRow(rows)
		if err != nil {
			rows.Close()
			return Drop{}, err
		}
		d.Files = append(d.Files, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return Drop{}, err
	}
	d.Truncated = maxFiles > 0 && d.FileCount > len(d.Files)

	rows, err = tx.Query(`SELECT path FROM folders WHERE drop_id = ? ORDER BY path`, id)
	if err != nil {
		return Drop{}, err
	}
	if d.Folders, err = scanStrings(rows); err != nil {
		return Drop{}, err
	}

	rows, err = tx.Query(`SELECT `+scheduledCols+` FROM scheduled WHERE drop_id = ? ORDER BY kind`, id)
	if err != nil {
		return Drop{}, err
	}
	for rows.Next() {
		s, err := scanScheduledRow(rows)
		if err != nil {
			rows.Close()
			return Drop{}, err
		}
		d.Scheduled = append(d.Scheduled, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return Drop{}, err
	}

	rows, err = tx.Query(`SELECT `+sourceCols+` FROM drop_sources s WHERE s.drop_id = ? ORDER BY s.position`, id)
	if err != nil {
		return Drop{}, err
	}
	for rows.Next() {
		src, err := scanSourceRow(rows)
		if err != nil {
			rows.Close()
			return Drop{}, err
		}
		d.Sources = append(d.Sources, src)
	}
	rows.Close()
	return d, rows.Err()
}

func (db *DB) Drop(id string) (d Drop, err error) {
	err = db.read(func(tx *sql.Tx) error { d, err = scanDrop(tx, id, 0); return err })
	return
}

func (db *DB) DropCapped(id string, maxFiles int) (d Drop, err error) {
	err = db.read(func(tx *sql.Tx) error { d, err = scanDrop(tx, id, maxFiles); return err })
	return
}

func validateCreate(o CreateOptions) error {
	if o.Owner == "" {
		return fmt.Errorf("%w: owner is required", ErrBadRequest)
	}
	if o.ID != "" && !dropid.ValidID(o.ID) {
		return fmt.Errorf("%w: invalid drop id", ErrBadRequest)
	}
	if o.Entry != "" && !dropid.ValidRelPath(o.Entry) {
		return fmt.Errorf("%w: entry %q is not a relative path", ErrBadRequest, o.Entry)
	}
	answers := 0
	if o.Entry != "" {
		answers++
	}
	if o.Media {
		answers++
	}
	if o.Listing {
		answers++
	}
	if answers > 1 {
		return fmt.Errorf("%w: entry, media and listing are mutually exclusive", ErrBadRequest)
	}
	if o.Text {
		switch {
		case o.Catch:
			return fmt.Errorf("%w: a drop is a text drop or a catch, never both", ErrBadRequest)
		case answers > 0:
			return fmt.Errorf("%w: a text drop opens as its file and takes no entry, gallery or listing", ErrBadRequest)
		case len(o.Sources) > 0:
			return fmt.Errorf("%w: a text drop holds one uploaded file, never a server folder", ErrBadRequest)
		case len(o.Files) > 1:
			return fmt.Errorf("%w: a text drop's manifest declares at most one file, not %d", ErrBadRequest, len(o.Files))
		}
	}
	seen := map[string]bool{}
	for _, f := range o.Files {
		if !dropid.ValidRelPath(f.Path) {
			return fmt.Errorf("%w: manifest path %q", ErrBadRequest, f.Path)
		}
		if f.Size < 0 {
			return fmt.Errorf("%w: manifest size for %q", ErrBadRequest, f.Path)
		}
		if seen[f.Path] {
			return fmt.Errorf("%w: duplicate manifest path %q", ErrBadRequest, f.Path)
		}
		seen[f.Path] = true
	}
	return nil
}

// CreateDrop inserts the drop, its manifest rows and its sources, and
// records the change. The caller (API or restore) has already validated
// name length, source boundaries and the catch defaults.
func (db *DB) CreateDrop(o CreateOptions) (d Drop, err error) {
	if err := validateCreate(o); err != nil {
		return Drop{}, err
	}
	err = db.commit(func(tx *sql.Tx) error {
		if _, err := scanUser(tx, o.Owner); err != nil {
			return fmt.Errorf("%w: owner %q", ErrBadRequest, o.Owner)
		}
		id := o.ID
		if id == "" {
			id = dropid.NewID()
		} else {
			var n int
			if err := tx.QueryRow(`SELECT count(*) FROM drops WHERE id = ?`, id).Scan(&n); err != nil {
				return err
			}
			if n > 0 {
				return fmt.Errorf("%w: drop %s exists", ErrConflict, id)
			}
		}
		now := time.Now()
		created := o.CreatedAt
		if created.IsZero() {
			created = now
		}
		var pw any
		if o.PasswordHash != "" {
			pw = o.PasswordHash
		}
		if _, err := tx.Exec(`INSERT INTO drops(id, owner, name, name_lower, folder, entry, media, listing, catch, text, note,
			max_bytes, max_files, password_hash, created_at, expires_at)
			VALUES(?, ?, ?, lower(?), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, o.Owner, o.Name, o.Name, o.Folder, o.Entry, o.Media, o.Listing, o.Catch, o.Text, o.Note,
			o.MaxBytes, o.MaxFiles, pw, toNS(created), toNSPtr(o.ExpiresAt)); err != nil {
			return err
		}
		for _, f := range o.Files {
			if _, err := tx.Exec(`INSERT INTO files(drop_id, path, slug, size, pending, declared_at) VALUES(?, ?, ?, ?, 1, ?)`,
				id, f.Path, newSlug(), f.Size, toNS(now)); err != nil {
				return err
			}
		}
		for i, s := range o.Sources {
			if _, err := tx.Exec(`INSERT INTO drop_sources(drop_id, source, position) VALUES(?, ?, ?)`, id, s, i); err != nil {
				return err
			}
		}
		if err := recordChange(tx, o.Owner, id, false, now); err != nil {
			return err
		}
		d, err = scanDrop(tx, id, 0)
		return err
	})
	return
}

// UpdateOptions is one edit. A Set* flag says the field is present; the value
// beside it is what to write.
type UpdateOptions struct {
	SetPassword  bool
	PasswordHash string // "" with SetPassword removes the password
	SetExpiry    bool
	ExpiresAt    *time.Time // nil with SetExpiry = never
	SetName      bool
	Name         string // already validated by the API
	SetFolder    bool
	Folder       bool // whether the drop reads as a folder rather than one file
	SetEntry     bool
	Entry        string // "" = back to the listing
	SetMedia     bool
	Media        bool
	SetListing   bool
	Listing      bool
	SetClosed    bool
	Closed       bool
	SetNote      bool
	Note         string
	SetNotify    bool
	Notify       bool       // true = announce; stored inverted
	SeenAt       *time.Time // kept only when later than the stored one
}

func (o UpdateOptions) empty() bool { return !o.editsFields() && o.SeenAt == nil }

// editsFields reports whether o carries a field other than SeenAt. Reading a
// drop is not an edit, so a SeenAt-only update leaves modified_at alone.
func (o UpdateOptions) editsFields() bool {
	return o.SetPassword || o.SetExpiry || o.SetName || o.SetEntry || o.SetMedia || o.SetListing ||
		o.SetClosed || o.SetNote || o.SetNotify || o.SetFolder
}

// applyUpdate writes o onto the row inside tx. The opens-as CHECK constraint
// enforces one View answer on the resulting state; its failure is reported
// as ErrBadRequest.
func applyUpdate(tx *sql.Tx, id string, o UpdateOptions, now time.Time) error {
	set := func(col string, v any) error {
		_, err := tx.Exec(`UPDATE drops SET `+col+` = ? WHERE id = ?`, v, id)
		return err
	}
	if o.SetName {
		if _, err := tx.Exec(`UPDATE drops SET name = ?, name_lower = lower(?) WHERE id = ?`, o.Name, o.Name, id); err != nil {
			return err
		}
	}
	if o.SetPassword {
		var pw any
		if o.PasswordHash != "" {
			pw = o.PasswordHash
		}
		if _, err := tx.Exec(`UPDATE drops SET password_hash = ?, password_gen = password_gen + 1 WHERE id = ?`, pw, id); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM scheduled WHERE drop_id = ? AND kind = ?`, id, ScheduledPassword); err != nil {
			return err
		}
	}
	if o.SetExpiry {
		if err := set("expires_at", toNSPtr(o.ExpiresAt)); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM scheduled WHERE drop_id = ? AND kind = ?`, id, ScheduledExpiry); err != nil {
			return err
		}
	}
	if o.SetFolder {
		if err := set("folder", o.Folder); err != nil {
			return err
		}
	}
	if o.SetEntry && o.Entry != "" && !dropid.ValidRelPath(o.Entry) {
		return fmt.Errorf("%w: entry %q", ErrBadRequest, o.Entry)
	}
	if o.SetEntry || o.SetMedia || o.SetListing {
		var text bool
		if err := tx.QueryRow(`SELECT text FROM drops WHERE id = ?`, id).Scan(&text); err != nil {
			return err
		}
		if text {
			return ErrTextDrop
		}
	}
	if err := setOpens(tx, id, o); err != nil {
		return checkErr(err)
	}
	if o.SetClosed {
		if err := set("closed", o.Closed); err != nil {
			return err
		}
	}
	if o.SetNote {
		if err := set("note", o.Note); err != nil {
			return err
		}
	}
	if o.SetNotify {
		if err := set("notify_off", !o.Notify); err != nil {
			return err
		}
	}
	if o.SeenAt != nil {
		if _, err := tx.Exec(`UPDATE drops SET seen_at = ? WHERE id = ? AND (seen_at IS NULL OR seen_at < ?)`, toNS(*o.SeenAt), id, toNS(*o.SeenAt)); err != nil {
			return err
		}
	}
	if !o.editsFields() {
		return nil
	}
	return touch(tx, id, now)
}

// setOpens writes whichever of entry, media and listing o carries, in ONE
// statement. The CHECK constraint is evaluated per statement, so writing them
// one at a time would refuse a swap of the View answer (listing to gallery,
// say) on the half-written row, although the state it asks for holds a single
// answer. Fields o leaves alone keep their stored value and are judged
// alongside the ones it sets.
func setOpens(tx *sql.Tx, id string, o UpdateOptions) error {
	var cols []string
	var args []any
	if o.SetEntry {
		cols, args = append(cols, "entry = ?"), append(args, o.Entry)
	}
	if o.SetMedia {
		cols, args = append(cols, "media = ?"), append(args, o.Media)
	}
	if o.SetListing {
		cols, args = append(cols, "listing = ?"), append(args, o.Listing)
	}
	if len(cols) == 0 {
		return nil
	}
	_, err := tx.Exec(`UPDATE drops SET `+strings.Join(cols, ", ")+` WHERE id = ?`, append(args, id)...)
	return err
}

// checkErr maps a CHECK constraint failure to ErrBadRequest.
func checkErr(err error) error {
	if err != nil && strings.Contains(err.Error(), "CHECK") {
		return fmt.Errorf("%w: entry, media and listing are mutually exclusive", ErrBadRequest)
	}
	return err
}

// updateDrop writes o onto the drop, records the change and reads the drop
// back, all inside the caller's transaction. ApplyDue shares it so a due row
// is applied under the same rules as an immediate edit.
func updateDrop(tx *sql.Tx, id string, o UpdateOptions, now time.Time) (Drop, error) {
	h, err := readHead(tx, id)
	if err != nil {
		return Drop{}, err
	}
	if err := applyUpdate(tx, id, o, now); err != nil {
		return Drop{}, err
	}
	if err := recordChange(tx, h.owner, id, false, now); err != nil {
		return Drop{}, err
	}
	return scanDrop(tx, id, 0)
}

func (db *DB) UpdateDrop(id string, o UpdateOptions) (d Drop, err error) {
	if o.empty() {
		return Drop{}, fmt.Errorf("%w: nothing to update", ErrBadRequest)
	}
	err = db.commit(func(tx *sql.Tx) error {
		var uerr error
		d, uerr = updateDrop(tx, id, o, time.Now())
		return uerr
	})
	return
}

// MarkSeen moves the owner's read watermark forward, never back.
func (db *DB) MarkSeen(id string, at time.Time) error {
	t := at
	_, err := db.UpdateDrop(id, UpdateOptions{SeenAt: &t})
	return err
}

// Expired lists drops whose expiry has passed. The partial index makes this
// O(drops with an expiry).
func (db *DB) Expired(now time.Time) (ids []string, err error) {
	err = db.read(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id FROM drops WHERE expires_at IS NOT NULL AND expires_at < ? ORDER BY expires_at`, toNS(now))
		if err != nil {
			return err
		}
		ids, err = scanStrings(rows)
		return err
	})
	return
}

// DeleteDrop removes the drop and everything under it in one statement and
// records the deletion. The caller removes the directory afterwards.
func (db *DB) DeleteDrop(id string) error {
	if !dropid.ValidID(id) {
		return ErrNotFound
	}
	return db.commit(func(tx *sql.Tx) error {
		var owner string
		err := tx.QueryRow(`SELECT owner FROM drops WHERE id = ?`, id).Scan(&owner)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM drops WHERE id = ?`, id); err != nil {
			return err
		}
		return recordChange(tx, owner, id, true, time.Now())
	})
}
