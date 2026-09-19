package metadb

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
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

// Source is a linked drop's source and its filter state.
type Source struct {
	Path   string
	Fixed  bool
	Hidden int
}

// Drop is one drop and everything the metadata store knows about it.
type Drop struct {
	ID, Name, Owner       string
	Folder                bool
	Entry                 string
	Media, Listing, Catch bool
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
	Note                  string
	MaxBytes              int64
	MaxFiles              int
	Sources               []string
	Files                 []PendingFile
	CreatedAt             time.Time // zero = now; restore and migration keep the original
}

// newSlug mints a UUIDv4, the public token of one file.
func newSlug() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

const dropCols = `id, owner, name, folder, entry, media, listing, catch, note, closed, max_bytes, max_files,
	notify_off, seen_at, password_hash, password_gen, created_at, modified_at, expires_at, bytes, committed, files`

// scanDrop reads a drop and its child rows. maxFiles <= 0 reads every file.
func scanDrop(tx *sql.Tx, id string, maxFiles int) (Drop, error) {
	if !dropid.ValidID(id) {
		return Drop{}, ErrNotFound
	}
	var d Drop
	var seen, modified, expires sql.NullInt64
	var pw sql.NullString
	var created int64
	err := tx.QueryRow(`SELECT `+dropCols+` FROM drops WHERE id = ?`, id).Scan(
		&d.ID, &d.Owner, &d.Name, &d.Folder, &d.Entry, &d.Media, &d.Listing, &d.Catch, &d.Note, &d.Closed,
		&d.MaxBytes, &d.MaxFiles, &d.NotifyOff, &seen, &pw, &d.PasswordGen, &created, &modified, &expires,
		&d.Bytes, &d.Committed, &d.FileCount)
	if errors.Is(err, sql.ErrNoRows) {
		return Drop{}, ErrNotFound
	}
	if err != nil {
		return Drop{}, err
	}
	d.SeenAt, d.ModifiedAt, d.ExpiresAt = fromNSPtr(seen), fromNSPtr(modified), fromNSPtr(expires)
	d.PasswordHash = pw.String
	d.CreatedAt = fromNS(created)

	q := `SELECT path, slug, size, sha256, mime, pending, committed_at, added_at, upload_session FROM files WHERE drop_id = ? ORDER BY path`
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
		var f File
		var sha sql.NullString
		var ca, aa sql.NullInt64
		if err := rows.Scan(&f.Path, &f.Slug, &f.Size, &sha, &f.Mime, &f.Pending, &ca, &aa, &f.UploadSession); err != nil {
			rows.Close()
			return Drop{}, err
		}
		f.SHA256 = sha.String
		f.CommittedAt, f.AddedAt = fromNSPtr(ca), fromNSPtr(aa)
		d.Files = append(d.Files, f)
	}
	rows.Close()
	d.Truncated = maxFiles > 0 && d.FileCount > len(d.Files)

	rows, err = tx.Query(`SELECT path FROM folders WHERE drop_id = ? ORDER BY path`, id)
	if err != nil {
		return Drop{}, err
	}
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			rows.Close()
			return Drop{}, err
		}
		d.Folders = append(d.Folders, p)
	}
	rows.Close()

	rows, err = tx.Query(`SELECT kind, apply_at, clear, password_hash, expires_at FROM scheduled WHERE drop_id = ? ORDER BY kind`, id)
	if err != nil {
		return Drop{}, err
	}
	for rows.Next() {
		var s Scheduled
		var applyAt int64
		var hash sql.NullString
		var exp sql.NullInt64
		if err := rows.Scan(&s.Kind, &applyAt, &s.Clear, &hash, &exp); err != nil {
			rows.Close()
			return Drop{}, err
		}
		s.ApplyAt, s.PasswordHash, s.ExpiresAt = fromNS(applyAt), hash.String, fromNSPtr(exp)
		d.Scheduled = append(d.Scheduled, s)
	}
	rows.Close()

	rows, err = tx.Query(`SELECT s.source, s.fixed,
		(SELECT count(*) FROM source_paths p WHERE p.drop_id = s.drop_id AND p.source = s.source AND p.kind = 'hidden')
		FROM drop_sources s WHERE s.drop_id = ? ORDER BY s.position`, id)
	if err != nil {
		return Drop{}, err
	}
	for rows.Next() {
		var s Source
		if err := rows.Scan(&s.Path, &s.Fixed, &s.Hidden); err != nil {
			rows.Close()
			return Drop{}, err
		}
		d.Sources = append(d.Sources, s)
	}
	rows.Close()
	return d, nil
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
		if _, err := tx.Exec(`INSERT INTO drops(id, owner, name, name_lower, folder, entry, media, listing, catch, note,
			max_bytes, max_files, password_hash, created_at, expires_at)
			VALUES(?, ?, ?, lower(?), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, o.Owner, o.Name, o.Name, o.Folder, o.Entry, o.Media, o.Listing, o.Catch, o.Note,
			o.MaxBytes, o.MaxFiles, pw, toNS(created), toNSPtr(o.ExpiresAt)); err != nil {
			return err
		}
		for _, f := range o.Files {
			if _, err := tx.Exec(`INSERT INTO files(drop_id, path, slug, size, pending) VALUES(?, ?, ?, ?, 1)`,
				id, f.Path, newSlug(), f.Size); err != nil {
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
