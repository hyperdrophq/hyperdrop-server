package metadb

import (
	"database/sql"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	"hyperdrop/server/internal/shareid"
)

// CommitInput is what sharefs.Commit learned about the staged bytes plus who
// is committing. Anonymous marks the public inbox PUT, which is capped by
// the share's own limits as well as the owner's. Replaces names the file an
// upload takes the place of once it commits (?replaces=), and ReplaceAll
// marks one that becomes the share's only file (?replaceAll=1): the one way
// a text share's file changes.
type CommitInput struct {
	ShareID, Path string
	Size          int64
	SHA256, Mime  string
	UploadSession string
	Anonymous     bool
	Replaces      string
	ReplaceAll    bool
	// Base, when set, is the SHA-256 of the version the commit replaces, or
	// BaseNone for a path that must hold no committed file: a commit over
	// anything else (another version, a pending row, no row) is refused with
	// an ErrPublishConflict. A commit that takes another file's place
	// (Replaces) names that file's version, and its own path must hold no
	// committed file. "" replaces whatever is there.
	Base string
	// Rights holds the commit to the switches of someone the share is
	// shared with, by the state of the path and of the file Replaces names
	// (WriteNeeds; a ReplaceAll needs Edit besides), else
	// ErrNotAllowed. nil for the share's owner.
	Rights *Rights
}

// BaseNone is the CommitInput.Base of an upload that adds a file and may
// replace none.
const BaseNone = "none"

// shareHead is the part of a share the write paths consult before touching files.
type shareHead struct {
	owner     string
	inbox     bool
	text      bool
	closed    bool
	maxBytes  int64
	maxFiles  int
	bytes     int64
	committed int
}

func readHead(tx *sql.Tx, id string) (shareHead, error) {
	if !shareid.ValidID(id) {
		return shareHead{}, ErrNotFound
	}
	var h shareHead
	err := tx.QueryRow(`SELECT owner, inbox, text, closed, max_bytes, max_files, bytes, committed FROM shares WHERE id = ?`, id).
		Scan(&h.owner, &h.inbox, &h.text, &h.closed, &h.maxBytes, &h.maxFiles, &h.bytes, &h.committed)
	if errors.Is(err, sql.ErrNoRows) {
		return shareHead{}, ErrNotFound
	}
	return h, err
}

// clearDanglingEntry clears an entry naming a path the share no longer holds,
// so a share cannot go on claiming it opens a page that is not there.
func clearDanglingEntry(tx *sql.Tx, shareID string) error {
	_, err := tx.Exec(`UPDATE shares SET entry = '' WHERE id = ? AND entry <> ''
		AND entry NOT IN (SELECT path FROM files WHERE share_id = ?)`, shareID, shareID)
	return err
}

func touch(tx *sql.Tx, id string, now time.Time) error {
	_, err := tx.Exec(`UPDATE shares SET modified_at = ? WHERE id = ?`, toNS(now), id)
	return err
}

// changeRecorder writes a mutation's journal rows: recordChange, or
// recordOwnerChange for a change only the owner sees.
type changeRecorder func(tx *sql.Tx, owner, id string, deleted bool, now time.Time) error

// finishShareWrite ends a share mutation: it stamps modified_at, writes the
// journal rows every mutation owes through record, and reads the share back with at most
// maxFiles file entries, every one when maxFiles <= 0. A content change
// (files, folders, moves) answers with every entry, which the route sends
// back; a settings edit answers with editWindow of them.
func finishShareWrite(tx *sql.Tx, h shareHead, id string, maxFiles int, record changeRecorder) (Share, error) {
	now := time.Now()
	if err := touch(tx, id, now); err != nil {
		return Share{}, err
	}
	if err := record(tx, h.owner, id, false, now); err != nil {
		return Share{}, err
	}
	return scanShare(tx, id, maxFiles)
}

// editWindow is how many file entries a settings edit (UpdateShare,
// Schedule, CancelScheduled, the source and filter edits, ApplyDue) reads
// back: the listing's window. Every write on the server queues behind the
// one write transaction, and an edit that changes no file has no reason to
// hold it for a read of the share's whole file table; the PATCH route
// answers from its own read after the edit commits.
const editWindow = DefaultMaxFilesPerShare

const fileCols = `path, slug, size, sha256, mime, pending, committed_at, added_at, upload_session, zip_crc, declared_by`

// scanFileRow maps one files row selected in fileCols order onto a File.
// extra receives any columns the query selects after them.
func scanFileRow(sc rowScanner, extra ...any) (File, error) {
	var f File
	var sha, crc, by sql.NullString
	var ca, aa sql.NullInt64
	dest := append([]any{&f.Path, &f.Slug, &f.Size, &sha, &f.Mime, &f.Pending, &ca, &aa, &f.UploadSession, &crc, &by}, extra...)
	if err := sc.Scan(dest...); err != nil {
		return File{}, err
	}
	f.SHA256, f.zipCRC, f.declaredBy = sha.String, crc.String, by.String
	f.CommittedAt, f.AddedAt = fromNSPtr(ca), fromNSPtr(aa)
	return f, nil
}

func scanFile(tx *sql.Tx, shareID, path string) (File, error) {
	f, err := scanFileRow(tx.QueryRow(`SELECT `+fileCols+` FROM files WHERE share_id = ? AND path = ?`, shareID, path))
	if errors.Is(err, sql.ErrNoRows) {
		return File{}, notFound("file " + path)
	}
	return f, err
}

// File answers one manifest entry, ErrNotFound when the share does not hold
// that path. The bounded read the upload path wants: an admission check and
// a refused commit each need one row's size and state, and reading the
// whole file table for it would undo the windowed read they gate.
func (db *DB) File(shareID, path string) (f File, err error) {
	if !shareid.ValidID(shareID) || !shareid.ValidRelPath(path) {
		return File{}, ErrNotFound
	}
	err = db.read(func(tx *sql.Tx) error { f, err = scanFile(tx, shareID, path); return err })
	return
}

// pathsWithPrefix answers the paths of a share's file rows, pending or
// committed, that begin with prefix, in one walk of the share's path index:
// how a caller numbering a name learns every candidate taken at once.
func pathsWithPrefix(tx *sql.Tx, shareID, prefix string) (map[string]bool, error) {
	rows, err := tx.Query(`SELECT path FROM files WHERE share_id = ? AND path >= ? ORDER BY path`, shareID, prefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	paths := map[string]bool{}
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		if !strings.HasPrefix(p, prefix) {
			break
		}
		paths[p] = true
	}
	return paths, rows.Err()
}

// DeclareFile adds a pending entry (an early link) to an existing share. A
// path that already exists keeps its slug and its bytes; only a missing path
// gets a row. On a volume that folds case the path takes the share's own
// spelling first (Spelling), so a path folding onto a file is that file.
func (db *DB) DeclareFile(shareID, path string, size int64) (File, error) {
	return db.DeclareFileAs(shareID, path, size, nil)
}

// DeclareFileAs is DeclareFile for a write held to rights (nil for the
// share's owner and for a stranger's inbox upload). Rights naming their
// holder record that account as the new row's declarer, and in the same
// transaction refuse a path the holder may not write (WriteNeeds, the path
// alone, ErrNotAllowed with nothing written), so an upload never stages
// over a row its writer may not take.
func (db *DB) DeclareFileAs(shareID, path string, size int64, rights *Rights) (f File, err error) {
	f, _, err = db.DeclareFileOwned(shareID, path, size, rights)
	return
}

// DeclareFileOwned is DeclareFileAs answering also whether this call
// inserted the row (it held none before), as its transaction decided: a
// row the caller may withdraw, by its slug, when its upload fails.
func (db *DB) DeclareFileOwned(shareID, path string, size int64, rights *Rights) (f File, inserted bool, err error) {
	if !shareid.ValidRelPath(path) || size < 0 {
		return File{}, false, fmt.Errorf("%w: declare %q", ErrBadRequest, path)
	}
	err = db.commit(func(tx *sql.Tx) error {
		h, err := readHead(tx, shareID)
		if err != nil {
			return err
		}
		held, err := heldNow(tx, shareID, rights)
		if err != nil {
			return err
		}
		f, inserted, err = db.declareTx(tx, shareID, path, size, held, rights, &pendingRoom{owner: h.owner})
		if err != nil || !inserted {
			return err
		}
		return recordChange(tx, h.owner, shareID, false, time.Now())
	})
	if err != nil {
		return File{}, false, err
	}
	return f, inserted, nil
}

// Declare is one path DeclareFiles declares, with the size its upload
// promises.
type Declare struct {
	Path string
	Size int64
}

// Declared is one path DeclareFiles declared: the slug of its row, and
// whether this call inserted it (a pending row of its own).
type Declared struct {
	Slug    string
	Created bool
}

// DeclareFiles is DeclareFileAs for a run of paths in one transaction, each
// decided in order as DeclareFileAs decides it alone. declared holds, for
// each path declared, its row's slug and whether this call inserted it; a
// path refused ends the run there, with err its refusal and the paths
// before it declared, so len(declared) < len(files) exactly when err is
// set. An error that is no path's (the transaction failing) declares
// nothing: declared is empty.
func (db *DB) DeclareFiles(shareID string, files []Declare, rights *Rights) (declared []Declared, err error) {
	var refusal error
	err = db.commit(func(tx *sql.Tx) error {
		declared, refusal = nil, nil
		h, err := readHead(tx, shareID)
		if err != nil {
			return err
		}
		held, err := heldNow(tx, shareID, rights)
		if err != nil {
			return err
		}
		room := &pendingRoom{owner: h.owner}
		wrote := false
		for _, d := range files {
			if !shareid.ValidRelPath(d.Path) || d.Size < 0 {
				refusal = fmt.Errorf("%w: declare %q", ErrBadRequest, d.Path)
				break
			}
			var inserted bool
			var f File
			err := savepoint(tx, func() error {
				var err error
				f, inserted, err = db.declareTx(tx, shareID, d.Path, d.Size, held, rights, room)
				return err
			})
			if errors.Is(err, errSavepoint) {
				return err
			}
			if err != nil {
				refusal = err
				break
			}
			declared = append(declared, Declared{Slug: f.Slug, Created: inserted})
			wrote = wrote || inserted
		}
		if !wrote {
			return nil
		}
		return recordChange(tx, h.owner, shareID, false, time.Now())
	})
	if err != nil {
		return nil, err
	}
	return declared, refusal
}

// declareTx is one path's declaration inside tx: the path takes the share's
// spelling, held (the rights heldNow answered for rights) is checked against
// what the path is, and a path with no row gets a pending one, counted
// against room. inserted reports the new row; the caller records the change.
func (db *DB) declareTx(tx *sql.Tx, shareID, path string, size int64, held, rights *Rights, room *pendingRoom) (f File, inserted bool, err error) {
	if path, err = db.spell(tx, shareID, path, ""); err != nil {
		return File{}, false, err
	}
	f, err = scanFile(tx, shareID, path)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return File{}, false, err
	}
	if held != nil && !WriteNeeds(err != nil || f.PendingDeclaredBy(holderOf(rights)), ReplacingNothing).Within(*held) {
		return File{}, false, ErrNotAllowed
	}
	if err == nil {
		return f, false, nil
	}
	if err := room.take(tx); err != nil {
		return File{}, false, err
	}
	if err := insertPending(tx, shareID, path, size, time.Now()); err != nil {
		return File{}, false, err
	}
	if held != nil {
		if err := recordDeclarer(tx, shareID, path, holderOf(rights)); err != nil {
			return File{}, false, err
		}
	}
	f, err = scanFile(tx, shareID, path)
	return f, err == nil, err
}

// insertPending adds a pending row, with a fresh slug, for a path declared
// at now and not yet uploaded.
func insertPending(tx *sql.Tx, shareID, path string, size int64, now time.Time) error {
	return insertPendingAs(tx, shareID, path, newSlug(), size, now)
}

// insertPendingAs is insertPending under a slug the caller minted, which a
// duplicate needs to know to re-key what names the original's.
func insertPendingAs(tx *sql.Tx, shareID, path, slug string, size int64, now time.Time) error {
	_, err := tx.Exec(`INSERT INTO files(share_id, path, slug, size, pending, declared_at, fold_key) VALUES(?, ?, ?, ?, 1, ?, ?)`,
		shareID, path, slug, size, toNS(now), foldKey(path))
	return err
}

// bytesPerFile is the quota one file costs at least: a file takes an inode and a
// block on the disk whatever its size, which a quota counted in bytes alone never
// sees.
const bytesPerFile = 4096

// minFileLimit is the fewest files a quota allows, so a small quota still holds an
// ordinary folder of small files.
const minFileLimit = 1000

// FileLimit is how many committed files an account of this quota may hold, 0 for
// no limit, which an account with no quota has.
func FileLimit(quota int64) int64 {
	if quota <= 0 {
		return 0
	}
	return max(quota/bytesPerFile, minFileLimit)
}

// checkFileLimit refuses adding files to the account owner of this quota when
// that would pass FileLimit. tx is the writing transaction, so two commits cannot
// each find the last place free.
func checkFileLimit(tx *sql.Tx, owner string, quota int64, adding int) error {
	limit := FileLimit(quota)
	if limit == 0 || adding <= 0 {
		return nil
	}
	var held int64
	if err := tx.QueryRow(`SELECT coalesce((SELECT committed FROM owner_stats WHERE owner = ?), 0)`, owner).Scan(&held); err != nil {
		return err
	}
	if held+int64(adding) > limit {
		return fmt.Errorf("%w: the account may hold %d files", ErrQuota, limit)
	}
	return nil
}

// checkPendingLimit refuses declaring adding more rows to the account owner
// when, with the rows it already has awaiting upload, that would pass the
// file limit of its quota: a declared row costs no byte, so the byte quota
// alone would let an account leave the volume rows without number. Rows
// awaiting upload are a share's files less its committed ones, read over the
// owner's shares that hold some (the shares_pending index); tx is the writing transaction, so two declarations cannot
// each find the last places free.
func checkPendingLimit(tx *sql.Tx, owner string, adding int) error {
	if adding <= 0 {
		return nil
	}
	var quota int64
	if err := tx.QueryRow(`SELECT quota_bytes FROM users WHERE username = ?`, owner).Scan(&quota); err != nil {
		return err
	}
	limit := FileLimit(quota)
	if limit == 0 {
		return nil
	}
	var pending int64
	if err := tx.QueryRow(`SELECT coalesce(sum(files - committed), 0) FROM shares WHERE owner = ? AND files > committed`, owner).Scan(&pending); err != nil {
		return err
	}
	if pending+int64(adding) > limit {
		return fmt.Errorf("%w: the account may have %d files awaiting upload", ErrQuota, limit)
	}
	return nil
}

// pendingRoom is checkPendingLimit for rows declared one at a time in one
// transaction: the owner's quota and the rows already awaiting upload are
// read at the first row and counted on from there, every row this
// transaction inserts being one more.
type pendingRoom struct {
	owner   string
	read    bool
	limit   int64
	pending int64
}

// take refuses one more pending row past the file limit of the owner's
// quota, and counts it otherwise.
func (p *pendingRoom) take(tx *sql.Tx) error {
	if !p.read {
		var quota int64
		if err := tx.QueryRow(`SELECT quota_bytes FROM users WHERE username = ?`, p.owner).Scan(&quota); err != nil {
			return err
		}
		if p.limit = FileLimit(quota); p.limit > 0 {
			if err := tx.QueryRow(`SELECT coalesce(sum(files - committed), 0) FROM shares WHERE owner = ? AND files > committed`, p.owner).Scan(&p.pending); err != nil {
				return err
			}
		}
		p.read = true
	}
	if p.limit > 0 && p.pending+1 > p.limit {
		return fmt.Errorf("%w: the account may have %d files awaiting upload", ErrQuota, p.limit)
	}
	p.pending++
	return nil
}

// errSavepoint marks a savepoint that could not be set, released or rolled
// back to: the transaction itself is broken, not one row's write.
var errSavepoint = errors.New("savepoint")

// savepoint runs fn inside a savepoint of tx: an error fn returns rolls
// back what fn wrote and nothing before it, and is returned as it is. An
// error managing the savepoint itself wraps errSavepoint.
func savepoint(tx *sql.Tx, fn func() error) error {
	if _, err := tx.Exec(`SAVEPOINT entry`); err != nil {
		return fmt.Errorf("%w: %w", errSavepoint, err)
	}
	if err := fn(); err != nil {
		if _, rerr := tx.Exec(`ROLLBACK TO entry`); rerr != nil {
			return fmt.Errorf("%w: %w", errSavepoint, rerr)
		}
		if _, rerr := tx.Exec(`RELEASE entry`); rerr != nil {
			return fmt.Errorf("%w: %w", errSavepoint, rerr)
		}
		return err
	}
	if _, err := tx.Exec(`RELEASE entry`); err != nil {
		return fmt.Errorf("%w: %w", errSavepoint, err)
	}
	return nil
}

// checkLimits applies the owner's quota, and for an anonymous inbox upload
// the link's own caps, given the share's counters before the commit and the
// size the path held before (0 for a new or pending path). becomingCommitted
// counts both new paths and pending rows, never other uploads still in flight.
func checkLimits(tx *sql.Tx, h shareHead, in CommitInput, oldSize int64, becomingCommitted bool) error {
	if in.Anonymous {
		if !h.inbox {
			return fmt.Errorf("%w: not an inbox", ErrBadRequest)
		}
		if h.closed {
			return fmt.Errorf("%w: inbox is closed", ErrConflict)
		}
		if h.maxBytes > 0 && h.bytes-oldSize+in.Size > h.maxBytes {
			return fmt.Errorf("%w: this link accepts %d bytes in total", ErrInboxFull, h.maxBytes)
		}
		if limit := InboxFileCap(h.maxFiles); becomingCommitted && h.committed+1 > limit {
			return fmt.Errorf("%w: this link accepts %d files", ErrInboxFull, limit)
		}
	}
	var quota int64
	if err := tx.QueryRow(`SELECT quota_bytes FROM users WHERE username = ?`, h.owner).Scan(&quota); err != nil {
		return err
	}
	if quota > 0 {
		var used int64
		if err := tx.QueryRow(`SELECT coalesce((SELECT bytes FROM owner_stats WHERE owner = ?), 0)`, h.owner).Scan(&used); err != nil {
			return err
		}
		if used-oldSize+in.Size > quota {
			return fmt.Errorf("%w: the account's quota is %d bytes", ErrQuota, quota)
		}
		if becomingCommitted {
			return checkFileLimit(tx, h.owner, quota, 1)
		}
	}
	return nil
}

// fileRow is one file made live, as CommitFile and PublishFiles record it.
// Existing is the row already at Path, pending or committed, or nil for a
// new path; UploadSession is "" for none; At is the commit time.
type fileRow struct {
	ShareID, Path string
	Size          int64
	SHA256, Mime  string
	UploadSession string
	Existing      *File
	At            time.Time
	// By is the account the share is shared with whose upload this is, ""
	// for the owner's.
	By string
}

// writeFileRow writes r as a committed row. A new path gets a fresh slug and
// At as its added time; an existing row keeps its slug, and its added time
// unless it has none, which then becomes At.
func writeFileRow(tx *sql.Tx, r fileRow) error {
	ns := toNS(r.At)
	// A hash the caller does not have is NULL, the one value the sha index
	// treats as absent.
	sha := nullIfEmpty(r.SHA256)
	by := committedByValue(ns, r.By)
	if r.Existing == nil {
		_, err := tx.Exec(`INSERT INTO files(share_id, path, slug, size, sha256, mime, pending, committed_at, added_at, upload_session, fold_key, committed_by)
			VALUES(?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)`, r.ShareID, r.Path, newSlug(), r.Size, sha, r.Mime, ns, ns, r.UploadSession, foldKey(r.Path), by)
		return err
	}
	added := toNSPtr(r.Existing.AddedAt)
	if added == nil {
		added = ns
	}
	_, err := tx.Exec(`UPDATE files SET size = ?, sha256 = ?, mime = ?, pending = 0, committed_at = ?, added_at = ?, upload_session = ?,
		declared_by = NULL, committed_by = ? WHERE share_id = ? AND path = ?`, r.Size, sha, r.Mime, ns, added, r.UploadSession, by, r.ShareID, r.Path)
	return err
}

// committedByValue is what committed_by holds for a row committed at ns by
// the grantee user: the commit time and the name, so a row a release that
// does not know the column commits again (it writes committed_at and leaves
// this value) no longer reads as that grantee's. NULL for the owner's.
func committedByValue(ns int64, user string) any {
	if user == "" {
		return nil
	}
	return fmt.Sprintf("%d %s", ns, user)
}

// CommittedBy answers the account the share is shared with whose upload the
// committed file at slug is: "" for the owner's, for a file a later commit
// replaced under a release that does not record it, and for a slug that
// names no committed file.
func (db *DB) CommittedBy(shareID, slug string) (user string, err error) {
	if !shareid.ValidID(shareID) {
		return "", nil
	}
	err = db.read(func(tx *sql.Tx) error {
		var at sql.NullInt64
		var by sql.NullString
		err := tx.QueryRow(`SELECT committed_at, committed_by FROM files WHERE share_id = ? AND slug = ? AND pending = 0`,
			shareID, slug).Scan(&at, &by)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if name, ok := strings.CutPrefix(by.String, strconv.FormatInt(at.Int64, 10)+" "); ok && at.Valid {
			user = name
		}
		return nil
	})
	return user, err
}

// holds reports whether f, the zero File for a path with no row, is the
// committed version whose hash is base, or no committed file for BaseNone;
// "" asks nothing.
func (f File) holds(base string) bool {
	switch base {
	case "":
		return true
	case BaseNone:
		return f.Pending || f.Slug == ""
	}
	return !f.Pending && f.SHA256 == base
}

// moves reports whether the commit itself gives Path the link of Replaces and
// removes that row (replaceEntryTx): one held to a version decides the
// version and moves the link in one transaction.
func (in CommitInput) moves() bool {
	return in.Base != "" && in.Replaces != "" && in.Replaces != in.Path
}

// checkBase refuses, with an ErrPublishConflict naming the file that is not
// what it should be, a write to path held to base (CommitInput.Base) that
// takes the place of replaces ("" or path itself for no other file). read
// answers the row at a path, ErrNotFound for none.
func checkBase(read func(path string) (File, error), path, replaces, base string) error {
	if base == "" {
		return nil
	}
	held := func(p, base string) error {
		f, err := read(p)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if !f.holds(base) {
			return &ErrPublishConflict{Conflicts: []string{p}}
		}
		return nil
	}
	if replaces == "" || replaces == path {
		return held(path, base)
	}
	if base == BaseNone {
		// It takes the place of a file still uploading, which must be there.
		if _, err := read(replaces); errors.Is(err, ErrNotFound) {
			return &ErrPublishConflict{Conflicts: []string{replaces}}
		}
	}
	if err := held(replaces, base); err != nil {
		return err
	}
	return held(path, BaseNone)
}

// CheckBase refuses, with the ErrPublishConflict its commit would answer, a
// write to path in the place of replaces that is held to base. The commit
// decides it again (CommitInput.Base); this spares staging the bytes.
func (db *DB) CheckBase(shareID, path, replaces, base string) error {
	return checkBase(func(p string) (File, error) { return db.File(shareID, p) }, path, replaces, base)
}

// CommitFile records that the bytes for one path are in place. An existing
// row (pending or committed) keeps its slug and addedAt; a new path gets
// both. On a volume that folds case the path takes the share's own spelling
// first (Spelling): the bytes landed in the file it folds onto. The caller
// has already renamed the staged part into files/.
func (db *DB) CommitFile(in CommitInput) (File, error) {
	f, _, err := db.CommitUpload(in)
	return f, err
}

// CommitUpload is CommitFile answering also whether the commit created the
// path (it held no committed file before), as its transaction decided: what
// a grantee's replace that follows is held to (ReplaceEntryAs).
func (db *DB) CommitUpload(in CommitInput) (f File, created bool, err error) {
	if !shareid.ValidRelPath(in.Path) || in.Size < 0 {
		return File{}, false, fmt.Errorf("%w: commit %q", ErrBadRequest, in.Path)
	}
	err = db.commit(func(tx *sql.Tx) error {
		var owner string
		f, created, owner, err = db.commitTx(tx, in)
		if err != nil {
			return err
		}
		return finishCommits(tx, owner, in.ShareID, time.Now())
	})
	if err != nil {
		return File{}, false, err
	}
	return f, created, nil
}

// CommitUploads is CommitUpload for a run of uploads into one share, in one
// transaction: each is decided in order as CommitUpload decides it alone,
// the quota and caps counting the ones before it. A commit refused ends the
// run there, with err its refusal and the commits before it written, so
// len(files) < len(ins) exactly when err is set; created answers, for each
// file written, whether its commit created the path. An error that is no
// commit's (the transaction failing) writes nothing: files is empty.
func (db *DB) CommitUploads(ins []CommitInput) (files []File, created []bool, err error) {
	if len(ins) == 0 {
		return nil, nil, nil
	}
	var refusal error
	err = db.commit(func(tx *sql.Tx) error {
		files, created, refusal = nil, nil, nil
		owner := ""
		for _, in := range ins {
			if !shareid.ValidRelPath(in.Path) || in.Size < 0 || in.ShareID != ins[0].ShareID {
				refusal = fmt.Errorf("%w: commit %q", ErrBadRequest, in.Path)
				break
			}
			var f File
			var c bool
			err := savepoint(tx, func() error {
				var err error
				f, c, owner, err = db.commitTx(tx, in)
				return err
			})
			if errors.Is(err, errSavepoint) {
				return err
			}
			if err != nil {
				refusal = err
				break
			}
			files, created = append(files, f), append(created, c)
		}
		if len(files) == 0 {
			return nil
		}
		return finishCommits(tx, owner, ins[0].ShareID, time.Now())
	})
	if err != nil {
		return nil, nil, err
	}
	return files, created, refusal
}

// finishCommits ends a transaction that committed files into share id: its
// modified time and the journal row of owner, the share's owner.
func finishCommits(tx *sql.Tx, owner, id string, now time.Time) error {
	if err := touch(tx, id, now); err != nil {
		return err
	}
	return recordChange(tx, owner, id, false, now)
}

// commitTx is one commit inside tx, everything CommitUpload writes but the
// share's modified time and journal row (finishCommits), and answers the
// share's owner for them.
func (db *DB) commitTx(tx *sql.Tx, in CommitInput) (f File, created bool, owner string, err error) {
	h, err := readHead(tx, in.ShareID)
	if err != nil {
		return File{}, false, "", err
	}
	if in.Path, err = db.spell(tx, in.ShareID, in.Path, ""); err != nil {
		return File{}, false, "", err
	}
	old, err := scanFile(tx, in.ShareID, in.Path)
	newPath := errors.Is(err, ErrNotFound)
	if err != nil && !newPath {
		return File{}, false, "", err
	}
	// Whether this commit creates or replaces, and what the file it
	// replaces is, are decided here, under the transaction that writes
	// the row, so a grantee's Add can never become a replace by a file
	// landing first. For someone the share is shared with, a pending
	// row another account declared is replaced as a committed file is.
	created = newPath || old.Pending && (in.Rights == nil || old.PendingDeclaredBy(holderOf(in.Rights)))
	rights, err := heldNow(tx, in.ShareID, in.Rights)
	if err != nil {
		return File{}, false, "", err
	}
	if rights != nil {
		replacing := ReplacingNothing
		if !in.ReplaceAll {
			if replacing, err = replacingTx(tx, in.ShareID, in.Path, in.Replaces); err != nil {
				return File{}, false, "", err
			}
		}
		// A commit that goes on to remove every other file is an edit,
		// whatever its own path creates or replaces.
		if !WriteNeeds(created, replacing).Within(*rights) || in.ReplaceAll && !rights.Edit {
			return File{}, false, "", ErrNotAllowed
		}
	}
	if err := checkBase(func(p string) (File, error) { return scanFile(tx, in.ShareID, p) }, in.Path, in.Replaces, in.Base); err != nil {
		return File{}, false, "", err
	}
	var oldSize int64
	if !newPath && !old.Pending {
		// An inbox is blind: a stranger's upload never replaces a file,
		// whoever committed it. The name claim keeps senders apart; this
		// is what holds against the owner's own upload of the same name.
		if in.Anonymous {
			return File{}, false, "", pathTaken(in.Path)
		}
		oldSize = old.Size
	}
	if err := checkLimits(tx, h, in, oldSize, newPath || old.Pending); err != nil {
		return File{}, false, "", err
	}
	// A text share holds one file. The upload paths refuse a second
	// against a snapshot; this holds against two arriving at once. A
	// replace is exempt only for the committed file it names, so of two
	// uploads replacing the same file the second finds the first beside
	// it, or finds the named file already gone, and is refused.
	if h.text && !in.ReplaceAll && (newPath || old.Pending) {
		replaced := ""
		if in.Replaces != "" {
			if r, err := scanFile(tx, in.ShareID, in.Replaces); err == nil && !r.Pending {
				replaced = r.Path
			} else if err != nil && !errors.Is(err, ErrNotFound) {
				return File{}, false, "", err
			}
		}
		var other bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM files WHERE share_id = ? AND path <> ? AND path <> ? AND pending = 0)`,
			in.ShareID, in.Path, replaced).Scan(&other); err != nil {
			return File{}, false, "", err
		}
		if other {
			return File{}, false, "", ErrTextShare
		}
	}
	row := fileRow{ShareID: in.ShareID, Path: in.Path, Size: in.Size, SHA256: in.SHA256, Mime: in.Mime, UploadSession: in.UploadSession, At: time.Now(),
		By: holderOf(in.Rights)}
	if !newPath {
		row.Existing = &old
	}
	if err := writeFileRow(tx, row); err != nil {
		return File{}, false, "", err
	}
	if in.moves() {
		if err := replaceEntryTx(tx, in.ShareID, in.Path, in.Replaces, in.Rights, created); err != nil {
			return File{}, false, "", err
		}
	}
	f, err = scanFile(tx, in.ShareID, in.Path)
	return f, created, h.owner, err
}

// RemoveFiles deletes rows; the caller removes the bytes afterwards. Every
// path must exist, or nothing is removed. slugs holds the removed rows'
// slugs in paths order, for the caller to remove the tiles they named; it is
// nil whenever err is set.
func (db *DB) RemoveFiles(shareID string, paths []string) (d Share, slugs []string, err error) {
	d, err = db.editShare(shareID, 0, func(tx *sql.Tx, _ shareHead) error {
		for _, p := range paths {
			var slug string
			err := tx.QueryRow(`DELETE FROM files WHERE share_id = ? AND path = ? RETURNING slug`, shareID, p).Scan(&slug)
			if errors.Is(err, sql.ErrNoRows) {
				return notFound("file " + p)
			}
			if err != nil {
				return err
			}
			slugs = append(slugs, slug)
		}
		if err := pruneGalleryRows(tx, shareID); err != nil {
			return err
		}
		if err := clearDanglingEntry(tx, shareID); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		slugs = nil
	}
	return
}

// ReplaceEntry commits newPath, gives it oldPath's slug and addedAt, and
// deletes oldPath's row. oldPath == newPath is a no-op. A share whose entry
// is oldPath opens newPath instead: the entry follows the link it opens.
//
// The donated slug's gallery row goes with the old bytes: its width, height,
// duration and date describe the file that just left the share, and keeping it
// would hand the new file's link the old one's measurements. The app re-sends
// the new bytes' metadata through PUT /api/shares/{id}/gallery.
func (db *DB) ReplaceEntry(shareID, newPath, oldPath string) (d Share, err error) {
	return db.ReplaceEntryAs(shareID, newPath, oldPath, nil, false)
}

// ReplaceEntryAs is ReplaceEntry held, for someone the share is shared
// with, to the switches rights (nil for the owner): the row oldPath names
// leaves the share, which WriteNeeds judges as the commit before it did,
// in the replace's own transaction (ErrNotAllowed, nothing changed): a
// committed file or a pending row takes Edit. A missing oldPath is
// ErrNotFound first, as for the owner.
func (db *DB) ReplaceEntryAs(shareID, newPath, oldPath string, rights *Rights, created bool) (d Share, err error) {
	if !shareid.ValidRelPath(newPath) || !shareid.ValidRelPath(oldPath) {
		return Share{}, fmt.Errorf("%w: replace", ErrBadRequest)
	}
	if newPath == oldPath {
		return db.Share(shareID)
	}
	return db.editShare(shareID, 0, func(tx *sql.Tx, _ shareHead) error {
		return replaceEntryTx(tx, shareID, newPath, oldPath, rights, created)
	})
}

// replaceEntryTx is ReplaceEntryAs inside tx, but for the share's modified
// time and journal row.
func replaceEntryTx(tx *sql.Tx, shareID, newPath, oldPath string, rights *Rights, created bool) error {
	old, err := scanFile(tx, shareID, oldPath)
	if err != nil {
		return err
	}
	rights, err = heldNow(tx, shareID, rights)
	if err != nil {
		return err
	}
	if rights != nil {
		replacing, err := ReplacingOf(old, nil)
		if err != nil {
			return err
		}
		if !WriteNeeds(created, replacing).Within(*rights) {
			return ErrNotAllowed
		}
	}
	if _, err := scanFile(tx, shareID, newPath); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM files WHERE share_id = ? AND path = ?`, shareID, oldPath); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM gallery WHERE share_id = ? AND slug = ?`, shareID, old.Slug); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE files SET slug = ?, added_at = ? WHERE share_id = ? AND path = ?`, old.Slug, toNSPtr(old.AddedAt), shareID, newPath); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE shares SET entry = ? WHERE id = ? AND entry = ?`, newPath, shareID, oldPath); err != nil {
		return err
	}
	if err := pruneGalleryRows(tx, shareID); err != nil {
		return err
	}
	return nil
}

// ReplaceAll commits newPath, a path the upload created, and removes every
// other row. Exactly one removed file sharing newPath's base name donates its
// slug to newPath; failing that, a sole removed file donates; otherwise
// newPath keeps its fresh slug. A donated slug's gallery row goes with the bytes that left,
// the same way ReplaceEntry prunes one. If the share's name equalled its single removed file's base
// name, the share is renamed to newPath's base name.
func (db *DB) ReplaceAll(shareID, newPath string) (d Share, err error) {
	return db.ReplaceAllAs(shareID, newPath, nil, true)
}

// ReplaceAllAs is ReplaceAll made by the share's owner (rights nil) or by
// someone the share is shared with, who must hold Edit when it runs
// (ErrNotAllowed otherwise) and for whom the share's name, which only its
// owner changes, stays as it is. created says whether the upload created
// newPath; one that overwrote a file the share already held keeps that
// file's own slug, so its sent link serves the new bytes and no removed
// file's link is handed to it.
func (db *DB) ReplaceAllAs(shareID, newPath string, rights *Rights, created bool) (d Share, err error) {
	if !shareid.ValidRelPath(newPath) {
		return Share{}, fmt.Errorf("%w: replace-all", ErrBadRequest)
	}
	d, err = db.editShare(shareID, 0, func(tx *sql.Tx, _ shareHead) error {
		held, err := heldNow(tx, shareID, rights)
		if err != nil {
			return err
		}
		if held != nil && !held.Edit {
			return ErrNotAllowed
		}
		byOwner := held == nil
		if _, err := scanFile(tx, shareID, newPath); err != nil {
			return err
		}
		cur, err := scanShare(tx, shareID, 0)
		if err != nil {
			return err
		}
		var removed []File
		for _, f := range cur.Files {
			if f.Path != newPath {
				removed = append(removed, f)
			}
		}
		donor := ""
		var sameName []File
		for _, f := range removed {
			if path.Base(f.Path) == path.Base(newPath) {
				sameName = append(sameName, f)
			}
		}
		switch {
		case !created:
		case len(sameName) == 1:
			donor = sameName[0].Slug
		case len(removed) == 1:
			donor = removed[0].Slug
		}
		if _, err := tx.Exec(`DELETE FROM files WHERE share_id = ? AND path <> ?`, shareID, newPath); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM folders WHERE share_id = ?`, shareID); err != nil {
			return err
		}
		if donor != "" {
			// The donated slug now carries newPath's link, so the row measuring
			// the donor's own bytes goes before the UPDATE holds that slug and
			// the dangling prune below stops seeing it.
			if _, err := tx.Exec(`DELETE FROM gallery WHERE share_id = ? AND slug = ?`, shareID, donor); err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE files SET slug = ? WHERE share_id = ? AND path = ?`, donor, shareID, newPath); err != nil {
				return err
			}
		}
		if err := pruneGalleryRows(tx, shareID); err != nil {
			return err
		}
		if err := clearDanglingEntry(tx, shareID); err != nil {
			return err
		}
		if byOwner && len(removed) == 1 && cur.Name == path.Base(removed[0].Path) {
			if err := setName(tx, shareID, path.Base(newPath)); err != nil {
				return err
			}
		}
		return nil
	})
	return
}

// under reports whether p is rel itself or lies beneath it.
func under(p, rel string) bool { return p == rel || strings.HasPrefix(p, rel+"/") }

// MoveEntries renames every file and folder record at or beneath from to
// the same relative path under to, and moves the share's entry along with
// it when the entry lay under from. It refuses with ErrPathTaken when an
// entry that stays stands at or beneath to, or a file that stays stands
// above it.
func (db *DB) MoveEntries(shareID, from, to string) (d Share, err error) {
	if !shareid.ValidRelPath(from) || !shareid.ValidRelPath(to) {
		return Share{}, fmt.Errorf("%w: move", ErrBadRequest)
	}
	if under(to, from) {
		return Share{}, ErrIntoItself
	}
	d, err = db.editShare(shareID, 0, func(tx *sql.Tx, _ shareHead) error {
		// On a volume that folds case, to takes the spelling of what stays
		// (Spelling), so a destination the volume takes for a staying entry
		// meets it exactly below; and a destination the volume puts beneath
		// from is beneath it on disk. A rename that changes only case names
		// from itself and is a rename.
		if db.folds() {
			if to, err = db.spell(tx, shareID, to, from); err != nil {
				return err
			}
			if db.underFolded(shareID, to, from) {
				return ErrIntoItself
			}
		}
		if under(to, from) {
			return ErrIntoItself
		}
		cur, err := scanShare(tx, shareID, 0)
		if err != nil {
			return err
		}
		var moving []File
		for _, f := range cur.Files {
			if under(f.Path, from) {
				if f.Pending {
					return ErrMovePending
				}
				moving = append(moving, f)
			}
		}
		var movingFolders []string
		for _, p := range cur.Folders {
			if under(p, from) {
				movingFolders = append(movingFolders, p)
			}
		}
		if len(moving) == 0 && len(movingFolders) == 0 {
			return notFound("file or folder " + from)
		}
		// A folder is never merged into another: nothing that stays may
		// stand at or beneath to, every destination lying there. And a file
		// that stays cannot hold the folder to needs above it. The rule is
		// judged here, inside the write, so a folder added since the caller
		// read the share is judged with the rest.
		for _, f := range cur.Files {
			switch {
			case under(f.Path, from):
			case under(f.Path, to):
				return pathTaken(to)
			case under(to, f.Path):
				return pathTaken(f.Path)
			}
		}
		for _, p := range cur.Folders {
			if !under(p, from) && under(p, to) {
				return pathTaken(to)
			}
		}
		rename := func(p string) string { return to + strings.TrimPrefix(p, from) }
		for _, m := range moving {
			if _, err := tx.Exec(`UPDATE files SET path = ?1, fold_key = ?2 WHERE share_id = ?3 AND path = ?4`, rename(m.Path), foldKey(rename(m.Path)), shareID, m.Path); err != nil {
				return err
			}
		}
		for _, p := range movingFolders {
			if _, err := tx.Exec(`UPDATE folders SET path = ?1, fold_key = ?2 WHERE share_id = ?3 AND path = ?4`, rename(p), foldKey(rename(p)), shareID, p); err != nil {
				return err
			}
		}
		if cur.Entry != "" && under(cur.Entry, from) {
			if _, err := tx.Exec(`UPDATE shares SET entry = ? WHERE id = ?`, rename(cur.Entry), shareID); err != nil {
				return err
			}
		}
		return nil
	})
	return
}

// ResolveSlug answers the public routes: which stored file a slug names, in
// one seek down files_slug whatever the share holds. ErrNotFound when no
// stored file of the share carries it.
func (db *DB) ResolveSlug(shareID, slug string) (f File, err error) {
	if !shareid.ValidID(shareID) {
		return File{}, ErrNotFound
	}
	err = db.read(func(tx *sql.Tx) error { f, err = scanSlug(tx, shareID, slug); return err })
	return
}

func scanSlug(tx *sql.Tx, shareID, slug string) (File, error) {
	f, err := scanFileRow(tx.QueryRow(`SELECT `+fileCols+` FROM files WHERE share_id = ? AND slug = ?`, shareID, slug))
	if errors.Is(err, sql.ErrNoRows) {
		return File{}, ErrNotFound
	}
	return f, err
}

// Progress is a share's upload state as one snapshot: the counters, the
// declared size of the files still pending, the first files by path and,
// when asked for, the one file a slug names.
type Progress struct {
	Files, Committed int
	Bytes            int64  // committed bytes
	PendingBytes     int64  // what the pending files declared
	Window           []File // the first files by path, at most the window asked for
	Wanted           *File  // the file the slug names, nil when none does
}

// UploadProgress reads Progress for the waiting page's poll without reading
// the share's whole file table: the counters come from the share row, the
// window is one seek down the primary key stopped at window rows, and the
// slug is one seek down files_slug. PendingBytes is summed from the window
// when the window holds every file and otherwise by SQLite over the share's
// rows, and only while a file is pending at all. An empty slug names no
// file. ErrNotFound when the share does not exist.
func (db *DB) UploadProgress(shareID string, window int, slug string) (p Progress, err error) {
	if !shareid.ValidID(shareID) {
		return Progress{}, ErrNotFound
	}
	err = db.read(func(tx *sql.Tx) error {
		p = Progress{}
		err := tx.QueryRow(`SELECT files, committed, bytes FROM shares WHERE id = ?`, shareID).
			Scan(&p.Files, &p.Committed, &p.Bytes)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(`SELECT `+fileCols+` FROM files WHERE share_id = ? ORDER BY path LIMIT ?`, shareID, window)
		if err != nil {
			return err
		}
		err = eachRow(rows, func() error {
			f, err := scanFileRow(rows)
			if err != nil {
				return err
			}
			p.Window = append(p.Window, f)
			if f.Pending {
				p.PendingBytes += f.Size
			}
			return nil
		})
		if err != nil {
			return err
		}
		if len(p.Window) < p.Files && p.Committed < p.Files {
			if err := tx.QueryRow(`SELECT coalesce(sum(size), 0) FROM files WHERE share_id = ? AND pending = 1`,
				shareID).Scan(&p.PendingBytes); err != nil {
				return err
			}
		}
		if slug == "" {
			return nil
		}
		for i := range p.Window {
			if p.Window[i].Slug == slug {
				p.Wanted = &p.Window[i]
				return nil
			}
		}
		f, err := scanSlug(tx, shareID, slug)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err == nil {
			p.Wanted = &f
		}
		return err
	})
	return
}

// CommittedSHA answers the hash the committed row at path names, path as
// the share spells it, "" when no committed row is there.
func (db *DB) CommittedSHA(shareID, path string) (string, error) {
	to, err := db.Spelling(shareID, path, "")
	if err != nil {
		return "", err
	}
	row, err := db.File(shareID, to)
	if errors.Is(err, ErrNotFound) || err == nil && row.Pending {
		return "", nil
	}
	return row.SHA256, err
}
