package auditlog

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"hyperdrop/server/internal/shareid"

	_ "modernc.org/sqlite"
)

// SchemaVersion is the stamp audit.db carries in PRAGMA user_version. A file
// at any other stamp is refused.
const SchemaVersion = 1

// QueryMax is the most entries one Query answers.
const QueryMax = 500

// keyEntries is the state row holding how many entries the file holds. A
// new file gets it at 0, and every append and prune moves it in its own
// transaction, so reading the count never reads the events.
const keyEntries = "entries"

const schema = `
CREATE TABLE IF NOT EXISTS events (
	seq INTEGER PRIMARY KEY AUTOINCREMENT,
	at INTEGER NOT NULL,
	actor_kind TEXT NOT NULL,
	actor TEXT NOT NULL,
	address TEXT NOT NULL,
	agent TEXT NOT NULL,
	visitor TEXT NOT NULL,
	via TEXT NOT NULL,
	action TEXT NOT NULL,
	result TEXT NOT NULL,
	share_id TEXT NOT NULL,
	share_name TEXT NOT NULL,
	file_path TEXT NOT NULL,
	file_slug TEXT NOT NULL,
	target TEXT NOT NULL,
	detail_kind TEXT NOT NULL,
	detail TEXT NOT NULL,
	outside INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS events_at ON events(at);
CREATE INDEX IF NOT EXISTS events_actor ON events(actor, seq);
CREATE INDEX IF NOT EXISTS events_share ON events(share_id, seq);
CREATE INDEX IF NOT EXISTS events_address ON events(address, seq);
CREATE INDEX IF NOT EXISTS events_action ON events(action, seq);
CREATE TABLE IF NOT EXISTS state (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
) WITHOUT ROWID;
`

// Store is an open audit.db: one write connection and a read pool, so a
// query never waits on an append.
type Store struct {
	w, r     *sql.DB
	path     string
	existing bool // opened by OpenExisting: its -wal and -shm take the file's owner
}

// Filter selects entries for Query. Every field set narrows the answer.
type Filter struct {
	Before int64 `json:"before,omitempty"` // entries with a lower seq
	After  int64 `json:"after,omitempty"`  // entries with a higher seq
	// Limit is the most entries answered, 1 to QueryMax; any other value
	// reads as QueryMax.
	Limit   int    `json:"limit,omitempty"`
	Actor   string `json:"actor,omitempty"`   // the account name, exactly
	Address string `json:"address,omitempty"` // the address, exactly
	// Share matches a share's id exactly, when it is in an id's shape and
	// names a share id in the file, and otherwise any part of a share's
	// name, case ignored for ASCII; % and _ in it are literal.
	Share  string    `json:"share,omitempty"`
	Action string    `json:"action,omitempty"`
	Group  string    `json:"group,omitempty"` // an action group; one this package does not declare matches nothing
	From   time.Time `json:"from,omitzero"`   // at or after
	To     time.Time `json:"to,omitzero"`     // before
	// Outside selects what was sent outside: a share's links going on
	// (share-created with its links on, links-on, file-link-minted) and
	// every access entry a visitor made.
	Outside bool `json:"outside,omitempty"`
}

// fileURI is path as the file: URI SQLite opens, escaped so a ? or # in a
// directory name cannot end the path early.
func fileURI(path string) string {
	return "file:" + strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
}

// dsn opens path in WAL with a busy timeout. mode is SQLite's open mode:
// "rw" never creates the file.
func dsn(path, mode string, immediate bool) string {
	s := fileURI(path) + "?mode=" + mode + "&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)"
	if immediate {
		s += "&_txlock=immediate"
	}
	return s
}

// Open opens <dir>/audit.db, creating it owner-only (0600) when absent; the
// -wal and -shm files SQLite makes take the file's mode.
func Open(dir string) (*Store, error) {
	path := filepath.Join(dir, FileName)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		err = f.Close()
	} else if errors.Is(err, fs.ErrExist) {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	return open(path, "rwc", false)
}

// OpenExisting opens <dir>/audit.db only when it is there, and answers an
// error matching fs.ErrNotExist when it is not, creating nothing. It is the
// operator commands' open, which may run as root while the server is
// stopped: every -wal or -shm beside the file is given the file's owner,
// group and mode after the open and again after Close, so the service
// account can still open its own log.
func OpenExisting(dir string) (*Store, error) {
	path := filepath.Join(dir, FileName)
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	s, err := open(path, "rw", true)
	if err != nil {
		return nil, err
	}
	if err := matchOwner(path, os.Geteuid(), chownFile); err != nil {
		_ = s.Close() // the owner's error is the one the caller needs
		return nil, err
	}
	return s, nil
}

func open(path, mode string, existing bool) (*Store, error) {
	w, err := sql.Open("sqlite", dsn(path, mode, true))
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	r, err := sql.Open("sqlite", dsn(path, mode, false))
	if err != nil {
		_ = w.Close() // the open's own error is the one the caller needs
		return nil, err
	}
	r.SetMaxOpenConns(4)
	r.SetMaxIdleConns(4)
	s := &Store{w: w, r: r, path: path, existing: existing}
	if err := s.ensureSchema(); err != nil {
		_ = s.Close() // the schema's error is the one the caller needs
		return nil, fmt.Errorf("audit log %s: %w", path, err)
	}
	return s, nil
}

// ensureSchema stamps an empty file with the schema and accepts a file at
// SchemaVersion. A higher stamp was written by a newer server, and a stamp-0
// file that already holds tables is not an audit log.
func (s *Store) ensureSchema() error {
	tx, err := s.w.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var v int
	if err := tx.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	switch v {
	case SchemaVersion:
		return nil
	case 0:
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM sqlite_schema`).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return errors.New("the file holds tables but no audit log stamp")
		}
	default:
		return fmt.Errorf("schema stamp %d, this server reads %d", v, SchemaVersion)
	}
	if _, err := tx.Exec(schema); err != nil {
		return err
	}
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, SchemaVersion)); err != nil {
		return err
	}
	if _, err := tx.Exec(setState, keyEntries, "0"); err != nil {
		return err
	}
	return tx.Commit()
}

// Close closes the file. For a store OpenExisting opened, any -wal or -shm
// left beside it is given the file's owner, group and mode.
func (s *Store) Close() error {
	err := errors.Join(s.w.Close(), s.r.Close())
	if s.existing {
		err = errors.Join(err, matchOwner(s.path, os.Geteuid(), chownFile))
	}
	return err
}

// nanos answers t as the at column stores it: nanoseconds since 1970,
// clamped to the int64 range, so a time before 1678 or after 2262 compares as
// the column's first or last moment.
func nanos(t time.Time) int64 {
	switch {
	case t.Before(minNanos):
		return math.MinInt64
	case t.After(maxNanos):
		return math.MaxInt64
	}
	return t.UnixNano()
}

var (
	minNanos = time.Unix(0, math.MinInt64)
	maxNanos = time.Unix(0, math.MaxInt64)
)

// Append writes batch in one transaction and sets each entry's Seq. An entry
// with a zero At is stamped now, its Agent goes through CleanAgent and an
// empty Result is stored as "ok".
func (s *Store) Append(batch []Entry) error {
	return s.appendState(batch, nil)
}

// appendState is Append that also stores each of state's rows in the same
// transaction.
func (s *Store) appendState(batch []Entry, state map[string]string) error {
	if len(batch) == 0 && len(state) == 0 {
		return nil
	}
	tx, err := s.w.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO events (at, actor_kind, actor, address, agent, visitor, via, action, result,
		share_id, share_name, file_path, file_slug, target, detail_kind, detail, outside)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	now := time.Now()
	seqs := make([]int64, len(batch))
	for i := range batch {
		e := &batch[i]
		at := e.At
		if at.IsZero() {
			at = now
		}
		result := e.Result
		if result == "" {
			result = "ok"
		}
		kind, detail := "", ""
		if k, v, ok := detailKind(e.Detail); ok {
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			kind, detail = k, string(b)
		}
		out := 0
		if outside(e) {
			out = 1
		}
		res, err := stmt.Exec(nanos(at), e.ActorKind, e.Actor, e.Address, CleanAgent(e.Agent), e.Visitor, e.Via,
			e.Action, result, e.ShareID, e.ShareName, e.FilePath, e.FileSlug, e.Target, kind, detail, out)
		if err != nil {
			return err
		}
		if seqs[i], err = res.LastInsertId(); err != nil {
			return err
		}
	}
	if err := addCount(tx, int64(len(batch))); err != nil {
		return err
	}
	for k, v := range state {
		if _, err := tx.Exec(setState, k, v); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for i := range batch {
		batch[i].Seq = seqs[i]
		if batch[i].At.IsZero() {
			batch[i].At = time.Unix(0, now.UnixNano()).UTC()
		}
	}
	return nil
}

// Query answers the entries f selects, newest first, and the Before that
// reads the next page: 0 when this page is the last.
func (s *Store) Query(f Filter) (entries []Entry, nextBefore int64, err error) {
	limit := f.Limit
	if limit < 1 || limit > QueryMax {
		limit = QueryMax
	}
	entries, err = s.read(context.Background(), f, "DESC", limit+1)
	if err != nil {
		return nil, 0, err
	}
	if len(entries) > limit {
		entries = entries[:limit]
		nextBefore = entries[limit-1].Seq
	}
	return entries, nextBefore, nil
}

// where answers f's conditions as a WHERE clause (empty for none) and its
// arguments; none is true when f matches no entry, as a group this package
// does not declare does. Limit is not a condition.
func (f Filter) where() (clause string, args []any, none bool) {
	var conds []string
	add := func(cond string, a ...any) {
		conds = append(conds, cond)
		args = append(args, a...)
	}
	if f.Before > 0 {
		add(`seq < ?`, f.Before)
	}
	if f.After > 0 {
		add(`seq > ?`, f.After)
	}
	if f.Actor != "" {
		add(`actor = ?`, f.Actor)
	}
	if f.Address != "" {
		add(`address = ?`, f.Address)
	}
	if f.Share != "" {
		// instr compares bytes, so % and _ are literal and a NUL in the
		// filter does not end it; lower folds ASCII alone. A value in a share
		// id's shape that names a share id in the file matches that share
		// alone, so a share named after another's id is never taken for it.
		const byName = `instr(lower(share_name), lower(?)) > 0`
		if shareid.ValidID(f.Share) {
			add(`(share_id = ? OR (NOT EXISTS (SELECT 1 FROM events WHERE share_id = ?) AND `+byName+`))`,
				f.Share, f.Share, f.Share)
		} else {
			add(byName, f.Share)
		}
	}
	if f.Action != "" {
		add(`action = ?`, f.Action)
	}
	if f.Group != "" {
		acts := groupActions[f.Group]
		if len(acts) == 0 {
			return "", nil, true
		}
		marks := make([]string, len(acts))
		for i, a := range acts {
			marks[i] = "?"
			args = append(args, a)
		}
		conds = append(conds, `action IN (`+strings.Join(marks, ",")+`)`)
	}
	if !f.From.IsZero() {
		add(`at >= ?`, nanos(f.From))
	}
	if !f.To.IsZero() {
		add(`at < ?`, nanos(f.To))
	}
	if f.Outside {
		add(`outside = 1`)
	}
	if len(conds) > 0 {
		clause = ` WHERE ` + strings.Join(conds, ` AND `)
	}
	return clause, args, false
}

// read answers at most limit of the entries f selects, ordered by seq in
// order ("ASC" or "DESC"). It reads every row before it returns, so no read
// transaction outlives the call.
func (s *Store) read(ctx context.Context, f Filter, order string, limit int) ([]Entry, error) {
	clause, args, none := f.where()
	if none {
		return nil, nil
	}
	q := `SELECT seq, at, actor_kind, actor, address, agent, visitor, via, action, result,
		share_id, share_name, file_path, file_slug, target, detail_kind, detail FROM events` +
		clause + ` ORDER BY seq ` + order + ` LIMIT ?`
	rows, err := s.r.QueryContext(ctx, q, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []Entry
	for rows.Next() {
		var e Entry
		var at int64
		var kind, detail string
		if err := rows.Scan(&e.Seq, &at, &e.ActorKind, &e.Actor, &e.Address, &e.Agent, &e.Visitor, &e.Via,
			&e.Action, &e.Result, &e.ShareID, &e.ShareName, &e.FilePath, &e.FileSlug, &e.Target, &kind, &detail); err != nil {
			return nil, err
		}
		e.At = time.Unix(0, at).UTC()
		e.Detail = readDetail(kind, detail)
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

// readDetail answers the stored detail as its struct, or as an Unknown
// holding its JSON when this build does not know the kind or cannot read it.
func readDetail(kind, detail string) Detail {
	if kind == "" && detail == "" {
		return nil
	}
	if mk, ok := detailKinds[kind]; ok {
		p := mk()
		if json.Unmarshal([]byte(detail), p) == nil {
			_, v, _ := detailKind(p)
			return v
		}
	}
	if !json.Valid([]byte(detail)) {
		return Unknown{}
	}
	return Unknown{raw: []byte(detail)}
}

// Stats answers how many entries the log holds and the bytes it takes on
// disk, the file and its -wal together.
func (s *Store) Stats() (entries, bytes int64, err error) {
	if err := s.r.QueryRow(`SELECT count(*) FROM events`).Scan(&entries); err != nil {
		return 0, 0, err
	}
	for _, p := range []string{s.path, s.path + "-wal"} {
		fi, err := os.Stat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, 0, err
		}
		bytes += fi.Size()
	}
	return entries, bytes, nil
}

// NamesShare reports whether an entry of the file names share id: one
// read of the share index.
func (s *Store) NamesShare(id string) (bool, error) {
	var named bool
	err := s.r.QueryRow(`SELECT EXISTS (SELECT 1 FROM events WHERE share_id = ?)`, id).Scan(&named)
	return named, err
}

// addCount moves the count row by n inside tx; a file without the row is
// left without it.
func addCount(tx *sql.Tx, n int64) error {
	if n == 0 {
		return nil
	}
	_, err := tx.Exec(`UPDATE state SET value = CAST(value AS INTEGER) + ? WHERE key = ?`, n, keyEntries)
	return err
}

// Count answers how many entries the log holds, from its count row: one
// row read, whatever the file's size. known is false for a file without
// the row, which CountAll counts.
func (s *Store) Count() (n int64, known bool, err error) {
	v, err := s.State(keyEntries)
	if err != nil || v == "" {
		return 0, false, err
	}
	n, err = strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, false, nil
	}
	return n, true, nil
}

// CountAll counts every entry of the file and stores the answer as its
// count row, in one write transaction, so no append lands between the two.
// It reads the whole file: the writer runs it, never the boot.
func (s *Store) CountAll() (n int64, err error) {
	tx, err := s.w.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err := tx.QueryRow(`SELECT count(*) FROM events`).Scan(&n); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(setState, keyEntries, strconv.FormatInt(n, 10)); err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

// Prune deletes at most batch of the entries older than olderThan and
// answers how many it deleted; a caller repeats it until it answers fewer
// than batch. The count row moves in the same transaction.
func (s *Store) Prune(olderThan time.Time, batch int) (deleted int, err error) {
	if batch < 1 {
		return 0, fmt.Errorf("prune batch %d", batch)
	}
	tx, err := s.w.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM events WHERE seq IN (SELECT seq FROM events WHERE at < ? ORDER BY at LIMIT ?)`,
		nanos(olderThan), batch)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if err := addCount(tx, -n); err != nil {
		return 0, err
	}
	return int(n), tx.Commit()
}

// State answers the store's own row for key, "" when there is none.
func (s *Store) State(key string) (string, error) {
	var v string
	err := s.r.QueryRow(`SELECT value FROM state WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

const setState = `INSERT INTO state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`

// SetState stores value as the store's own row for key.
func (s *Store) SetState(key, value string) error {
	_, err := s.w.Exec(setState, key, value)
	return err
}

// checkpoint copies the WAL into the file and truncates the WAL. A reader
// still on an older snapshot leaves it untruncated, which is not an error.
func (s *Store) checkpoint() error {
	var busy, frames, done int
	return s.w.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &frames, &done)
}
