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
	"sync/atomic"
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

// keyOrder is the state row holding the file's order record (timeOrder):
// how far the entries' times run against their seq. A new file gets it, and
// every append moves it in its own transaction.
const keyOrder = "order"

// driverName is the database/sql driver the file is opened with.
var driverName = "sqlite"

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
CREATE INDEX IF NOT EXISTS events_outside ON events(seq) WHERE outside = 1;
CREATE TABLE IF NOT EXISTS state (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
) WITHOUT ROWID;
`

// laterIndexes are the indexes of schema a file stamped by an earlier build
// may lack. A new file is created with each; Settle builds the ones an
// existing file lacks, and every statement an index here serves answers the
// same without it, by a longer read. events_outside holds the entries sent
// outside, in seq order, which the Outside filter reads.
var laterIndexes = []struct{ name, create string }{
	{"events_outside", `CREATE INDEX IF NOT EXISTS events_outside ON events(seq) WHERE outside = 1`},
}

// Store is an open audit.db: one write connection and a read pool, so a
// query never waits on an append.
type Store struct {
	w, r     *sql.DB
	path     string
	existing bool // opened by OpenExisting: its -wal and -shm take the file's owner
	// owed is true while Settle has work: a later index is missing, or the
	// order record does not cover every entry.
	owed atomic.Bool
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
	w, err := sql.Open(driverName, dsn(path, mode, true))
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	r, err := sql.Open(driverName, dsn(path, mode, false))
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
	owed, err := s.settleOwed()
	if err != nil {
		_ = s.Close() // the read's error is the one the caller needs
		return nil, fmt.Errorf("audit log %s: %w", path, err)
	}
	s.owed.Store(owed)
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
	if _, err := tx.Exec(setState, keyOrder, timeOrder{maxAt: math.MinInt64}.String()); err != nil {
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
	ord, covered, err := coveringOrder(tx)
	if err != nil {
		return err
	}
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
		ord.add(seqs[i], nanos(at))
	}
	if err := addCount(tx, int64(len(batch))); err != nil {
		return err
	}
	if covered && len(batch) > 0 {
		if _, err := tx.Exec(setState, keyOrder, ord.String()); err != nil {
			return err
		}
	}
	for k, v := range state {
		if _, err := tx.Exec(setState, k, v); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if !covered && len(batch) > 0 {
		s.owed.Store(true)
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

// scope is what a read learns from the file before it builds its statement,
// in the read's own transaction, so the statement names one index for each
// condition rather than asking the question again for every row.
type scope struct {
	// shareIsID is true when the Share filter is in an id's shape and an
	// entry of the file names that share id.
	shareIsID bool
	// ordered is true when the order record covers every entry; after and
	// before then bound the seq of the entries inside From and To (hasAfter,
	// hasBefore: whether there is such a bound).
	ordered             bool
	after, before       int64
	hasAfter, hasBefore bool
}

// scopeOf reads f's scope inside tx: at most five reads of one row each.
func (f Filter) scopeOf(ctx context.Context, tx *sql.Tx) (sc scope, err error) {
	if shareid.ValidID(f.Share) {
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM events WHERE share_id = ?)`,
			f.Share).Scan(&sc.shareIsID); err != nil {
			return scope{}, err
		}
	}
	if f.From.IsZero() && f.To.IsZero() {
		return sc, nil
	}
	// A slack at the top of the range is one that did not fit it, which
	// bounds nothing.
	ord, covered, err := coveringOrder(tx)
	if err != nil || !covered || ord.slack == math.MaxInt64 {
		return sc, err
	}
	sc.ordered = true
	seqAt := func(query string, bound int64) (seq int64, found bool, err error) {
		err = tx.QueryRowContext(ctx, query, bound).Scan(&seq)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, false, nil
		}
		return seq, err == nil, err
	}
	// An entry timed more than the slack before From has only earlier
	// times before it, so every entry inside From comes after it.
	if from := nanos(f.From); !f.From.IsZero() && from >= math.MinInt64+ord.slack {
		if sc.after, sc.hasAfter, err = seqAt(`SELECT seq FROM events WHERE at < ? ORDER BY at DESC LIMIT 1`,
			from-ord.slack); err != nil {
			return scope{}, err
		}
	}
	// An entry timed the slack or more after To has only later times after
	// it, so every entry inside To comes before it.
	if to := nanos(f.To); !f.To.IsZero() && to <= math.MaxInt64-ord.slack {
		if sc.before, sc.hasBefore, err = seqAt(`SELECT seq FROM events WHERE at >= ? ORDER BY at LIMIT 1`,
			to+ord.slack); err != nil {
			return scope{}, err
		}
	}
	return sc, nil
}

// where answers f's conditions as a WHERE clause (empty for none) and its
// arguments, for the scope sc read from the file; none is true when f
// matches no entry, as a group this package does not declare does. Limit is
// not a condition.
func (f Filter) where(sc scope) (clause string, args []any, none bool) {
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
		// A value in a share id's shape that names a share id in the file
		// matches that share alone, so a share named after another's id is
		// never taken for it. instr compares bytes, so % and _ are literal
		// and a NUL in the filter does not end it; lower folds ASCII alone.
		if sc.shareIsID {
			add(`share_id = ?`, f.Share)
		} else {
			add(`instr(lower(share_name), lower(?)) > 0`, f.Share)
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
	// Every entry is still held to From and To themselves; the seq bounds
	// only keep the read off the entries that cannot be inside them. With
	// the bounds known, +at keeps the read in seq order rather than on the
	// time index, whose rows it would have to sort.
	at := `at`
	if sc.ordered {
		at = `+at`
	}
	if !f.From.IsZero() {
		add(at+` >= ?`, nanos(f.From))
		if sc.hasAfter {
			add(`seq > ?`, sc.after)
		}
	}
	if !f.To.IsZero() {
		add(at+` < ?`, nanos(f.To))
		if sc.hasBefore {
			add(`seq < ?`, sc.before)
		}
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
// order ("ASC" or "DESC"). It reads f's scope and the entries in one read
// transaction, so both see one state of the file, and every row before it
// returns, so no read transaction outlives the call.
func (s *Store) read(ctx context.Context, f Filter, order string, limit int) ([]Entry, error) {
	if _, _, none := f.where(scope{}); none {
		return nil, nil
	}
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	sc, err := f.scopeOf(ctx, tx)
	if err != nil {
		return nil, err
	}
	clause, args, _ := f.where(sc)
	q := `SELECT seq, at, actor_kind, actor, address, agent, visitor, via, action, result,
		share_id, share_name, file_path, file_slug, target, detail_kind, detail FROM events` +
		clause + ` ORDER BY seq ` + order + ` LIMIT ?`
	rows, err := tx.QueryContext(ctx, q, append(args, limit)...)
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

// timeOrder is the file's order record: among the entries with a seq up to
// seq, maxAt is the latest time and no entry is timed more than slack
// nanoseconds before an entry with a lower seq. A clock that never steps
// back leaves slack at 0, and a read then turns From and To into exact seq
// bounds; a larger slack only widens them (scopeOf). The record names the
// seq it reaches, so entries a build that does not keep it appended are
// seen as not covered, and no read trusts it until Settle has read them.
type timeOrder struct{ seq, maxAt, slack int64 }

func (o timeOrder) String() string { return fmt.Sprintf("%d %d %d", o.seq, o.maxAt, o.slack) }

// add extends the record over the entry seq, timed at.
func (o *timeOrder) add(seq, at int64) {
	o.seq = seq
	if at >= o.maxAt {
		o.maxAt = at
		return
	}
	// maxAt - at overflows only past the int64 range, which is stored as
	// the top of the range and read as no bound at all (scopeOf).
	if d := o.maxAt - at; d < 0 {
		o.slack = math.MaxInt64
	} else if d > o.slack {
		o.slack = d
	}
}

// readOrder reads the order record inside tx; ok is false for a file
// without one, or with one this build cannot read.
func readOrder(tx *sql.Tx) (o timeOrder, ok bool, err error) {
	var v string
	err = tx.QueryRow(`SELECT value FROM state WHERE key = ?`, keyOrder).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return timeOrder{}, false, nil
	}
	if err != nil {
		return timeOrder{}, false, err
	}
	if n, err := fmt.Sscanf(v, "%d %d %d", &o.seq, &o.maxAt, &o.slack); err != nil || n != 3 || o.slack < 0 {
		return timeOrder{}, false, nil
	}
	return o, true, nil
}

// coveringOrder reads the order record inside tx and reports whether it
// covers every entry of the file: it reaches the highest seq. One that does
// not is answered as it stands.
func coveringOrder(tx *sql.Tx) (o timeOrder, covered bool, err error) {
	o, ok, err := readOrder(tx)
	if err != nil || !ok {
		return timeOrder{}, false, err
	}
	var last sql.NullInt64
	if err := tx.QueryRow(`SELECT max(seq) FROM events`).Scan(&last); err != nil {
		return timeOrder{}, false, err
	}
	return o, o.seq >= last.Int64, nil
}

// settleOwed reports whether Settle has work: a later index is missing, or
// the order record does not cover every entry. It reads a row for each.
func (s *Store) settleOwed() (bool, error) {
	tx, err := s.r.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	for _, ix := range laterIndexes {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM sqlite_schema WHERE type = 'index' AND name = ?`, ix.name).Scan(&n); err != nil {
			return false, err
		}
		if n == 0 {
			return true, nil
		}
	}
	_, covered, err := coveringOrder(tx)
	return !covered, err
}

// SettleOwed reports whether Settle has work, as the open and the appends
// since found it.
func (s *Store) SettleOwed() bool { return s.owed.Load() }

// Settle builds each later index the file lacks and brings the order record
// over every entry it does not cover, reading those entries alone; for a
// file that has no record yet that is the whole file. It is the writer's,
// after a cycle's writes, never the boot's or a reader's: the index build
// holds the write lock, and the entries are read outside it.
func (s *Store) Settle() error {
	for _, ix := range laterIndexes {
		if _, err := s.w.Exec(ix.create); err != nil {
			return fmt.Errorf("build %s: %w", ix.name, err)
		}
	}
	rtx, err := s.r.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer rtx.Rollback()
	start, had, err := readOrder(rtx)
	if err != nil {
		return err
	}
	if !had {
		start = timeOrder{maxAt: math.MinInt64}
	}
	ord := start
	rows, err := rtx.Query(`SELECT seq, at FROM events WHERE seq > ? ORDER BY seq`, start.seq)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var seq, at int64
		if err := rows.Scan(&seq, &at); err != nil {
			return err
		}
		ord.add(seq, at)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rtx.Rollback(); err != nil {
		return err
	}
	tx, err := s.w.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// The record is stored only over the one the entries were read from: a
	// record another writer moved meanwhile stands, and the next Settle
	// starts from it.
	now, has, err := readOrder(tx)
	if err != nil {
		return err
	}
	if has == had && (!has || now == start) {
		if _, err := tx.Exec(setState, keyOrder, ord.String()); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	owed, err := s.settleOwed()
	if err != nil {
		return err
	}
	s.owed.Store(owed)
	return nil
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
