// Package sqlscan is test support for the packages that own a SQLite file:
// it records every statement a package's tests run, with the function of the
// package that ran it, and reports the tables each statement reads whole. A
// package's TestMain opens its file through the recording driver and, after
// its tests, holds every whole-table read to a list of the ones it accepts,
// so a statement that reads a growing table from end to end is a decision
// someone wrote down and never an oversight.
package sqlscan

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"

	_ "modernc.org/sqlite"
)

// Statement is one statement the tests ran: its text and the function of the
// recorded package that the test called to run it, the outermost one on the
// stack between the test and the statement (a closure reads as the function
// that holds it).
type Statement struct {
	SQL  string
	Func string
}

// Recorder is a registered driver that records what runs through it.
type Recorder struct {
	// Name is the database/sql driver name to open the file with.
	Name  string
	pkg   string
	roles Roles

	mu    sync.Mutex
	seen  map[string]bool
	stmts []Statement
}

var registered sync.Map // pkg -> *Recorder

// Roles names the functions of a package that stand between a statement and
// the function a reader would say runs it.
type Roles struct {
	// Carriers run the statement their caller wrote. A test that calls one
	// runs its own statement, which is not recorded.
	Carriers []string
	// Loops call the package's work from a goroutine of their own. A
	// statement is recorded under the function a loop called, never the
	// loop.
	Loops []string
}

// Record registers a driver that runs every statement through SQLite's own
// and records the ones a function of the package pkg (its import path) ran.
// A statement whose text a _test.go file handed to the database itself is
// the test's own and is not recorded. It answers one Recorder for each pkg.
func Record(pkg string, roles Roles) *Recorder {
	if r, ok := registered.Load(pkg); ok {
		return r.(*Recorder)
	}
	probe, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		panic(err)
	}
	defer probe.Close()
	r := &Recorder{Name: "sqlite-recorded:" + pkg, pkg: pkg, roles: roles, seen: map[string]bool{}}
	sql.Register(r.Name, &recDriver{d: probe.Driver(), r: r})
	registered.Store(pkg, r)
	return r
}

// Statements answers what was recorded so far, each text and function once.
func (r *Recorder) Statements() []Statement {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.stmts)
}

var closure = regexp.MustCompile(`(\.func\d+|\.\d+|\.gowrap\d+|\[\.\.\.\])+$`)

func (r *Recorder) record(query string) {
	pcs := make([]uintptr, 64)
	n := runtime.Callers(3, pcs)
	// The key is built from the stack as it is, so a statement a hot path
	// repeats costs one map read and no symbol lookup.
	var key strings.Builder
	key.WriteString(query)
	for _, pc := range pcs[:n] {
		fmt.Fprintf(&key, "\x00%x", pc)
	}
	r.mu.Lock()
	known := r.seen[key.String()]
	r.seen[key.String()] = true
	r.mu.Unlock()
	if known {
		return
	}
	// The frames run from the statement outwards. The first of the package
	// says whose statement it is, and the last before a test's frame names
	// the function the test called.
	fn := ""
	frames := runtime.CallersFrames(pcs[:n])
	for {
		f, more := frames.Next()
		if strings.HasPrefix(f.Function, r.pkg+".") || strings.HasPrefix(f.Function, r.pkg+"_test.") {
			if strings.HasSuffix(f.File, "_test.go") {
				break
			}
			if name := closure.ReplaceAllString(strings.TrimPrefix(f.Function, r.pkg+"."), ""); !slices.Contains(r.roles.Loops, name) {
				fn = name
			}
		}
		if !more {
			break
		}
	}
	if fn == "" || slices.Contains(r.roles.Carriers, fn) {
		return // a test's own statement
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if id := query + "\x00" + fn; !r.seen[id] {
		r.seen[id] = true
		r.stmts = append(r.stmts, Statement{SQL: query, Func: fn})
	}
}

type recDriver struct {
	d driver.Driver
	r *Recorder
}

func (d *recDriver) Open(name string) (driver.Conn, error) {
	c, err := d.d.Open(name)
	if err != nil {
		return nil, err
	}
	return &recConn{c: c, r: d.r}, nil
}

type recConn struct {
	c driver.Conn
	r *Recorder
}

func (c *recConn) Prepare(q string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), q)
}
func (c *recConn) Close() error { return c.c.Close() }
func (c *recConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}
func (c *recConn) BeginTx(ctx context.Context, o driver.TxOptions) (driver.Tx, error) {
	return c.c.(driver.ConnBeginTx).BeginTx(ctx, o)
}
func (c *recConn) PrepareContext(ctx context.Context, q string) (driver.Stmt, error) {
	c.r.record(q)
	return c.c.(driver.ConnPrepareContext).PrepareContext(ctx, q)
}
func (c *recConn) ExecContext(ctx context.Context, q string, a []driver.NamedValue) (driver.Result, error) {
	c.r.record(q)
	return c.c.(driver.ExecerContext).ExecContext(ctx, q, a)
}
func (c *recConn) QueryContext(ctx context.Context, q string, a []driver.NamedValue) (driver.Rows, error) {
	c.r.record(q)
	return c.c.(driver.QueryerContext).QueryContext(ctx, q, a)
}
func (c *recConn) Ping(ctx context.Context) error {
	if p, ok := c.c.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}
func (c *recConn) ResetSession(ctx context.Context) error {
	if p, ok := c.c.(driver.SessionResetter); ok {
		return p.ResetSession(ctx)
	}
	return nil
}
func (c *recConn) IsValid() bool {
	if p, ok := c.c.(driver.Validator); ok {
		return p.IsValid()
	}
	return true
}

// Tables answers the tables of the file db is, the ones SQLite keeps for
// itself left out.
func Tables(db *sql.DB) ([]string, error) {
	rows, err := db.Query(`SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

var reads = regexp.MustCompile(`(?is)^\s*(SELECT|INSERT|UPDATE|DELETE|REPLACE|WITH)\b`)

// Reads reports whether the statement is one that reads or writes rows, the
// only kind Scans explains: not a PRAGMA, a schema change or a transaction's
// own statement.
func Reads(query string) bool { return reads.MatchString(query) }

// Scan is one table a statement reads whole, and the step of its plan that
// says so.
type Scan struct{ Table, Step string }

// Scans answers the tables of tables the statement reads whole on db, each
// once and sorted: every step of its plan that SQLite calls a SCAN of a
// table, whether it walks the table itself or one of its indexes from end
// to end, with or without a LIMIT to stop it. A walk of a partial index is
// not one: it reads the rows the index was made to hold, not the table. Nor
// is a scan of what the statement itself builds (a subquery, a common table
// expression, a table-valued function, a VALUES list). It answers an error
// for a statement SQLite cannot plan on db, and for a scan whose name it
// cannot tell from the statement's text.
func Scans(db *sql.DB, st Statement, tables []string) ([]Scan, error) {
	partial, err := partialIndexes(db)
	if err != nil {
		return nil, err
	}
	args := make([]any, placeholders(st.SQL))
	rows, err := db.Query("EXPLAIN QUERY PLAN "+st.SQL, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Scan
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			return nil, err
		}
		name, ok := scanned(detail)
		if !ok {
			continue
		}
		if m := usedIndex.FindStringSubmatch(detail); m != nil && partial[m[1]] {
			continue
		}
		found, err := tablesNamed(st.SQL, name, tables)
		if err != nil {
			return nil, fmt.Errorf("%w (plan step %q)", err, detail)
		}
		for _, t := range found {
			out = append(out, Scan{Table: t, Step: detail})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.SortStableFunc(out, func(a, b Scan) int { return strings.Compare(a.Table, b.Table) })
	return slices.CompactFunc(out, func(a, b Scan) bool { return a.Table == b.Table }), nil
}

var usedIndex = regexp.MustCompile(`USING (?:COVERING )?INDEX (\w+)`)

// partialIndexes answers the names of db's partial indexes.
func partialIndexes(db *sql.DB) (map[string]bool, error) {
	rows, err := db.Query(`SELECT name FROM sqlite_schema WHERE type = 'index' AND sql LIKE '% WHERE %'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out[name] = true
	}
	return out, rows.Err()
}

var placeholder = regexp.MustCompile(`'(?:[^']|'')*'|\?(\d*)`)

// placeholders answers how many arguments the statement takes, by SQLite's
// own rule: ?N is argument N, and a bare ? the one after the highest so far.
// A ? inside a string literal is text.
func placeholders(query string) int {
	n := 0
	for _, m := range placeholder.FindAllStringSubmatch(query, -1) {
		switch {
		case !strings.HasPrefix(m[0], "?"):
		case m[1] == "":
			n++
		default:
			var i int
			fmt.Sscan(m[1], &i)
			n = max(n, i)
		}
	}
	return n
}

// scanned answers the name a plan step scans, and false for a step that is
// no scan of a named thing: a table-valued function, a VALUES list, a
// subquery, or one of SQLite's own tables.
func scanned(detail string) (string, bool) {
	rest, ok := strings.CutPrefix(detail, "SCAN ")
	if !ok || strings.Contains(detail, "VIRTUAL TABLE") || strings.Contains(detail, "VALUES CLAUSE") {
		return "", false
	}
	name, _, _ := strings.Cut(rest, " ")
	if name == "CONSTANT" || strings.HasPrefix(name, "(") || strings.HasPrefix(name, "sqlite_") {
		return "", false
	}
	return name, true
}

var cteName = regexp.MustCompile(`(?is)\b(\w+)\s*(?:\(\s*\w+(?:\s*,\s*\w+)*\s*\))?\s+AS\s+(?:(?:NOT\s+)?MATERIALIZED\s+)?\(`)

// tablesNamed answers the tables the name a plan step scans stands for in
// query: the table of that name, or every table the text gives that name as
// an alias. It answers none for a name the text gives to something the
// statement builds, and an error for a name it cannot place.
func tablesNamed(query, name string, tables []string) ([]string, error) {
	if slices.Contains(tables, name) {
		return []string{name}, nil
	}
	q := regexp.QuoteMeta(name)
	var out []string
	for _, t := range tables {
		if regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(t) + `\s+(AS\s+)?` + q + `\b`).MatchString(query) {
			out = append(out, t)
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	// A subquery or a table-valued function the text gives the name.
	if regexp.MustCompile(`(?is)\)\s*(AS\s+)?` + q + `\b`).MatchString(query) {
		return nil, nil
	}
	// A common table expression of that name, or one the text gives the
	// name as an alias.
	for _, m := range cteName.FindAllStringSubmatch(query, -1) {
		if strings.EqualFold(m[1], name) ||
			regexp.MustCompile(`(?i)\b`+regexp.QuoteMeta(m[1])+`\s+(AS\s+)?`+q+`\b`).MatchString(query) {
			return nil, nil
		}
	}
	return nil, fmt.Errorf("the plan scans %q, which the statement's text does not place", name)
}

// Accepted is the whole-table reads a package accepts. Small names the
// tables that stay small whatever the server holds, each with why; a scan
// of one is never reported. Scans names each other accepted read by the
// function that runs it and the table, with why reading that table whole is
// right there.
type Accepted struct {
	Small map[string]string
	Scans map[[2]string]string
}

// Check explains every recorded statement on db and answers a line for each
// whole-table read Accepted does not hold, for each statement it cannot
// explain and, when every test of the package ran (whole), for each entry
// of Accepted no statement needs any more.
func (r *Recorder) Check(db *sql.DB, ok Accepted, whole bool) []string {
	tables, err := Tables(db)
	if err != nil {
		return []string{err.Error()}
	}
	var out []string
	for name := range ok.Small {
		if !slices.Contains(tables, name) {
			out = append(out, fmt.Sprintf("Small names %q, which is no table of the file", name))
		}
	}
	used := map[[2]string]bool{}
	for _, st := range r.Statements() {
		if !Reads(st.SQL) {
			continue
		}
		scans, err := Scans(db, st, tables)
		if err != nil {
			out = append(out, fmt.Sprintf("%s: %v\n\t%s", st.Func, err, st.SQL))
			continue
		}
		for _, sc := range scans {
			if _, small := ok.Small[sc.Table]; small {
				continue
			}
			key := [2]string{st.Func, sc.Table}
			if _, accepted := ok.Scans[key]; accepted {
				used[key] = true
				continue
			}
			out = append(out, fmt.Sprintf("%s reads %s whole (%s):\n\t%s\n\tgive the statement an index to read, or accept it as {%q, %q} with the reason",
				st.Func, sc.Table, sc.Step, st.SQL, st.Func, sc.Table))
		}
	}
	if whole {
		for key := range ok.Scans {
			if _, small := ok.Small[key[1]]; small {
				out = append(out, fmt.Sprintf("{%q, %q} is accepted twice: %s is in Small", key[0], key[1], key[1]))
			} else if !used[key] {
				out = append(out, fmt.Sprintf("{%q, %q} is accepted, and no statement the tests ran needs it: take it off the list", key[0], key[1]))
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
