package metadb

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// treeFile writes a database of several trees a few levels deep, rows in
// random order so that a parent's children lie apart in the file, and
// answers its path. The file is closed with its log folded in.
func treeFile(t testing.TB, rows int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tree.db")
	db, err := sql.Open("sqlite", fileURI(path)+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	fillTree(t, db, rows, 1)
	if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	return path
}

func fillTree(t testing.TB, db *sql.DB, rows int, seed int64) {
	t.Helper()
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY, k TEXT NOT NULL, v TEXT NOT NULL);
		CREATE INDEX IF NOT EXISTS t_k ON t(k); CREATE INDEX IF NOT EXISTS t_v ON t(v, k)`); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(seed))
	for range rows {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO t (id, k, v) VALUES (?, ?, ?)`,
			rng.Int63n(1<<40), fmt.Sprintf("k%016x", rng.Int63()), fmt.Sprintf("v%08x", rng.Int31())); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// stepClock is a clock that moves only when told to.
type stepClock struct{ ns atomic.Int64 }

func (c *stepClock) now() time.Time { return time.Unix(0, c.ns.Load()) }

// timedSource reads a file and moves the clock by took at each read: a
// disk that answers every read in that time.
type timedSource struct {
	f     *os.File
	clock *stepClock
	took  time.Duration
}

func (s timedSource) ReadAt(b []byte, off int64) (int, error) {
	s.clock.ns.Add(int64(s.took))
	return s.f.ReadAt(b, off)
}

// openAhead opens path as the layer's file over a disk that answers every
// read in took.
func openAhead(t testing.TB, path string, took time.Duration) *aheadFile {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	clock := &stepClock{}
	a := aheadOver(f, timedSource{f, clock, took}, clock.now)
	t.Cleanup(func() { a.Close() })
	return a
}

// A disk and a file cache, as the layer times them.
const (
	diskTook  = 200 * time.Microsecond
	cacheTook = time.Microsecond
)

// everyReadSlow makes each check of the test read ahead from its first
// pages on: its clock moves a millisecond each time it is read.
func everyReadSlow(t testing.TB) {
	t.Helper()
	saved := aheadNow
	clock := &stepClock{}
	aheadNow = func() time.Time { return time.Unix(0, clock.ns.Add(int64(time.Millisecond))) }
	t.Cleanup(func() { aheadNow = saved })
}

// Whatever was read ahead, a read answers the file's own bytes: whole
// pages in any order, parts of pages, and reads that end past the file.
func TestAReadThroughTheLayerIsTheFilesOwnBytes(t *testing.T) {
	path := treeFile(t, 20000)
	t.Run("a disk", func(t *testing.T) { readsAreTheFiles(t, path, diskTook) })
	t.Run("the file cache", func(t *testing.T) { readsAreTheFiles(t, path, cacheTook) })
}

func readsAreTheFiles(t *testing.T, path string, took time.Duration) {
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	a := openAhead(t, path, took)
	ps := a.pageSize
	if ps == 0 || int(a.pages) != len(whole)/ps {
		t.Fatalf("page size %d, %d pages, the file holds %d bytes", a.pageSize, a.pages, len(whole))
	}
	rng := rand.New(rand.NewSource(2))
	read := func(off int64, n int) {
		t.Helper()
		got := make([]byte, n)
		m, err := a.ReadAt(got, off)
		want := whole[min(off, int64(len(whole))):min(off+int64(n), int64(len(whole)))]
		if !bytes.Equal(got[:m], want) {
			t.Fatalf("ReadAt(%d bytes at %d) answered %d bytes that are not the file's", n, off, m)
		}
		if (m < n) != (err != nil) || err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("ReadAt(%d bytes at %d) = %d, %v", n, off, m, err)
		}
	}
	// The order a check reads in: a parent, then each of its children.
	var walk func(page uint32, depth int)
	walk = func(page uint32, depth int) {
		read(int64(page-1)*int64(ps), ps)
		if depth > 4 {
			return
		}
		for _, child := range aheadChildren(whole[int(page-1)*ps:int(page)*ps], page == 1, a.pages) {
			walk(child, depth+1)
		}
	}
	for page := uint32(1); page <= 6; page++ {
		walk(page, 0)
	}
	for range 4000 {
		switch rng.Intn(4) {
		case 0:
			read(rng.Int63n(int64(len(whole))), 1+rng.Intn(3*ps))
		case 1:
			read(int64(len(whole))-int64(rng.Intn(2*ps)), ps)
		default:
			read(int64(rng.Intn(int(a.pages)))*int64(ps), ps)
		}
	}
	if took == diskTook && a.ahead.Load() == 0 {
		t.Fatal("no page was read ahead")
	}
}

// walkTrees reads every page of every tree of the database at path through
// a, a parent before its children, as a check does.
func walkTrees(t *testing.T, a *aheadFile, path string) {
	t.Helper()
	whole, _ := os.ReadFile(path)
	ps := a.pageSize
	var walk func(page uint32)
	seen := map[uint32]bool{}
	buf := make([]byte, ps)
	walk = func(page uint32) {
		if seen[page] {
			return
		}
		seen[page] = true
		if _, err := a.ReadAt(buf, int64(page-1)*int64(ps)); err != nil {
			t.Fatal(err)
		}
		for _, child := range aheadChildren(whole[int(page-1)*ps:int(page)*ps], page == 1, a.pages) {
			walk(child)
		}
	}
	rootsOf(t, path, func(root uint32) { walk(root) })
}

// On a disk a check finds its pages read ahead: the reads SQLite waits for
// on the spot are a small part of the file.
func TestOnADiskTheCheckFindsItsPagesReadAhead(t *testing.T) {
	path := treeFile(t, 60000)
	a := openAhead(t, path, diskTook)
	walkTrees(t, a, path)
	direct, ahead := a.direct.Load(), a.ahead.Load()
	if ahead < 20*direct {
		t.Fatalf("%d pages were read on the spot and %d ahead", direct, ahead)
	}
}

// A file the file cache holds is read by SQLite itself: nothing is read
// ahead of reads that come back at once.
func TestAFileTheCacheHoldsIsReadOnTheSpot(t *testing.T) {
	path := treeFile(t, 60000)
	a := openAhead(t, path, cacheTook)
	walkTrees(t, a, path)
	if direct, ahead := a.direct.Load(), a.ahead.Load(); ahead != 0 || direct == 0 {
		t.Fatalf("%d pages were read on the spot and %d ahead", direct, ahead)
	}
}

// The reading ahead stops after aheadSpan pages and starts again only
// while SQLite's own reads are slow: a disk whose file the cache then
// holds is read on the spot from there on.
func TestTheReadingAheadFollowsTheSpeedOfTheReads(t *testing.T) {
	path := treeFile(t, 20000)
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	clock := &stepClock{}
	// The layer's readers read the disk's speed while the test changes it.
	var took atomic.Int64
	took.Store(int64(diskTook))
	a := aheadOver(f, readerFunc(func(b []byte, off int64) (int, error) {
		return timedSource{f, clock, time.Duration(took.Load())}.ReadAt(b, off)
	}), clock.now)
	defer a.Close()
	buf := make([]byte, a.pageSize)
	read := func(page uint32) {
		t.Helper()
		if _, err := a.ReadAt(buf, int64(page-1)*int64(a.pageSize)); err != nil {
			t.Fatal(err)
		}
	}
	state := func() int {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.left
	}
	for page := uint32(2); state() == 0; page++ {
		if page > 40 {
			t.Fatal("forty slow reads did not start the reading ahead")
		}
		read(page)
	}
	for i := 0; state() > 0; i++ {
		if i > aheadSpan {
			t.Fatal("the reading ahead did not stop after its span")
		}
		read(uint32(2 + i%int(a.pages-1)))
	}
	took.Store(int64(cacheTook))
	for i := range 4 * aheadProbe {
		read(uint32(2 + i%int(a.pages-1)))
	}
	if state() != 0 {
		t.Fatal("reads the cache answers started the reading ahead")
	}
	took.Store(int64(diskTook))
	for i := range 4 * aheadProbe {
		read(uint32(2 + i%int(a.pages-1)))
	}
	if state() == 0 {
		t.Fatal("slow reads did not start the reading ahead again")
	}
}

type readerFunc func(b []byte, off int64) (int, error)

func (r readerFunc) ReadAt(b []byte, off int64) (int, error) { return r(b, off) }

// rootsOf calls each for the root page of every tree of the database.
func rootsOf(t testing.TB, path string, each func(root uint32)) {
	t.Helper()
	db, err := sql.Open("sqlite", fileURI(path)+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT rootpage FROM sqlite_schema WHERE rootpage > 0`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var root uint32
		if err := rows.Scan(&root); err != nil {
			t.Fatal(err)
		}
		each(root)
	}
}

func hashFiles(t testing.TB, dir string) map[string][32]byte {
	t.Helper()
	out := map[string][32]byte{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = sha256.Sum256(data)
	}
	return out
}

// A database whose last writes are still in its write-ahead log, as a
// machine that went down leaves it, is checked with those writes, and the
// check creates, changes and removes nothing beside it.
func TestTheCheckReadsTheLogAndChangesNothing(t *testing.T) {
	t.Run("reading on the spot", checkReadsTheLog)
	t.Run("reading ahead", func(t *testing.T) {
		everyReadSlow(t)
		checkReadsTheLog(t)
	})
}

func checkReadsTheLog(t *testing.T) {
	src := filepath.Join(t.TempDir(), "live.db")
	live, err := sql.Open("sqlite", fileURI(src)+"?_pragma=journal_mode(WAL)&_pragma=wal_autocheckpoint(0)")
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	fillTree(t, live, 3000, 1)
	if _, err := live.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	fillTree(t, live, 3000, 2)
	var want int
	if err := live.QueryRow(`SELECT count(*) FROM t`).Scan(&want); err != nil {
		t.Fatal(err)
	}
	// The files as they stand with the writer still open: the main file
	// lacks what the log holds.
	dir := t.TempDir()
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(src + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if suffix == "-wal" && len(data) == 0 {
			t.Fatal("the log is empty: the test proves nothing")
		}
		if err := os.WriteFile(filepath.Join(dir, "crashed.db")+suffix, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "crashed.db")
	before := hashFiles(t, dir)

	db, err := aheadOpen(path)
	if err != nil {
		t.Fatal(err)
	}
	var got int
	if err := db.QueryRow(`SELECT count(*) FROM t`).Scan(&got); err != nil {
		t.Fatalf("reading through the layer: %v", err)
	}
	if got != want {
		t.Fatalf("the layer reads %d rows, the database with its log holds %d", got, want)
	}
	if err := runQuickCheck(db); err != nil {
		t.Fatalf("the check through the layer: %v", err)
	}
	db.Close()
	if err := aheadCheck(path); err != nil {
		t.Fatalf("aheadCheck: %v", err)
	}
	after := hashFiles(t, dir)
	if len(after) != len(before) {
		t.Fatalf("the check left %d files where there were %d", len(after), len(before))
	}
	for name, sum := range before {
		if after[name] != sum {
			t.Fatalf("the check changed %s", name)
		}
	}
}

// A damaged file gets the verdict SQLite's own file layer gives it: the
// same pages are damaged for both checks, here and there over the file.
func TestADamagedFileGetsTheSameVerdictThroughTheLayer(t *testing.T) {
	t.Run("reading on the spot", damagedVerdictsMatch)
	t.Run("reading ahead", func(t *testing.T) {
		everyReadSlow(t)
		damagedVerdictsMatch(t)
	})
}

func damagedVerdictsMatch(t *testing.T) {
	path := treeFile(t, 20000)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ps := openAhead(t, path, cacheTook).pageSize
	rng := rand.New(rand.NewSource(3))
	pages := len(good) / ps
	found := 0
	for round := range 60 {
		damaged := bytes.Clone(good)
		page := 1 + rng.Intn(pages-1)
		at := page * ps
		switch round % 3 {
		case 0: // the page's header
			rng.Read(damaged[at : at+12])
		case 1: // a run of bytes somewhere in it
			start := at + rng.Intn(ps-64)
			rng.Read(damaged[start : start+64])
		default: // a cell pointer
			binary.BigEndian.PutUint16(damaged[at+12+2*rng.Intn(4):], uint16(rng.Intn(1<<16)))
		}
		p := filepath.Join(t.TempDir(), "damaged.db")
		if err := os.WriteFile(p, damaged, 0o600); err != nil {
			t.Fatal(err)
		}
		plain, ahead := quickCheck(p), aheadCheck(p)
		if errors.Is(plain, errCorrupt) != errors.Is(ahead, errCorrupt) || (plain == nil) != (ahead == nil) {
			t.Fatalf("round %d, page %d: SQLite's own layer says %v, the layer reading ahead says %v", round, page+1, plain, ahead)
		}
		if plain != nil {
			found++
		}
	}
	if found < 20 {
		t.Fatalf("only %d of 60 damaged files failed the check: the test damages too little", found)
	}
}

// checkFile lets only a passing check through the layer stand, and reads
// ahead only a file no other process has open.
func TestOnlyAPassingCheckThroughTheLayerStands(t *testing.T) {
	path := treeFile(t, 100)
	damaged := fmt.Errorf("%w: quick_check: row 1 missing", errCorrupt)
	cases := []struct {
		name         string
		alone        bool
		ahead, plain error
		want         error
		calls        string
	}{
		{"a file of its own that passes", true, nil, damaged, nil, "ahead"},
		{"a file of its own the layer calls damaged", true, damaged, nil, nil, "ahead plain"},
		{"a file of its own both call damaged", true, damaged, damaged, damaged, "ahead plain"},
		{"a file of its own the layer cannot open", true, os.ErrPermission, nil, nil, "ahead plain"},
		{"a file another process may have open", false, nil, damaged, damaged, "plain"},
	}
	saved := checkSeam
	defer func() { checkSeam = saved }()
	for _, c := range cases {
		calls := ""
		checkSeam.ahead = func(string) error { calls += "ahead"; return c.ahead }
		checkSeam.plain = func(string) error {
			if calls != "" {
				calls += " "
			}
			calls += "plain"
			return c.plain
		}
		if got := checkFile(path, c.alone); !errors.Is(got, c.want) || (got == nil) != (c.want == nil) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		if calls != c.calls {
			t.Errorf("%s: ran %q, want %q", c.name, calls, c.calls)
		}
	}
	checkSeam = saved
	if err := checkFile(filepath.Join(t.TempDir(), "none.db"), true); err != nil {
		t.Errorf("a file that does not exist: %v", err)
	}
}

// A file that is not a database, or states no page size, is read as it is.
func TestAFileWithoutAPageSizeIsReadAsItIs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notes.txt")
	text := bytes.Repeat([]byte("not a database\n"), 400)
	if err := os.WriteFile(path, text, 0o600); err != nil {
		t.Fatal(err)
	}
	a := openAhead(t, path, diskTook)
	got := make([]byte, 4096)
	if n, err := a.ReadAt(got, 0); err != nil || !bytes.Equal(got[:n], text[:4096]) {
		t.Fatalf("ReadAt = %d, %v", n, err)
	}
	if a.pageSize != 0 || a.ahead.Load() != 0 {
		t.Fatalf("page size %d, %d pages read ahead", a.pageSize, a.ahead.Load())
	}
	if err := aheadCheck(path); err == nil {
		t.Fatal("a text file passed the check")
	}
}

func FuzzAheadChildren(f *testing.F) {
	page := make([]byte, 1024)
	page[0], page[4] = 0x05, 3
	f.Add(page, false, uint32(50))
	f.Add(page, true, uint32(1))
	f.Add([]byte{0x02, 0, 0, 0xff, 0xff}, false, uint32(1<<32-1))
	f.Fuzz(func(t *testing.T, page []byte, first bool, limit uint32) {
		for _, child := range aheadChildren(page, first, limit) {
			if child < 2 || child > limit {
				t.Fatalf("child %d is outside 2..%d", child, limit)
			}
		}
	})
}
