package metadb

import (
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"modernc.org/sqlite/vfs"
)

// The check of a database file reads every page of it, one page at a time
// and in the order of its trees, so on a file the file cache does not hold
// it waits for the disk at each page. checkFile runs the same PRAGMA
// quick_check through a read-only file layer (aheadVFS) that hands SQLite
// the file's own bytes and reads ahead of it: each interior page SQLite
// reads names the pages it visits next, and those are read several at a
// time before SQLite asks for them. Where SQLite's own reads come back at
// once, the file cache holding that part of the file, nothing is read ahead.

const (
	// aheadWorkers is how many reads run ahead of the check at once.
	aheadWorkers = 32
	// aheadRunPages is the most pages one read ahead covers.
	aheadRunPages = 256
	// aheadBudget bounds the bytes of pages held ahead of the check.
	aheadBudget = 32 << 20
	// aheadSiblings is how many interior pages after the one SQLite reads
	// have their children read ahead too.
	aheadSiblings = 6
	// aheadLinks bounds the sibling links kept; past it they start over.
	aheadLinks = 1 << 17
	// aheadAfter is the most pages asked for after a page nothing had
	// asked for.
	aheadAfter = 1024
	// aheadProbe is how many of SQLite's own reads one judgement of the
	// file cache covers, and aheadQuick the mean time of a read the cache
	// answers: a window whose reads took longer in all starts the reading
	// ahead, as soon as they have.
	aheadProbe = 256
	aheadQuick = 4 * time.Microsecond
	// aheadSpan is how many pages are read ahead before SQLite's own reads
	// are judged again.
	aheadSpan = 1 << 15
)

// errAheadReadOnly is what the layer answers every write.
var errAheadReadOnly = errors.New("metadb: the check's file layer is read-only")

// checkSeam lets a test stand in for either check of checkFile.
var checkSeam = struct {
	ahead func(path string) error
	plain func(path string) error
}{aheadCheck, quickCheck}

// checkFile checks the database file at path before the server listens and
// answers as quickCheck does. alone says no other process has the file
// open: the check then runs through the layer (aheadCheck), which takes no
// lock another process would see, and only its passing verdict stands, any
// other answer being asked again of quickCheck, which is SQLite's own file
// layer.
func checkFile(path string, alone bool) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil
	}
	if alone {
		err := checkSeam.ahead(path)
		if err == nil {
			return nil
		}
		log.Printf("database: the check reading ahead: %v; checking again without it", err)
	}
	return checkSeam.plain(path)
}

var aheadRegistered struct {
	once sync.Once
	name string
	err  error
}

// aheadName registers the layer with SQLite once and answers its name.
func aheadName() (string, error) {
	r := &aheadRegistered
	r.once.Do(func() { r.name, _, r.err = vfs.Register(aheadVFS{}) })
	return r.name, r.err
}

// aheadOpen opens the database at path read-only through the layer, on one
// connection that holds it exclusively: the layer has no shared memory, so
// that is how SQLite reads a write-ahead log through it, the log's index
// kept in the connection's memory.
func aheadOpen(path string) (*sql.DB, error) {
	name, err := aheadName()
	if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", fileURI(abs)+"?mode=ro&vfs="+name+"&_pragma=locking_mode(EXCLUSIVE)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// aheadCheck is quickCheck through the layer.
func aheadCheck(path string) error {
	db, err := aheadOpen(path)
	if err != nil {
		return err
	}
	defer db.Close()
	return runQuickCheck(db)
}

// runQuickCheck runs PRAGMA quick_check on db and answers errCorrupt for a
// damaged file.
func runQuickCheck(db *sql.DB) error {
	var lines []string
	rows, err := db.Query(`PRAGMA quick_check`)
	if err == nil {
		lines, err = scanStrings(rows)
	}
	if err != nil {
		if isCorruptionError(err) {
			return fmt.Errorf("%w: %v", errCorrupt, err)
		}
		return fmt.Errorf("quick_check: %w", err)
	}
	if len(lines) != 1 || lines[0] != "ok" {
		return fmt.Errorf("%w: quick_check: %s", errCorrupt, strings.Join(lines, "; "))
	}
	return nil
}

// aheadVFS is the layer: files by their path, opened for reading only. The
// database file reads ahead (aheadFile); its write-ahead log is read as it
// is, and one that is not there as an empty one; nothing is created,
// written or removed.
type aheadVFS struct{}

func (aheadVFS) Open(name string, flags vfs.OpenFlag) (vfs.File, vfs.OpenFlag, error) {
	out := flags&^vfs.OpenReadWrite | vfs.OpenReadOnly
	f, err := os.Open(name)
	if errors.Is(err, fs.ErrNotExist) && flags&vfs.OpenWAL != 0 {
		// SQLite opens the log of a database whose header names one even
		// when no log file is there: it reads an empty one.
		return aheadEmpty{}, out, nil
	}
	if err != nil {
		return nil, 0, err
	}
	if flags&vfs.OpenMainDB == 0 {
		return aheadPlain{f}, out, nil
	}
	return newAheadFile(f), out, nil
}

func (aheadVFS) Delete(string, bool) error { return errAheadReadOnly }

func (aheadVFS) Access(name string, flags vfs.AccessFlag) (bool, error) {
	if _, err := os.Stat(name); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return flags != vfs.AccessReadWrite, nil
}

func (aheadVFS) FullPathname(name string) (string, error) { return filepath.Abs(name) }

// aheadPlain is a file of the layer read as it is.
type aheadPlain struct{ f *os.File }

func (p aheadPlain) ReadAt(b []byte, off int64) (int, error) { return p.f.ReadAt(b, off) }
func (aheadPlain) WriteAt([]byte, int64) (int, error)        { return 0, errAheadReadOnly }
func (p aheadPlain) Close() error                            { return p.f.Close() }
func (aheadPlain) Truncate(int64) error                      { return errAheadReadOnly }
func (aheadPlain) Sync(vfs.SyncFlag) error                   { return nil }
func (p aheadPlain) Size() (int64, error)                    { return fileSize(p.f) }

// aheadEmpty is a log that is not on the disk: no bytes, and none taken.
type aheadEmpty struct{}

func (aheadEmpty) ReadAt([]byte, int64) (int, error)  { return 0, io.EOF }
func (aheadEmpty) WriteAt([]byte, int64) (int, error) { return 0, errAheadReadOnly }
func (aheadEmpty) Close() error                       { return nil }
func (aheadEmpty) Truncate(int64) error               { return errAheadReadOnly }
func (aheadEmpty) Sync(vfs.SyncFlag) error            { return nil }
func (aheadEmpty) Size() (int64, error)               { return 0, nil }

func fileSize(f *os.File) (int64, error) {
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}

// aheadPage is one page asked for ahead of the check.
type aheadPage struct {
	// ready is its run's: closed when the read ended. data is then the
	// page, or nil when the read failed or was dropped.
	ready chan struct{}
	data  []byte
	// grown says the page's children were asked for.
	grown bool
}

// aheadRun is one read ahead: the consecutive pages from first.
type aheadRun struct {
	first uint32
	pages []*aheadPage
	ready chan struct{}
	// turn is the earliest place any of its pages has in the order their
	// parent names them.
	turn int
}

// aheadFile is the database file under a check. Every answer of ReadAt is
// the file's own bytes at that offset, from a read made ahead or from one
// made on the spot; what it holds ahead decides only when the disk is asked.
// It starts with SQLite reading on the spot and reads ahead for aheadSpan
// pages at a time, each time those reads prove slower than the file cache.
type aheadFile struct {
	f *os.File
	// src is where the bytes are read from and now the clock the reads are
	// timed by: f and the system's, but for a test.
	src io.ReaderAt
	now func() time.Time
	// pageSize is the file's page size, 0 for a file whose header does not
	// state one: such a file is read as it is.
	pageSize int
	// pages is how many whole pages the file holds.
	pages uint32

	mu   sync.Mutex
	held map[uint32]*aheadPage
	// fifo is held's pages in the order they were asked for.
	fifo []uint32
	// next is, for a page asked for ahead, the page its parent names after it.
	next map[uint32]uint32
	// left is how many more pages are read ahead before SQLite's own reads
	// are judged again; at 0 SQLite reads on the spot, and spent is the time
	// probed of those reads have taken in the window being judged.
	left   int
	spent  time.Duration
	probed int

	work chan aheadRun
	done sync.WaitGroup

	// direct and ahead count the page reads SQLite made that went to the
	// disk on the spot and that a read ahead had answered.
	direct, ahead atomic.Int64
}

func newAheadFile(f *os.File) *aheadFile { return aheadOver(f, f, aheadNow) }

// aheadNow is the clock of a check's file; the tests' seam.
var aheadNow = time.Now

// aheadOver is the layer's file over f, its bytes read from src and its
// reads timed by now.
func aheadOver(f *os.File, src io.ReaderAt, now func() time.Time) *aheadFile {
	a := &aheadFile{f: f, src: src, now: now, held: map[uint32]*aheadPage{}, next: map[uint32]uint32{}}
	var head [100]byte
	size, err := fileSize(f)
	if n, _ := src.ReadAt(head[:], 0); err != nil || n < len(head) || string(head[:16]) != "SQLite format 3\x00" {
		return a
	}
	ps := int(binary.BigEndian.Uint16(head[16:18]))
	if ps == 1 {
		ps = 65536
	}
	if ps < 512 || ps > 65536 || ps&(ps-1) != 0 {
		return a
	}
	a.pageSize, a.pages = ps, uint32(min(size/int64(ps), 1<<32-1))
	a.work = make(chan aheadRun, 4096)
	for range aheadWorkers {
		a.done.Add(1)
		go a.reader()
	}
	return a
}

// reader reads runs ahead until the file closes.
func (a *aheadFile) reader() {
	defer a.done.Done()
	for run := range a.work {
		buf := make([]byte, len(run.pages)*a.pageSize)
		n, _ := a.src.ReadAt(buf, int64(run.first-1)*int64(a.pageSize))
		for i, p := range run.pages {
			if end := (i + 1) * a.pageSize; end <= n {
				p.data = buf[i*a.pageSize : end : end]
			}
		}
		close(run.ready)
	}
}

func (a *aheadFile) ReadAt(b []byte, off int64) (int, error) {
	if a.pageSize == 0 || len(b) != a.pageSize || off%int64(a.pageSize) != 0 {
		return a.src.ReadAt(b, off)
	}
	page := uint32(off/int64(a.pageSize)) + 1
	a.mu.Lock()
	held := a.held[page]
	delete(a.held, page)
	sibling := a.next[page]
	delete(a.next, page)
	reading := a.left > 0
	if reading {
		if a.left--; a.left == 0 {
			a.spent, a.probed = 0, 0
		}
	}
	a.mu.Unlock()

	answered := false
	if held != nil {
		<-held.ready
		if held.data != nil {
			copy(b, held.data)
			answered = true
			a.ahead.Add(1)
		}
	}
	if !answered {
		start := a.now()
		if n, err := a.src.ReadAt(b, off); err != nil {
			return n, err
		}
		a.direct.Add(1)
		if !reading {
			reading = a.judge(a.now().Sub(start))
		}
	}
	var children []uint32
	if held == nil || !held.grown {
		children = aheadChildren(b, page == 1, a.pages)
	}
	if !reading {
		// Their order is kept: should the reading ahead start below this
		// page, the children SQLite has not reached are found from it.
		a.link(children)
		return len(b), nil
	}
	a.ask(children)
	if held == nil {
		// Nothing had asked for this page, so nothing has asked for the
		// pages its parent names after it either.
		a.ask(a.after(sibling))
	}
	for range aheadSiblings {
		if sibling == 0 {
			break
		}
		sibling = a.grow(sibling)
	}
	return len(b), nil
}

// judge takes the time one of SQLite's own reads took while nothing is
// read ahead and says whether the reading ahead starts: it does once a
// window's reads have taken longer than the file cache answers them.
func (a *aheadFile) judge(took time.Duration) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.spent += took
	a.probed++
	if a.spent > aheadProbe*aheadQuick {
		a.left = aheadSpan
		return true
	}
	if a.probed >= aheadProbe {
		a.spent, a.probed = 0, 0
	}
	return false
}

// grow asks for the children of page, a page read ahead that has arrived,
// and answers the page its parent names after it; 0 when page is not held,
// has not arrived or names no later page.
func (a *aheadFile) grow(page uint32) uint32 {
	a.mu.Lock()
	held, next := a.held[page], a.next[page]
	if held == nil || held.grown {
		a.mu.Unlock()
		return next
	}
	select {
	case <-held.ready:
	default:
		a.mu.Unlock()
		return 0
	}
	held.grown = true
	data := held.data
	a.mu.Unlock()
	if data != nil {
		a.ask(aheadChildren(data, page == 1, a.pages))
	}
	return next
}

// link keeps the order a parent names its children in.
func (a *aheadFile) link(pages []uint32) {
	if len(pages) < 2 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.linkLocked(pages)
}

func (a *aheadFile) linkLocked(pages []uint32) {
	if len(a.next) > aheadLinks {
		clear(a.next)
	}
	for i, p := range pages[:len(pages)-1] {
		a.next[p] = pages[i+1]
	}
}

// after answers the pages a parent names from first on, as far as the
// kept order goes and no further than aheadAfter pages.
func (a *aheadFile) after(first uint32) []uint32 {
	if first == 0 {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []uint32
	for p := first; p != 0 && len(out) < aheadAfter; p = a.next[p] {
		out = append(out, p)
	}
	return out
}

// ask reads pages, in the order a parent names them, ahead of the check.
func (a *aheadFile) ask(pages []uint32) {
	if len(pages) == 0 {
		return
	}
	a.mu.Lock()
	a.linkLocked(pages)
	var fresh []uint32
	// turn is where in the parent's order a fresh page stands.
	turn := map[uint32]int{}
	for _, p := range pages {
		if a.held[p] == nil {
			a.held[p] = &aheadPage{}
			a.fifo = append(a.fifo, p)
			turn[p] = len(fresh)
			fresh = append(fresh, p)
		}
	}
	// The oldest pages asked for make room; a page SQLite has taken is no
	// longer held and costs nothing here.
	for len(a.held)*a.pageSize > aheadBudget && len(a.fifo) > len(fresh) {
		delete(a.held, a.fifo[0])
		a.fifo = a.fifo[1:]
	}
	if len(a.fifo) > 4*len(a.held)+1024 {
		a.fifo = slices.DeleteFunc(a.fifo, func(p uint32) bool { return a.held[p] == nil })
	}
	slices.Sort(fresh)
	var runs []aheadRun
	for _, p := range fresh {
		held := a.held[p]
		if held == nil {
			continue
		}
		if n := len(runs); n > 0 && runs[n-1].first+uint32(len(runs[n-1].pages)) == p && len(runs[n-1].pages) < aheadRunPages {
			held.ready = runs[n-1].ready
			runs[n-1].pages = append(runs[n-1].pages, held)
			runs[n-1].turn = min(runs[n-1].turn, turn[p])
			continue
		}
		held.ready = make(chan struct{})
		runs = append(runs, aheadRun{first: p, pages: []*aheadPage{held}, ready: held.ready, turn: turn[p]})
	}
	a.mu.Unlock()
	// The run holding the page SQLite visits first is read first.
	slices.SortFunc(runs, func(x, y aheadRun) int { return x.turn - y.turn })
	for _, run := range runs {
		select {
		case a.work <- run:
		default:
			// The readers are behind: SQLite reads these pages itself.
			close(run.ready)
		}
	}
}

func (a *aheadFile) WriteAt([]byte, int64) (int, error) { return 0, errAheadReadOnly }
func (a *aheadFile) Truncate(int64) error               { return errAheadReadOnly }
func (a *aheadFile) Sync(vfs.SyncFlag) error            { return nil }
func (a *aheadFile) Size() (int64, error)               { return fileSize(a.f) }

func (a *aheadFile) Close() error {
	if a.work != nil {
		close(a.work)
		a.done.Wait()
	}
	return a.f.Close()
}

// aheadChildren answers the pages an interior b-tree page names as its
// children, in the order SQLite visits them, each within 2..limit; nil for
// any other page. first says the page is the file's first, whose b-tree
// header follows the 100-byte file header. A page of another kind whose
// bytes read as an interior page costs reads nobody uses and nothing else.
func aheadChildren(page []byte, first bool, limit uint32) []uint32 {
	head := page
	if first {
		if len(page) < 100 {
			return nil
		}
		head = page[100:]
	}
	if len(head) < 12 || head[0] != 0x05 && head[0] != 0x02 {
		return nil
	}
	cells := int(binary.BigEndian.Uint16(head[3:5]))
	pointers := head[12:]
	if len(pointers) < 2*cells {
		return nil
	}
	out := make([]uint32, 0, cells+1)
	add := func(child uint32) {
		if child >= 2 && child <= limit {
			out = append(out, child)
		}
	}
	for i := range cells {
		at := int(binary.BigEndian.Uint16(pointers[2*i:]))
		if at+4 <= len(page) {
			add(binary.BigEndian.Uint32(page[at:]))
		}
	}
	add(binary.BigEndian.Uint32(head[8:12]))
	return out
}

var _ io.ReaderAt = (*aheadFile)(nil)
