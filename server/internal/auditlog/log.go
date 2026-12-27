package auditlog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// The writer's bounds and rhythm.
const (
	SecurityQueue      = 4096    // entries of every group but access, waiting to be written
	SecurityQueueBytes = 4 << 20 // their bytes, as entryBytes counts them
	AccessQueue        = 8192    // access entries waiting to be written
	AccessQueueBytes   = 4 << 20 // their bytes, as entryBytes counts them
	// The queues keep their capacity (two buffers each, an Entry being 256
	// bytes) after a burst, also while the log is off: at most 6 MiB, and up
	// to 3 MiB more while a failed flush is held. The entries' text beside it
	// is what SecurityQueueBytes and AccessQueueBytes bound.

	SecurityFlush = time.Second     // how often the security queue is written
	AccessFlush   = 5 * time.Second // how often the access queue is written
	// The access queue's fill, in entries or in bytes, at which the writer
	// is woken to write it before the next AccessFlush.
	AccessWake      = AccessQueue / 2
	AccessWakeBytes = AccessQueueBytes / 2

	Heartbeat      = time.Minute     // how often a recording log stamps its heartbeat
	HeartbeatStale = 2 * time.Minute // a heartbeat older than this at start is a gap

	// MinFree is the free space under which the log pauses, on a volume of
	// any size. On a disk of 4 GiB or more with the default reserve, uploads
	// stop at 1 GiB free (sharefs), before the log pauses; on a smaller disk,
	// or with HYPERDROP_DISK_RESERVE set lower, the log can pause first.
	MinFree = 512 << 20

	FailingAfter = 10 * time.Minute // State names a pause or a failure once it has lasted this long
	PruneEvery   = time.Hour        // how often entries past their retention are deleted
	PruneBatch   = 10000            // the most entries one delete removes

	RetentionDefault = 365  // days an entry is kept
	RetentionMin     = 30   // the shortest retention
	RetentionMax     = 3650 // the longest retention

	// RetentionDelay is how long a lowered retention waits before it takes
	// effect: until then entries are kept by the retention it lowers.
	RetentionDelay = 7 * 24 * time.Hour
)

// What State answers once the log has not been recording for FailingAfter.
const (
	StatePaused  = "paused"  // the data volume is short of space
	StateFailing = "failing" // the file cannot be opened or written
)

// A Gap's Why.
const (
	WhyQueueFull    = "queue full"     // a queue was at its bound
	WhyLowDisk      = "low disk space" // the log was paused for the data volume's free space
	WhyNotRecording = "not recording"  // the server was stopped, or ran a release without the audit log
	WhyNotWritten   = "not written"    // the write that turns the log off, or the server's last before it stopped, failed, and its entries were discarded
)

// GapFileName is the file beside audit.db that holds, as a Gap's JSON, what
// Close could not write: the entries it discarded and their span. The next
// Start writes it as an audit-gap, however soon it comes, and removes it.
// A file with no audit.db beside it is removed when the log is on, and
// nothing is removed while the log is off.
const GapFileName = FileName + "-gap"

// The store's state rows the writer keeps.
const (
	keyRecording = "recording" // "on" or "off": the switch as this file last recorded it
	keyHeartbeat = "heartbeat" // unix nanoseconds of the last moment the log was known to be recording
	keyLostGap   = "lostgap"   // SHA-256 of the gap file's bytes last written as an audit-gap
)

// Options configures a Log.
type Options struct {
	Dir  string                                // the data directory, which holds audit.db
	Now  func() time.Time                      // nil: time.Now
	Free func() (free, total int64, err error) // the data volume's space; nil never pauses
	// Retention answers the days in effect at now, read at each prune; nil
	// or 0: RetentionDefault. An error starts no prune pass.
	Retention func(now time.Time) (int, error)
	Logf      func(format string, args ...any) // the server log; nil: none
}

// Log is the audit log's writer. Append puts an entry on one of two bounded
// queues in memory and returns; one goroutine owns the file, and writes the
// queues every SecurityFlush and AccessFlush, and the access queue as soon as
// it is half full. Entries lost to a full queue, a pause or a failed TurnOff
// are written as audit-gap entries, and a heartbeat row records when the log
// was last recording.
type Log struct {
	o      Options
	now    func() time.Time
	manual bool // the writer runs only when asked (tests)
	// wakeManual (tests) lets a manual writer answer the wake, with no tickers.
	wakeManual bool
	// wake asks the writer to write the access queue now. It holds at most
	// one pending request, and Append sends on it without waiting.
	wake  chan struct{}
	began sync.Once

	// switchMu serializes Start, TurnOn, TurnOff and Close.
	switchMu sync.Mutex

	// mu guards the gate and the queues, and is held only to read or
	// append to them, never across I/O.
	mu         sync.Mutex
	on         bool // the switch
	closed     bool
	paused     bool // disk pressure: Append counts the entry and drops it
	sec, acc   []Entry
	secBytes   int
	accBytes   int
	secHeld    int // entries the writer took from sec and has not written yet
	secHeldB   int // their bytes
	accHeld    int // the same for acc
	accHeldB   int // their bytes
	full       drops
	pauseDrops int
	gen        int64 // the current recording's number; each TurnOn and Start(true) starts a new one

	// gate is gen while the log is on and not closed, else 0. Append reads
	// it once and is queued only into the recording it read, so an Append
	// that reaches mu after an off and an on is not queued into the new one.
	gate   atomic.Int64
	waited atomic.Int64 // Appends that found mu held
	// beforeLock (tests) runs in Append between the gate check and mu.
	beforeLock func()

	// entries is the file's entry count as the writer knows it, and
	// counted whether it knows one: read from the file's count row when the
	// writer opens the file and again at the end of each prune pass, moved by
	// every write and prune batch. Stats reads them.
	entries atomic.Int64
	counted atomic.Bool

	// stMu guards the times State reads.
	stMu         sync.Mutex
	pausedSince  time.Time
	failingSince time.Time

	// recorded is set once a write has succeeded in this process.
	recorded atomic.Bool

	cmds   chan command
	exited chan struct{}

	// Owned by the writer goroutine.
	store     *Store
	rec       bool   // the log is on, as the writer sees it
	owedBy    string // the start's settle is still to be written, by this actor kind
	heldSec   []Entry
	heldAcc   []Entry
	gaps      []Gap
	owed      []Entry // a failed TurnOff's gap and audit-off, still to be written
	lastBeat  time.Time
	pausedW   bool
	pauseFrom time.Time
	lastPrune time.Time
	pruning   bool
	pruneCut  time.Time
	needCount bool // the file has no count row: the next cycle counts it
	// spareSec and spareAcc are emptied queue buffers, swapped in for the
	// queues at the next take, so a queue keeps its capacity across flushes
	// and Append does not grow a new one while holding mu. The writer swaps
	// them under mu.
	spareSec, spareAcc []Entry
	writeHook          func() error // tests: runs before every store write
	onPrune            func(int)    // tests: each prune batch's count
}

type command struct {
	fn    func() error
	reply chan error
	stop  bool
}

// drops counts entries dropped from a full queue, and when.
type drops struct {
	n        int
	from, to time.Time
}

func (d *drops) add(t time.Time) {
	if d.n == 0 || t.Before(d.from) {
		d.from = t
	}
	if d.n == 0 || t.After(d.to) {
		d.to = t
	}
	d.n++
}

var errClosed = errors.New("the audit log is closed")

// New makes a Log, off, and starts its writer. Start settles it with what the
// file says.
func New(o Options) *Log { return newLog(o, false) }

// NewIdle is New with the writer started by the first command sent to it
// (Start, TurnOn, TurnOff, FlushNow, Close), so a log that is never used
// holds no goroutine and no tickers.
func NewIdle(o Options) *Log { return build(o, false) }

func newLog(o Options, manual bool) *Log {
	l := build(o, manual)
	l.begin()
	return l
}

func build(o Options, manual bool) *Log {
	l := &Log{o: o, now: o.Now, manual: manual, cmds: make(chan command), wake: make(chan struct{}, 1), exited: make(chan struct{})}
	if l.now == nil {
		l.now = time.Now
	}
	return l
}

// begin starts the writer, once.
func (l *Log) begin() { l.began.Do(func() { go l.run() }) }

func (l *Log) logf(format string, args ...any) {
	if l.o.Logf != nil {
		l.o.Logf(format, args...)
	}
}

// Start settles the switch at boot, once, with what the last run left in the
// file. by (KindSystem or KindOperator) is the actor of an audit-on or
// audit-off the settle writes.
//
// On: the file is opened, created when absent. A file that last recorded
// off, or a new one, gets audit-on; one that last recorded on gets an
// audit-gap when its heartbeat is older than HeartbeatStale. An error opening
// or writing the file is answered, and the log is on all the same: entries
// queue within their bounds, the writer retries the file at each flush, and
// State answers failing once that has lasted FailingAfter.
//
// Off: no file is created. An existing file that last recorded on gets the
// gap its heartbeat owes and audit-off.
func (l *Log) Start(on bool, by string) error {
	l.switchMu.Lock()
	defer l.switchMu.Unlock()
	if !on {
		return l.do(func() error { return l.settleOff(by) })
	}
	err := l.do(func() error {
		l.rec, l.owedBy = true, by
		return l.ensureOpen(l.now())
	})
	if errors.Is(err, errClosed) {
		return err
	}
	l.openGate()
	return err
}

// TurnOn writes first, the audit-on entry, as the first entry of this
// recording, and only then accepts Appends. A log already on answers nil and
// writes nothing. The write runs on the writer, so TurnOn waits for a store
// that is stalled.
func (l *Log) TurnOn(first Entry) error {
	l.switchMu.Lock()
	defer l.switchMu.Unlock()
	if l.On() {
		return nil
	}
	if err := l.do(func() error { return l.turnOn(first) }); err != nil {
		return err
	}
	l.openGate()
	return nil
}

// openGate starts a new recording: Appends are accepted into it from now.
func (l *Log) openGate() {
	l.mu.Lock()
	l.on = true
	l.gen++
	if !l.closed {
		l.gate.Store(l.gen)
	}
	l.mu.Unlock()
}

// TurnOff closes the queues to new entries, has the writer write what they
// hold, then last, the audit-off entry, and the switch as off, in one
// transaction. An entry is written if and only if it was accepted before the
// queues closed. When that write fails the queued entries are discarded and
// the error answered; the log is off either way, and the writer keeps a gap
// counting them and last, to write when the file next takes a write, before
// the next audit-on, or at Close. A Close that cannot write them keeps the
// gap in the gap file (GapFileName), and the next Start(false) finds the
// file still recording on and writes that gap and audit-off by its own
// actor.
// The write runs on the writer, so TurnOff waits for a store that is
// stalled.
func (l *Log) TurnOff(last Entry) error {
	l.switchMu.Lock()
	defer l.switchMu.Unlock()
	l.mu.Lock()
	if !l.on {
		l.mu.Unlock()
		return nil
	}
	l.on = false
	l.gate.Store(0)
	l.mu.Unlock()
	return l.do(func() error { return l.turnOff(last) })
}

// Append queues e and returns; it never waits on the file. Nothing is
// queued while the log is off. A zero At is stamped now. An entry that finds
// its queue full, or the log paused, is dropped and counted for the next
// audit-gap.
func (l *Log) Append(e Entry) {
	gen := l.gate.Load()
	if gen == 0 {
		return
	}
	if e.At.IsZero() {
		e.At = l.now()
	}
	e.Agent = CleanAgent(e.Agent)
	if _, v, ok := detailKind(e.Detail); ok {
		e.Detail = v
	} else {
		e.Detail = nil
	}
	access := Access(e.Action)
	wake := false
	size := entryBytes(&e)
	if l.beforeLock != nil {
		l.beforeLock()
	}
	if !l.mu.TryLock() {
		l.waited.Add(1)
		l.mu.Lock()
	}
	switch {
	case !l.on || l.closed || gen != l.gen:
		// The log was off when this entry happened, or it belongs to a
		// recording that has ended: it is neither queued nor counted.
	case l.paused:
		l.pauseDrops++
	case access && (len(l.acc)+l.accHeld >= AccessQueue || l.accBytes+l.accHeldB+size > AccessQueueBytes):
		l.full.add(e.At)
	case access:
		l.acc = append(l.acc, e)
		l.accBytes += size
		wake = len(l.acc) >= AccessWake || l.accBytes >= AccessWakeBytes
	case len(l.sec)+l.secHeld >= SecurityQueue || l.secBytes+l.secHeldB+size > SecurityQueueBytes:
		l.full.add(e.At)
	default:
		l.sec = append(l.sec, e)
		l.secBytes += size
	}
	l.mu.Unlock()
	if wake {
		select {
		case l.wake <- struct{}{}:
		default: // a wake is already pending
		}
	}
}

// EntryCost is what e costs its queue, as Append counts it against
// AccessQueueBytes or SecurityQueueBytes.
func EntryCost(e *Entry) int { return entryBytes(e) }

// entryBytes is what e costs its queue: the struct and its text, a detail's
// included.
func entryBytes(e *Entry) int {
	n := int(unsafe.Sizeof(*e)) + len(e.ActorKind) + len(e.Actor) + len(e.Address) + len(e.Agent) +
		len(e.Visitor) + len(e.Via) + len(e.Action) + len(e.Result) + len(e.ShareID) + len(e.ShareName) +
		len(e.FilePath) + len(e.FileSlug) + len(e.Target)
	switch d := e.Detail.(type) {
	case nil:
	case Uploaded:
		n += 64 + len(d.Name)
	case Refused:
		n += 64 + len(d.Code) + len(d.Reason)
	case SignedIn:
		n += 64 + len(d.Method) + len(d.Device)
	case SettingChanged:
		n += 64 + len(d.Field) + len(d.Old) + len(d.New)
	case FieldChanged:
		n += 64 + len(d.Field) + len(d.Old) + len(d.New)
	case GrantChanged:
		n += 64 + len(d.Kind) + len(d.Level)
	case ShareMade:
		n += 64 + len(d.Kind)
	case MemberChange:
		n += 64 + len(d.By)
	case GroupSynced:
		n += 64
		for _, name := range d.Names {
			n += 16 + len(name)
		}
	case VisitsCounted:
		n += 128 + len(d.Address)
		for a := range d.Actions {
			n += 48 + len(a)
		}
		for id := range d.Shares {
			n += 48 + len(id)
		}
	case Exported:
		n += 128 + len(d.Format) + len(d.Share) + len(d.Action) + len(d.Kind)
		for _, name := range d.Filters {
			n += 16 + len(name)
		}
	default:
		n += 64
	}
	return n
}

// Now is the log's clock: the time Append stamps on an entry.
func (l *Log) Now() time.Time { return l.now() }

// On reports whether the log is on.
func (l *Log) On() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.on
}

// State answers "" while the log records, or is off; StatePaused or
// StateFailing once the log has been paused, or unable to write its file,
// for FailingAfter.
func (l *Log) State() string {
	if !l.On() {
		return ""
	}
	now := l.now()
	l.stMu.Lock()
	defer l.stMu.Unlock()
	switch {
	case !l.failingSince.IsZero() && now.Sub(l.failingSince) >= FailingAfter:
		return StateFailing
	case !l.pausedSince.IsZero() && now.Sub(l.pausedSince) >= FailingAfter:
		return StatePaused
	}
	return ""
}

// Settled answers whether the log's silence can be believed: true while the
// log is off, and once a write has succeeded since this process started. A
// log that is on and has written nothing yet may be in the same trouble it
// was in before a restart, which State, with its times held in memory, cannot
// know.
func (l *Log) Settled() bool {
	return !l.On() || l.recorded.Load()
}

// Stats answers the file's entry count, its bytes on disk (the file and its
// -wal) and whether it exists, without opening it: the count is the one the
// writer keeps, and the bytes and existence are read from the directory.
// The count is 0 until the writer has opened the file, which it does at
// Start, at the first turn on, and within its first cycle for a file that
// exists while the log is off; for a file without its count row it is 0
// until the writer's next cycle has counted it. An entry another process
// wrote into the file is counted from the end of the next prune pass.
func (l *Log) Stats() (entries, bytes int64, exists bool) {
	path := filepath.Join(l.o.Dir, FileName)
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, 0, false
	}
	if err == nil {
		bytes = fi.Size()
		if wal, err := os.Stat(path + "-wal"); err == nil {
			bytes += wal.Size()
		}
	}
	if l.counted.Load() {
		entries = l.entries.Load()
	}
	return entries, bytes, true
}

// adopt makes s the writer's store and reads its count row.
func (l *Log) adopt(s *Store) {
	l.store = s
	l.recount()
}

// recount reads the store's count row, one row whatever the file's size; a
// file without it is counted at the writer's next cycle (countOwed), and a
// count that cannot be read is unknown until the next read.
func (l *Log) recount() {
	n, known, err := l.store.Count()
	if err != nil || !known {
		l.counted.Store(false)
		l.needCount = err == nil
		return
	}
	l.entries.Store(n)
	l.counted.Store(true)
}

// countOwed counts a file that has no count row and stores the row. It runs
// on the writer, after the cycle's writes, so a boot never waits on it. A
// log that is off writes nothing, so the count waits for the log to be on.
func (l *Log) countOwed() {
	if !l.needCount || l.store == nil || !l.rec {
		return
	}
	n, err := l.store.CountAll()
	if err != nil {
		l.logf("audit log: counting %s: %v", FileName, err)
		return
	}
	l.needCount = false
	l.entries.Store(n)
	l.counted.Store(true)
}

// settleOwed brings the file's later indexes and its order record up to
// date (Store.Settle) when the store says either is owed. It runs on the
// writer, after the cycle's writes, so a boot never waits on it, and waits
// for the log to be on, as the count does.
func (l *Log) settleOwed() {
	if l.store == nil || !l.rec || !l.store.SettleOwed() {
		return
	}
	if err := l.store.Settle(); err != nil {
		l.logf("audit log: settling %s: %v", FileName, err)
	}
}

// Reader opens the file for reading, on or off, through OpenExisting; it
// answers (nil, nil) when there is none, and creates nothing. The caller
// closes it.
func (l *Log) Reader() (*Store, error) {
	s, err := OpenExisting(l.o.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return s, err
}

// Close writes both queues, stamps the heartbeat while the log is on, closes
// the file and stops the writer. Appends after it are dropped. The final
// write is tried once; when it fails, or the file does not open, its entries
// are lost with a line in the server log, and their count and span are kept
// in the gap file (GapFileName), which the next Start writes as an audit-gap
// however soon it comes. Close waits for a store that is stalled.
func (l *Log) Close() {
	l.switchMu.Lock()
	defer l.switchMu.Unlock()
	l.mu.Lock()
	l.closed = true
	l.gate.Store(0)
	l.mu.Unlock()
	_ = l.send(command{fn: l.closeW, reply: make(chan error, 1), stop: true}) // closed already: nothing left to do
}

// FlushNow runs one writer cycle, access queue included, and waits for it:
// what is queued is in the file when it returns. Tests use it in place of
// waiting for the flush tickers, and a caller handing the log more than its
// queue holds at once waits on it between batches.
func (l *Log) FlushNow() {
	_ = l.do(func() error { l.cycle(true, true); return nil }) // closed: nothing to flush
}

// SetWriteHook makes hook run before every store write, on the writer
// itself; an error from it fails the write. It is for tests outside this
// package that stall or fail the file.
func (l *Log) SetWriteHook(hook func() error) {
	_ = l.do(func() error { l.writeHook = hook; return nil })
}

func (l *Log) do(fn func() error) error {
	return l.send(command{fn: fn, reply: make(chan error, 1)})
}

func (l *Log) send(c command) error {
	l.begin()
	select {
	case l.cmds <- c:
	case <-l.exited:
		return errClosed
	}
	return <-c.reply
}

// run is the writer goroutine: the only code that touches the store.
func (l *Log) run() {
	defer close(l.exited)
	var secC, accC <-chan time.Time
	var wakeC <-chan struct{}
	if !l.manual || l.wakeManual {
		wakeC = l.wake
	}
	if !l.manual {
		st := time.NewTicker(SecurityFlush)
		defer st.Stop()
		at := time.NewTicker(AccessFlush)
		defer at.Stop()
		secC, accC = st.C, at.C
	}
	for {
		select {
		case c := <-l.cmds:
			c.reply <- c.fn()
			if c.stop {
				return
			}
		case <-secC:
			l.cycle(false, true)
		case <-accC:
			l.cycle(true, true)
		case <-wakeC:
			l.cycle(true, false)
		}
	}
}

// cycle is one writer pass: the file, the disk, the queues (access too when
// acc), the heartbeat and, when pruning, the prune. A wake from a filling
// access queue does not prune.
func (l *Log) cycle(acc, pruning bool) {
	now := l.now()
	if l.rec {
		if l.ensureOpen(now) == nil {
			l.checkDisk(now)
			l.flush(now, acc)
			l.beat(now)
		}
	} else {
		l.writeOwed()
	}
	if pruning {
		l.prune(now)
	}
	l.countOwed()
	l.settleOwed()
}

// write runs the test hook, then appends batch and stores state in one
// transaction.
func (l *Log) write(batch []Entry, state map[string]string) error {
	if l.store == nil {
		return errors.New("the audit log has no file")
	}
	if l.writeHook != nil {
		if err := l.writeHook(); err != nil {
			return err
		}
	}
	if err := l.store.appendState(batch, state); err != nil {
		return err
	}
	l.entries.Add(int64(len(batch)))
	return nil
}

func beatValue(t time.Time) string { return strconv.FormatInt(nanos(t), 10) }

// staleGap answers the audit-gap the file's heartbeat owes at now, if it is
// older than HeartbeatStale.
func (l *Log) staleGap(now time.Time) []Entry {
	v, err := l.store.State(keyHeartbeat)
	if err != nil || v == "" {
		return nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return nil
	}
	hb := time.Unix(0, n).UTC()
	if now.Sub(hb) <= HeartbeatStale {
		return nil
	}
	return []Entry{gapEntry(now, Gap{From: hb, To: now, Why: WhyNotRecording})}
}

func gapEntry(now time.Time, g Gap) Entry {
	return Entry{At: now, ActorKind: KindSystem, Action: ActAuditGap, Detail: g}
}

// ensureOpen opens the file when the log is on and has none, and writes the
// start's settle when it is owed. A gap file with no audit.db beside it is
// removed first; the writer of an off log never reaches it, so it removes
// nothing.
func (l *Log) ensureOpen(now time.Time) error {
	if l.store == nil {
		if _, err := os.Stat(filepath.Join(l.o.Dir, FileName)); errors.Is(err, fs.ErrNotExist) {
			l.forgetLost()
		}
		s, err := Open(l.o.Dir)
		if err != nil {
			l.fail(now, err)
			return err
		}
		l.adopt(s)
	}
	if l.owedBy == "" {
		return nil
	}
	rec, err := l.store.State(keyRecording)
	if err != nil {
		l.fail(now, err)
		return err
	}
	var batch []Entry
	if rec == "on" {
		batch = l.staleGap(now)
	} else {
		batch = []Entry{{At: now, ActorKind: l.owedBy, Action: ActAuditOn}}
	}
	state := map[string]string{keyRecording: "on", keyHeartbeat: beatValue(now)}
	lost, hasLost := l.lostGap(now, state)
	if hasLost {
		batch = append(batch, lost)
	}
	if err := l.write(batch, state); err != nil {
		l.fail(now, err)
		return err
	}
	if hasLost {
		l.forgetLost()
	}
	l.owedBy = ""
	l.lastBeat = now
	l.wroteOK(now)
	return nil
}

// settleOff writes, into a file that last recorded on, the gap its heartbeat
// owes and audit-off by by. It creates no file.
func (l *Log) settleOff(by string) error {
	now := l.now()
	if l.store == nil {
		s, err := OpenExisting(l.o.Dir)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		l.adopt(s)
	}
	rec, err := l.store.State(keyRecording)
	if err != nil || rec != "on" {
		return err
	}
	batch := l.staleGap(now)
	state := map[string]string{keyRecording: "off"}
	lost, hasLost := l.lostGap(now, state)
	if hasLost {
		batch = append(batch, lost)
	}
	batch = append(batch, Entry{At: now, ActorKind: by, Action: ActAuditOff})
	if err := l.write(batch, state); err != nil {
		return err
	}
	if hasLost {
		l.forgetLost()
	}
	return nil
}

// lostGap answers the audit-gap the gap file beside audit.db holds, if
// there is one. A file that cannot be read as a gap is a gap from the
// file's heartbeat (or now) to now, with no count and no digest, so it is
// written every time it is found. The digest of a file read as a gap goes
// into state, so a file whose removal failed after its gap was written is
// removed again and never written twice.
func (l *Log) lostGap(now time.Time, state map[string]string) (Entry, bool) {
	b, err := os.ReadFile(filepath.Join(l.o.Dir, GapFileName))
	if errors.Is(err, fs.ErrNotExist) {
		return Entry{}, false
	}
	var g Gap
	parsed := err == nil && json.Unmarshal(b, &g) == nil && !g.From.IsZero() && !g.To.Before(g.From)
	if parsed {
		sum := sha256.Sum256(b)
		digest := hex.EncodeToString(sum[:])
		if done, serr := l.store.State(keyLostGap); serr == nil && done == digest {
			l.forgetLost()
			return Entry{}, false
		}
		state[keyLostGap] = digest
	} else {
		g = Gap{From: now, To: now}
		if v, err := l.store.State(keyHeartbeat); err == nil {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && time.Unix(0, n).Before(now) {
				g.From = time.Unix(0, n).UTC()
			}
		}
	}
	g.Why = WhyNotWritten
	return gapEntry(now, g), true
}

// forgetLost removes the gap file once its gap is written.
func (l *Log) forgetLost() {
	if err := os.Remove(filepath.Join(l.o.Dir, GapFileName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		l.logf("audit log: removing %s: %v", GapFileName, err)
	}
}

// keepLost records g, what Close could not write, in the gap file, folded
// into the gap the file already holds, owner-only (0600). It is written to
// a temporary file and renamed, so the file is whole or absent.
func (l *Log) keepLost(g Gap) {
	path := filepath.Join(l.o.Dir, GapFileName)
	if b, err := os.ReadFile(path); err == nil {
		var old Gap
		if json.Unmarshal(b, &old) == nil && !old.From.IsZero() {
			g.Dropped += old.Dropped
			if old.From.Before(g.From) {
				g.From = old.From
			}
			if old.To.After(g.To) {
				g.To = old.To
			}
		}
	}
	g.Why = WhyNotWritten
	b, err := json.Marshal(g)
	if err == nil {
		err = writeFileAtomic(path, b)
	}
	if err != nil {
		l.logf("audit log: %d entries not written at shutdown, and %s not kept: %v", g.Dropped, GapFileName, err)
	}
}

// writeFileAtomic writes b to path through a temporary file in its
// directory, owner-only, renamed over path once written and synced.
func writeFileAtomic(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp) // the write's own error is the one to answer
	}
	return err
}

func (l *Log) turnOn(first Entry) error {
	now := l.now()
	if first.At.IsZero() {
		first.At = now
	}
	if l.store == nil {
		s, err := Open(l.o.Dir)
		if err != nil {
			return err
		}
		l.adopt(s)
	}
	batch := append(append([]Entry(nil), l.owed...), first)
	if err := l.write(batch, map[string]string{keyRecording: "on", keyHeartbeat: beatValue(now)}); err != nil {
		return err
	}
	l.owed = nil
	l.rec, l.owedBy = true, ""
	l.lastBeat = now
	l.clearTrouble()
	return nil
}

func (l *Log) turnOff(last Entry) error {
	now := l.now()
	if last.At.IsZero() {
		last.At = now
	}
	err := l.ensureOpen(now)
	l.rec, l.owedBy = false, ""
	l.endPause(now)
	l.take(true)
	batch := l.gapEntries(now)
	batch = append(batch, l.heldSec...)
	batch = append(batch, l.heldAcc...)
	if err == nil {
		err = l.write(append(batch, last), map[string]string{keyRecording: "off"})
	}
	if err != nil {
		l.owed = []Entry{last}
		if g, ok := l.discarded(now); ok {
			l.owed = []Entry{gapEntry(now, g), last}
		}
		l.logf("audit log: turning off, entries not written: %v", err)
	}
	l.heldSec, l.heldAcc, l.gaps = nil, nil, nil
	l.mu.Lock()
	l.secHeld, l.secHeldB, l.accHeld, l.accHeldB = 0, 0, 0, 0
	l.mu.Unlock()
	l.clearTrouble()
	return err
}

// discarded answers the gap that records what the writer holds, entries and
// owed gaps together, as lost: the count, and from the earliest to now.
func (l *Log) discarded(now time.Time) (Gap, bool) {
	g := Gap{From: now, To: now, Why: WhyNotWritten}
	for _, p := range l.gaps {
		g.Dropped += p.Dropped
		if p.From.Before(g.From) {
			g.From = p.From
		}
		if p.To.After(g.To) {
			g.To = p.To
		}
	}
	for _, es := range [][]Entry{l.heldSec, l.heldAcc} {
		g.Dropped += len(es)
		for _, e := range es {
			if e.At.Before(g.From) {
				g.From = e.At
			}
			if e.At.After(g.To) {
				g.To = e.At
			}
		}
	}
	return g, g.Dropped > 0 || len(l.gaps) > 0
}

// writeOwed writes a failed TurnOff's gap and audit-off into the existing
// file, once it takes a write.
func (l *Log) writeOwed() {
	if len(l.owed) == 0 {
		return
	}
	if l.store == nil {
		s, err := OpenExisting(l.o.Dir)
		if err != nil {
			return
		}
		l.adopt(s)
	}
	if l.write(l.owed, map[string]string{keyRecording: "off"}) == nil {
		l.owed = nil
	}
}

// closeW is Close on the writer. A final write that fails, or a file that
// does not open, leaves what it could not write in the gap file (keepLost),
// for the next start to write as a gap.
func (l *Log) closeW() error {
	now := l.now()
	if l.rec {
		err := l.ensureOpen(now)
		l.endPause(now)
		l.take(true)
		if err == nil {
			batch := l.gapEntries(now)
			batch = append(batch, l.heldSec...)
			batch = append(batch, l.heldAcc...)
			err = l.write(batch, map[string]string{keyHeartbeat: beatValue(now)})
		}
		if err != nil {
			l.logf("audit log: %d entries not written at shutdown: %v", len(l.heldSec)+len(l.heldAcc), err)
			if g, ok := l.discarded(now); ok {
				l.keepLost(g)
			}
		}
	} else {
		l.writeOwed()
		for _, e := range l.owed {
			if g, ok := e.Detail.(Gap); ok {
				l.keepLost(g)
			}
		}
	}
	if l.store != nil {
		if err := l.store.Close(); err != nil {
			l.logf("audit log: closing: %v", err)
		}
		l.store = nil
	}
	return nil
}

// take moves the queues (the access queue only when acc) to the writer's
// held batches, and the drop count to a gap. The held entries still count
// against Append's bounds until they are written.
func (l *Log) take(acc bool) {
	l.mu.Lock()
	sec := l.sec
	l.sec, l.spareSec = l.spareSec, nil
	l.secHeld += len(sec)
	l.secHeldB += l.secBytes
	l.secBytes = 0
	var a []Entry
	if acc {
		a = l.acc
		l.acc, l.spareAcc = l.spareAcc, nil
		l.accHeld += len(a)
		l.accHeldB += l.accBytes
		l.accBytes = 0
	}
	full := l.full
	l.full = drops{}
	l.mu.Unlock()
	l.heldSec = append(l.heldSec, sec...)
	clear(sec)
	l.spareSec = sec[:0]
	if acc {
		l.heldAcc = append(l.heldAcc, a...)
		clear(a)
		l.spareAcc = a[:0]
	}
	if full.n > 0 {
		l.addGap(Gap{Dropped: full.n, From: full.from, To: full.to, Why: WhyQueueFull})
	}
}

// addGap adds g to the gaps owed, folding drops from a full queue into the
// one already owed.
func (l *Log) addGap(g Gap) {
	if g.Why == WhyQueueFull {
		for i := range l.gaps {
			p := &l.gaps[i]
			if p.Why != WhyQueueFull {
				continue
			}
			p.Dropped += g.Dropped
			if g.From.Before(p.From) {
				p.From = g.From
			}
			if g.To.After(p.To) {
				p.To = g.To
			}
			return
		}
	}
	l.gaps = append(l.gaps, g)
}

func (l *Log) gapEntries(now time.Time) []Entry {
	out := make([]Entry, 0, len(l.gaps))
	for _, g := range l.gaps {
		out = append(out, gapEntry(now, g))
	}
	return out
}

// flush writes the owed gaps and the held security entries, and the held
// access entries when acc, in one transaction. A failed write keeps them for
// the next flush.
func (l *Log) flush(now time.Time, acc bool) {
	l.take(acc)
	batch := l.gapEntries(now)
	batch = append(batch, l.heldSec...)
	if acc {
		batch = append(batch, l.heldAcc...)
	}
	if len(batch) == 0 {
		return
	}
	if err := l.write(batch, nil); err != nil {
		l.fail(now, err)
		return
	}
	l.gaps, l.heldSec = nil, nil
	l.mu.Lock()
	l.secHeld, l.secHeldB = 0, 0
	if acc {
		l.heldAcc = nil
		l.accHeld, l.accHeldB = 0, 0
	}
	l.mu.Unlock()
	l.wroteOK(now)
}

// beat stamps the heartbeat once a Heartbeat has passed, or at once when the
// clock has stepped back past the last stamp. A paused log stamps none.
func (l *Log) beat(now time.Time) {
	if l.pausedW || (now.Sub(l.lastBeat) < Heartbeat && !now.Before(l.lastBeat)) {
		return
	}
	if err := l.write(nil, map[string]string{keyHeartbeat: beatValue(now)}); err != nil {
		l.fail(now, err)
		return
	}
	l.lastBeat = now
	l.wroteOK(now)
}

func (l *Log) checkDisk(now time.Time) {
	if l.o.Free == nil {
		return
	}
	free, total, err := l.o.Free()
	if err != nil {
		return
	}
	under := free < MinFree
	switch {
	case under && !l.pausedW:
		l.pausedW, l.pauseFrom = true, now
		l.mu.Lock()
		l.paused = true
		l.mu.Unlock()
		l.stMu.Lock()
		l.pausedSince = now
		l.stMu.Unlock()
		l.logf("audit log: paused, %d MiB free of %d MiB", free>>20, total>>20)
	case !under && l.pausedW:
		l.endPause(now)
		l.logf("audit log: recording again, %d MiB free", free>>20)
	}
}

// endPause ends a pause, owing a gap from its start to now with the entries
// it dropped.
func (l *Log) endPause(now time.Time) {
	if !l.pausedW {
		return
	}
	l.mu.Lock()
	l.paused = false
	n := l.pauseDrops
	l.pauseDrops = 0
	l.mu.Unlock()
	to := now
	if to.Before(l.pauseFrom) {
		to = l.pauseFrom
	}
	l.addGap(Gap{Dropped: n, From: l.pauseFrom, To: to, Why: WhyLowDisk})
	l.pausedW = false
	l.stMu.Lock()
	l.pausedSince = time.Time{}
	l.stMu.Unlock()
}

// fail notes a write that failed: the failure's start, for State.
func (l *Log) fail(now time.Time, err error) {
	l.stMu.Lock()
	first := l.failingSince.IsZero()
	if first {
		l.failingSince = now
	}
	l.stMu.Unlock()
	if first {
		l.logf("audit log: cannot write %s: %v", FileName, err)
	}
}

// wroteOK ends a failure once a write succeeded and nothing is left held.
func (l *Log) wroteOK(now time.Time) {
	if len(l.heldSec) > 0 || len(l.heldAcc) > 0 || len(l.gaps) > 0 {
		return
	}
	l.recorded.Store(true)
	l.stMu.Lock()
	was := !l.failingSince.IsZero()
	l.failingSince = time.Time{}
	l.stMu.Unlock()
	if was {
		l.logf("audit log: writing %s again", FileName)
	}
}

func (l *Log) clearTrouble() {
	l.pausedW = false
	l.mu.Lock()
	l.paused = false
	l.pauseDrops = 0
	l.mu.Unlock()
	l.stMu.Lock()
	l.failingSince, l.pausedSince = time.Time{}, time.Time{}
	l.stMu.Unlock()
}

// retentionDays answers the retention in effect at now, or the error of a
// retention that cannot be read.
func (l *Log) retentionDays(now time.Time) (int, error) {
	d := 0
	if l.o.Retention != nil {
		var err error
		if d, err = l.o.Retention(now); err != nil {
			return 0, err
		}
	}
	if d == 0 {
		return RetentionDefault, nil
	}
	return min(max(d, RetentionMin), RetentionMax), nil
}

// prune deletes one PruneBatch of the entries past their retention per
// cycle, starting a pass every PruneEvery, and checkpoints the WAL when a
// pass ends. With the log off it prunes a file that exists and creates none.
// A retention that cannot be read starts no pass until the next PruneEvery.
func (l *Log) prune(now time.Time) {
	if !l.pruning {
		if !l.lastPrune.IsZero() && now.Sub(l.lastPrune) < PruneEvery && !now.Before(l.lastPrune) {
			return
		}
		if l.store == nil {
			if l.rec {
				return // waiting for the file to open
			}
			s, err := OpenExisting(l.o.Dir)
			if err != nil {
				l.lastPrune = now
				if !errors.Is(err, fs.ErrNotExist) {
					l.logf("audit log: prune: %v", err)
				}
				return
			}
			l.adopt(s)
		}
		l.lastPrune = now
		days, err := l.retentionDays(now)
		if err != nil {
			l.logf("audit log: prune: reading the retention: %v", err)
			return
		}
		l.pruneCut = now.Add(-time.Duration(days) * 24 * time.Hour)
		l.pruning = true
	}
	n, err := l.store.Prune(l.pruneCut, PruneBatch)
	if err != nil {
		l.logf("audit log: prune: %v", err)
		l.pruning = false
		return
	}
	l.entries.Add(-int64(n))
	if l.onPrune != nil {
		l.onPrune(n)
	}
	if n < PruneBatch {
		l.pruning = false
		l.recount()
		if err := l.store.checkpoint(); err != nil {
			l.logf("audit log: checkpoint: %v", err)
		}
	}
}
