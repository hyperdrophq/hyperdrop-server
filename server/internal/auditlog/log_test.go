package auditlog

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var t0 = time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func (c *fakeClock) set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

// harness is a Log on a fake clock and a fake volume, whose writer runs only
// when the test calls FlushNow, and whose every store write can be made to
// fail (fail) or to do something first (hook).
type harness struct {
	l           *Log
	dir         string
	clock       *fakeClock
	free, total atomic.Int64
	days        atomic.Int64
	unreadable  atomic.Bool // the retention read fails
	fail        atomic.Bool
	hook        atomic.Pointer[func() error]
	pruned      []int // each prune batch's count, written on the writer goroutine
}

func newHarness(t *testing.T, dir string, at time.Time) *harness {
	t.Helper()
	h := &harness{dir: dir, clock: &fakeClock{t: at}}
	h.total.Store(100 << 30)
	h.free.Store(50 << 30)
	h.l = newLog(Options{
		Dir:  dir,
		Now:  h.clock.now,
		Free: func() (int64, int64, error) { return h.free.Load(), h.total.Load(), nil },
		Retention: func(time.Time) (int, error) {
			if h.unreadable.Load() {
				return 0, errors.New("the settings cannot be read")
			}
			return int(h.days.Load()), nil
		},
		Logf: t.Logf,
	}, true)
	h.l.writeHook = func() error {
		if f := h.hook.Load(); f != nil {
			if err := (*f)(); err != nil {
				return err
			}
		}
		if h.fail.Load() {
			return errors.New("the disk refuses the write")
		}
		return nil
	}
	h.l.onPrune = func(n int) { h.pruned = append(h.pruned, n) }
	t.Cleanup(h.l.Close)
	return h
}

func sec(i int) Entry {
	return Entry{ActorKind: KindUser, Actor: "alice", Address: "192.0.2.1", Action: ActSignIn, Target: strconv.Itoa(i)}
}

func acc(i int) Entry {
	return Entry{ActorKind: KindVisitor, Address: "198.51.100.7", Via: ViaLink, Action: ActFileViewed, ShareID: "s1", Target: strconv.Itoa(i)}
}

func auditOn() Entry  { return Entry{ActorKind: KindUser, Actor: "admin", Action: ActAuditOn} }
func auditOff() Entry { return Entry{ActorKind: KindUser, Actor: "admin", Action: ActAuditOff} }

// readAll answers every entry in dir's audit.db, oldest first.
func readAll(t *testing.T, dir string) []Entry {
	t.Helper()
	s, err := OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var all []Entry
	before := int64(0)
	for {
		page, next, err := s.Query(Filter{Before: before})
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, page...)
		if next == 0 {
			break
		}
		before = next
	}
	slices.Reverse(all)
	return all
}

func readState(t *testing.T, dir, key string) string {
	t.Helper()
	s, err := OpenExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	v, err := s.State(key)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func actions(es []Entry) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.Action
	}
	return out
}

func targets(es []Entry) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.Target
	}
	return out
}

func gapOf(t *testing.T, e Entry) Gap {
	t.Helper()
	if e.Action != ActAuditGap || e.ActorKind != KindSystem {
		t.Fatalf("not a gap: %+v", e)
	}
	g, ok := e.Detail.(Gap)
	if !ok {
		t.Fatalf("a gap without its detail: %#v", e.Detail)
	}
	return g
}

func mustDo(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func queued(l *Log) (sec, acc int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.sec), len(l.acc)
}

func TestOffStoresNothing(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir, t0)
	mustDo(t, h.l.Start(false, KindOperator))
	for i := range 1000 {
		if i%2 == 0 {
			h.l.Append(sec(i))
		} else {
			h.l.Append(acc(i))
		}
	}
	if s, a := queued(h.l); s+a != 0 {
		t.Fatalf("an off log queued %d entries", s+a)
	}
	h.l.FlushNow()
	h.l.Close()
	empty := func() {
		t.Helper()
		names, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(names) != 0 {
			t.Fatalf("an off log left %v", names)
		}
	}
	empty()
	r, err := h.l.Reader()
	if r != nil || err != nil {
		t.Fatalf("Reader with no file answered %v, %v", r, err)
	}
	empty()
	if h.l.On() || h.l.State() != "" {
		t.Fatalf("an off log says on %v, state %q", h.l.On(), h.l.State())
	}
}

func TestTurnOnWritesAuditOnFirst(t *testing.T) {
	t.Run("a new file", func(t *testing.T) {
		dir := t.TempDir()
		h := newHarness(t, dir, t0)
		mustDo(t, h.l.Start(false, KindOperator))
		h.l.Append(sec(0))
		mustDo(t, h.l.TurnOn(auditOn()))
		if !h.l.On() {
			t.Fatal("TurnOn left the log off")
		}
		h.l.Append(sec(1))
		h.l.Append(acc(2))
		h.l.Close()
		es := readAll(t, dir)
		if !slices.Equal(actions(es), []string{ActAuditOn, ActSignIn, ActFileViewed}) || !slices.Equal(targets(es)[1:], []string{"1", "2"}) {
			t.Fatalf("wrote %v %v", actions(es), targets(es))
		}
		if es[0].Seq != 1 || es[0].Actor != "admin" || !es[0].At.Equal(t0) {
			t.Fatalf("audit-on is %+v", es[0])
		}
	})
	t.Run("a file with old entries", func(t *testing.T) {
		dir := t.TempDir()
		s, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		mustDo(t, s.Append([]Entry{sec(100), sec(101), sec(102)}))
		mustDo(t, s.Close())
		h := newHarness(t, dir, t0)
		mustDo(t, h.l.Start(false, KindOperator))
		h.l.Append(sec(0))
		mustDo(t, h.l.TurnOn(auditOn()))
		h.l.Append(sec(1))
		h.l.Close()
		es := readAll(t, dir)
		if !slices.Equal(targets(es), []string{"100", "101", "102", "", "1"}) || es[3].Action != ActAuditOn || es[3].Seq != es[2].Seq+1 {
			t.Fatalf("wrote %v %v", actions(es), targets(es))
		}
	})
}

func TestTurnOffHasAnExactEdge(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir, t0)
	mustDo(t, h.l.Start(true, KindOperator))
	var want []string
	for i := range 10 {
		h.l.Append(sec(i))
		h.l.Append(acc(100 + i))
		want = append(want, strconv.Itoa(i), strconv.Itoa(100+i))
	}
	mustDo(t, h.l.TurnOff(auditOff()))
	if h.l.On() {
		t.Fatal("TurnOff left the log on")
	}
	es := readAll(t, dir)
	if es[len(es)-1].Action != ActAuditOff {
		t.Fatalf("the last entry is %s", es[len(es)-1].Action)
	}
	got := targets(es[1 : len(es)-1])
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("before audit-off: %v, want %v", got, want)
	}

	// Appends racing TurnOff, and one made while the writer is inside the
	// final write: none is kept after the edge, in the file or in memory.
	mustDo(t, h.l.TurnOn(auditOn()))
	inside := sec(-2)
	inside.Actor = "inside"
	var once sync.Once
	appendInside := func() error {
		once.Do(func() { h.l.Append(inside) })
		return nil
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			<-start
			for i := range 250 {
				e := acc(g*1000 + i)
				if i%3 == 0 {
					e = sec(g*1000 + i)
				}
				e.Actor = "racer"
				h.l.Append(e)
			}
		})
	}
	close(start)
	h.hook.Store(&appendInside)
	mustDo(t, h.l.TurnOff(auditOff()))
	h.hook.Store(nil)
	wg.Wait()
	empty := func(when string) {
		t.Helper()
		if s, a := queued(h.l); s+a != 0 {
			t.Fatalf("%s: the queues hold %d and %d", when, s, a)
		}
	}
	empty("after TurnOff")
	late := sec(-1)
	late.Actor = "late"
	h.l.Append(late)
	empty("after a late Append")
	// A new recording writes nothing accepted before it.
	mustDo(t, h.l.TurnOn(auditOn()))
	h.l.FlushNow()
	h.l.Close()
	es = readAll(t, dir)
	var ons []int
	for i, e := range es {
		if e.Action == ActAuditOn {
			ons = append(ons, i)
		}
	}
	if len(ons) != 3 {
		t.Fatalf("audit-on at %v", ons)
	}
	off := ons[2] - 1
	if es[off].Action != ActAuditOff {
		t.Fatalf("before the third audit-on: %+v", es[off])
	}
	for _, e := range es[ons[1]+1 : off] {
		if e.Actor != "racer" {
			t.Fatalf("between audit-on and audit-off: %+v", e)
		}
	}
	for _, e := range es[ons[2]+1:] {
		t.Fatalf("after the second audit-off and the next audit-on: %+v", e)
	}
	for _, e := range es {
		if e.Actor == "inside" || e.Actor == "late" {
			t.Fatalf("an entry made after the gate closed was written: %+v", e)
		}
	}
}

func TestAnAppendFromBeforeAnOffAndOnIsDropped(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir, t0)
	mustDo(t, h.l.Start(true, KindOperator))
	reached := make(chan struct{})
	release := make(chan struct{})
	h.l.beforeLock = func() {
		close(reached)
		<-release
	}
	stale := sec(-3)
	stale.Actor = "stale"
	appended := make(chan struct{})
	go func() {
		h.l.Append(stale)
		close(appended)
	}()
	<-reached
	mustDo(t, h.l.TurnOff(auditOff()))
	mustDo(t, h.l.TurnOn(auditOn()))
	close(release)
	<-appended
	h.l.mu.Lock()
	kept, counted := len(h.l.sec), h.l.full.n+h.l.pauseDrops
	h.l.mu.Unlock()
	if kept != 0 || counted != 0 {
		t.Fatalf("an Append from the last recording: queued %d, counted %d", kept, counted)
	}
	h.l.Close()
	if !slices.Equal(actions(readAll(t, dir)), []string{ActAuditOn, ActAuditOff, ActAuditOn}) {
		t.Fatalf("wrote %v", actions(readAll(t, dir)))
	}
}

func TestAnAppendInFlightAcrossTurnOffIsDropped(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir, t0)
	mustDo(t, h.l.Start(true, KindOperator))
	reached := make(chan struct{})
	release := make(chan struct{})
	h.l.beforeLock = func() {
		close(reached)
		<-release
	}
	held := sec(-4)
	held.Actor = "in-flight"
	appended := make(chan struct{})
	go func() {
		h.l.Append(held)
		close(appended)
	}()
	<-reached
	mustDo(t, h.l.TurnOff(auditOff()))
	close(release)
	<-appended
	h.l.beforeLock = nil
	h.l.mu.Lock()
	kept, counted := len(h.l.sec)+len(h.l.acc), h.l.full.n+h.l.pauseDrops
	h.l.mu.Unlock()
	if kept != 0 || counted != 0 {
		t.Fatalf("an Append that reached the queue after TurnOff: queued %d, counted %d", kept, counted)
	}
	mustDo(t, h.l.TurnOn(auditOn()))
	h.l.FlushNow()
	h.l.Close()
	es := readAll(t, dir)
	if !slices.Equal(actions(es), []string{ActAuditOn, ActAuditOff, ActAuditOn}) {
		t.Fatalf("wrote %v %v", actions(es), targets(es))
	}
}

func TestQueuesKeepTheirCapacity(t *testing.T) {
	h := newHarness(t, t.TempDir(), t0)
	mustDo(t, h.l.Start(true, KindOperator))
	for range 3 {
		for i := range 1000 {
			h.l.Append(sec(i))
			h.l.Append(acc(i))
		}
		h.l.FlushNow()
	}
	h.l.Append(sec(0))
	h.l.Append(acc(0))
	h.l.mu.Lock()
	cs, ca := cap(h.l.sec), cap(h.l.acc)
	h.l.mu.Unlock()
	if cs < 1000 || ca < 1000 {
		t.Fatalf("after three bursts of 1,000 the queues hold capacity %d and %d", cs, ca)
	}
}

func TestTurnOffDiscardsWhenTheFlushFails(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir, t0)
	mustDo(t, h.l.Start(true, KindOperator))
	for i := range 5 {
		h.l.Append(sec(i))
		h.l.Append(acc(i))
	}
	h.fail.Store(true)
	if err := h.l.TurnOff(auditOff()); err == nil {
		t.Fatal("TurnOff answered nil with the store failing")
	}
	if h.l.On() {
		t.Fatal("a failed TurnOff left the log on")
	}
	if s, a := queued(h.l); s+a != 0 {
		t.Fatalf("queues hold %d and %d", s, a)
	}
	mustDo(t, h.l.do(func() error {
		if len(h.l.heldSec)+len(h.l.heldAcc) != 0 {
			t.Errorf("the writer holds %d and %d", len(h.l.heldSec), len(h.l.heldAcc))
		}
		return nil
	}))
	h.l.Append(sec(99))
	if s, a := queued(h.l); s+a != 0 {
		t.Fatal("an Append after the failed TurnOff was queued")
	}
	// The store comes back: the discarded entries are on the record as a
	// gap, then the audit-off, and nothing of what they held.
	h.fail.Store(false)
	h.clock.add(time.Second)
	h.l.FlushNow()
	h.l.Close()
	es := readAll(t, dir)
	if !slices.Equal(actions(es), []string{ActAuditOn, ActAuditGap, ActAuditOff}) {
		t.Fatalf("wrote %v", actions(es))
	}
	if g := gapOf(t, es[1]); g.Dropped != 10 || g.From.After(g.To) {
		t.Fatalf("gap %+v", g)
	}
	if v := readState(t, dir, keyRecording); v != "off" {
		t.Fatalf("recording %q", v)
	}
}

func TestQueueBounds(t *testing.T) {
	t.Run("security", func(t *testing.T) {
		dir := t.TempDir()
		h := newHarness(t, dir, t0)
		mustDo(t, h.l.Start(true, KindOperator))
		for i := range 5000 {
			h.l.Append(sec(i))
		}
		h.l.mu.Lock()
		kept, dropped := len(h.l.sec), h.l.full.n
		h.l.mu.Unlock()
		if kept != SecurityQueue || dropped != 904 {
			t.Fatalf("kept %d, counted %d", kept, dropped)
		}
		h.l.FlushNow()
		es := readAll(t, dir)[1:]
		if g := gapOf(t, es[0]); g.Dropped != 904 {
			t.Fatalf("gap %+v", g)
		}
		if len(es) != 1+SecurityQueue || es[1].Target != "0" || es[SecurityQueue].Target != strconv.Itoa(SecurityQueue-1) {
			t.Fatalf("%d entries after the gap", len(es)-1)
		}
	})
	t.Run("access by entries", func(t *testing.T) {
		h := newHarness(t, t.TempDir(), t0)
		mustDo(t, h.l.Start(true, KindOperator))
		for i := range 9000 {
			h.l.Append(acc(i))
		}
		h.l.Append(sec(0))
		h.l.mu.Lock()
		defer h.l.mu.Unlock()
		if len(h.l.acc) != AccessQueue || h.l.full.n != 9000-AccessQueue {
			t.Fatalf("kept %d, counted %d", len(h.l.acc), h.l.full.n)
		}
		if len(h.l.sec) != 1 {
			t.Fatal("a full access queue dropped a security entry")
		}
	})
	t.Run("security by bytes", func(t *testing.T) {
		h := newHarness(t, t.TempDir(), t0)
		mustDo(t, h.l.Start(true, KindOperator))
		long := strings.Repeat("p", 4096)
		for i := range SecurityQueue {
			e := sec(i)
			e.Action, e.FilePath = ActFileAdded, long
			e.Detail = FieldChanged{Field: "path", Old: long, New: long}
			h.l.Append(e)
		}
		h.l.Append(acc(0))
		h.l.mu.Lock()
		defer h.l.mu.Unlock()
		kept := len(h.l.sec)
		if kept >= SecurityQueue || h.l.secBytes > SecurityQueueBytes {
			t.Fatalf("kept %d entries of %d bytes", kept, h.l.secBytes)
		}
		if h.l.full.n != SecurityQueue-kept {
			t.Fatalf("counted %d of %d", h.l.full.n, SecurityQueue-kept)
		}
		if len(h.l.acc) != 1 {
			t.Fatal("a full security queue dropped an access entry")
		}
	})
	t.Run("access by bytes", func(t *testing.T) {
		h := newHarness(t, t.TempDir(), t0)
		mustDo(t, h.l.Start(true, KindOperator))
		big := strings.Repeat("p", 1024)
		for i := range AccessQueue {
			e := acc(i)
			e.FilePath = big
			h.l.Append(e)
		}
		h.l.Append(sec(0))
		h.l.mu.Lock()
		defer h.l.mu.Unlock()
		e := acc(0)
		e.FilePath = big
		size := entryBytes(&e)
		kept := len(h.l.acc)
		if kept >= AccessQueue || h.l.accBytes > AccessQueueBytes || h.l.accBytes+size <= AccessQueueBytes {
			t.Fatalf("kept %d entries of %d bytes", kept, h.l.accBytes)
		}
		if h.l.full.n != AccessQueue-kept {
			t.Fatalf("counted %d of %d", h.l.full.n, AccessQueue-kept)
		}
		if len(h.l.sec) != 1 {
			t.Fatal("a full access queue dropped a security entry")
		}
	})
}

func TestGapsAreOnTheRecord(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir, t0)
	mustDo(t, h.l.Start(true, KindOperator))
	h.l.FlushNow()
	after := func() []Entry {
		es := readAll(t, dir)
		return es
	}
	seen := len(after())

	// Drops: the next flush writes the gap first, with the drops' edges.
	for i := range SecurityQueue {
		h.l.Append(sec(i))
	}
	for i := range 3 {
		h.clock.add(time.Second)
		h.l.Append(sec(5000 + i))
	}
	h.l.FlushNow()
	es := after()[seen:]
	g := gapOf(t, es[0])
	if g.Dropped != 3 || !g.From.Equal(t0.Add(time.Second)) || !g.To.Equal(t0.Add(3*time.Second)) {
		t.Fatalf("gap %+v", g)
	}
	if len(es) != 1+SecurityQueue {
		t.Fatalf("%d entries after the gap", len(es)-1)
	}
	seen += len(es)

	// A failed flush keeps its batch; nothing was lost, so no gap.
	h.fail.Store(true)
	h.l.Append(sec(1))
	h.l.Append(acc(2))
	h.l.FlushNow()
	h.fail.Store(false)
	h.l.FlushNow()
	es = after()[seen:]
	if !slices.Equal(targets(es), []string{"1", "2"}) {
		t.Fatalf("after a failed flush: %v %v", actions(es), targets(es))
	}
	seen += len(es)

	// A failed flush, then the queue fills: what it held counts against the
	// bound, and the loss is a gap before the kept batch.
	h.fail.Store(true)
	h.l.Append(sec(10))
	h.l.Append(sec(11))
	h.l.FlushNow()
	for i := range SecurityQueue - 1 {
		h.l.Append(sec(100 + i))
	}
	h.fail.Store(false)
	h.l.FlushNow()
	es = after()[seen:]
	if g := gapOf(t, es[0]); g.Dropped != 1 {
		t.Fatalf("gap %+v", g)
	}
	if len(es) != 1+SecurityQueue || es[1].Target != "10" || es[2].Target != "11" || es[3].Target != "100" {
		t.Fatalf("%d entries, starting %v", len(es), targets(es[:4]))
	}
}

func TestHeartbeatGapAtStart(t *testing.T) {
	for _, c := range []struct {
		down time.Duration
		gap  bool
	}{{10 * time.Minute, true}, {90 * time.Second, false}} {
		t.Run(c.down.String(), func(t *testing.T) {
			dir := t.TempDir()
			h := newHarness(t, dir, t0)
			mustDo(t, h.l.Start(true, KindSystem))
			h.l.Close()
			h2 := newHarness(t, dir, t0.Add(c.down))
			mustDo(t, h2.l.Start(true, KindOperator))
			h2.l.Close()
			es := readAll(t, dir)
			if !c.gap {
				if !slices.Equal(actions(es), []string{ActAuditOn}) {
					t.Fatalf("wrote %v", actions(es))
				}
				return
			}
			if !slices.Equal(actions(es), []string{ActAuditOn, ActAuditGap}) {
				t.Fatalf("wrote %v", actions(es))
			}
			g := gapOf(t, es[1])
			if !g.From.Equal(t0) || !g.To.Equal(t0.Add(c.down)) || g.Why != WhyNotRecording || g.Dropped != 0 {
				t.Fatalf("gap %+v", g)
			}
		})
	}
}

func TestAClockStepBack(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir, t0)
	mustDo(t, h.l.Start(true, KindOperator))
	h.l.Append(sec(0))
	h.l.Close()

	back := t0.Add(-time.Hour)
	h2 := newHarness(t, dir, back)
	mustDo(t, h2.l.Start(true, KindOperator))
	if v := readState(t, dir, keyHeartbeat); v != strconv.FormatInt(back.UnixNano(), 10) {
		t.Fatalf("heartbeat %s, want %d", v, back.UnixNano())
	}
	h2.l.Append(sec(1))
	h2.l.FlushNow()
	// The clock steps back again while running: the heartbeat follows it.
	h2.clock.set(t0.Add(-2 * time.Hour))
	h2.l.FlushNow()
	if v := readState(t, dir, keyHeartbeat); v != strconv.FormatInt(t0.Add(-2*time.Hour).UnixNano(), 10) {
		t.Fatalf("heartbeat %s after a second step back", v)
	}
	// Drops across a step back: the gap's edges are in order.
	for i := range SecurityQueue {
		h2.l.Append(sec(100 + i))
	}
	h2.l.Append(sec(2))
	h2.clock.add(-time.Hour)
	h2.l.Append(sec(3))
	h2.l.FlushNow()
	h2.l.Append(sec(4))
	h2.l.Close()
	es := readAll(t, dir)
	for i := 1; i < len(es); i++ {
		if es[i].Seq <= es[i-1].Seq {
			t.Fatalf("seq %d after %d", es[i].Seq, es[i-1].Seq)
		}
	}
	var gaps []Gap
	for _, e := range es {
		if e.Action == ActAuditGap {
			gaps = append(gaps, gapOf(t, e))
		}
	}
	if len(gaps) != 1 || gaps[0].Dropped != 2 || gaps[0].To.Before(gaps[0].From) {
		t.Fatalf("gaps %+v", gaps)
	}
	if es[len(es)-1].Target != "4" {
		t.Fatalf("the last entry is %+v", es[len(es)-1])
	}
}

func TestDiskPressure(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir, t0)
	mustDo(t, h.l.Start(true, KindOperator))
	h.l.FlushNow()
	seen := len(readAll(t, dir))
	// 500 MiB free of 100 GiB is under 512 MiB.
	h.free.Store(500 << 20)
	h.l.FlushNow()
	for i := range 10 {
		h.l.Append(acc(i))
	}
	h.l.mu.Lock()
	kept, counted := len(h.l.acc), h.l.pauseDrops
	h.l.mu.Unlock()
	if kept != 0 || counted != 10 {
		t.Fatalf("paused: kept %d, counted %d", kept, counted)
	}
	h.clock.add(9 * time.Minute)
	if s := h.l.State(); s != "" {
		t.Fatalf("state %q after 9 minutes", s)
	}
	h.clock.add(time.Minute)
	if s := h.l.State(); s != StatePaused {
		t.Fatalf("state %q after 10 minutes", s)
	}
	h.clock.add(time.Minute)
	h.free.Store(50 << 30)
	h.l.FlushNow()
	if s := h.l.State(); s != "" {
		t.Fatalf("state %q after resuming", s)
	}
	h.l.Append(sec(1))
	h.l.FlushNow()
	es := readAll(t, dir)[seen:]
	if len(es) != 2 || es[1].Target != "1" {
		t.Fatalf("after resuming: %v %v", actions(es), targets(es))
	}
	g := gapOf(t, es[0])
	if g.Dropped != 10 || !g.From.Equal(t0) || !g.To.Equal(t0.Add(11*time.Minute)) || g.Why != WhyLowDisk {
		t.Fatalf("gap %+v", g)
	}

	t.Run("the line is 512 MiB on every volume", func(t *testing.T) {
		for _, c := range []struct {
			free, total int64
			paused      bool
		}{
			{600 << 20, 4 << 30, false},
			{500 << 20, 4 << 30, true},
			{513 << 20, 4 << 30, false},
			// The log still records at 1 GiB free, where default-reserve uploads stop.
			{1 << 30, 100 << 30, false},
			{900 << 30, 20 << 40, false},
			{600 << 20, 20 << 40, false},
			{500 << 20, 20 << 40, true},
		} {
			h := newHarness(t, t.TempDir(), t0)
			mustDo(t, h.l.Start(true, KindOperator))
			h.total.Store(c.total)
			h.free.Store(c.free)
			h.l.FlushNow()
			h.l.mu.Lock()
			p := h.l.paused
			h.l.mu.Unlock()
			if p != c.paused {
				t.Errorf("%d MiB free of %d GiB: paused %v", c.free>>20, c.total>>30, p)
			}
		}
	})
}

func TestFailingAfterTenMinutes(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir, t0)
	mustDo(t, h.l.Start(true, KindOperator))
	h.fail.Store(true)
	h.l.Append(sec(1))
	h.l.FlushNow()
	h.clock.add(9 * time.Minute)
	h.l.FlushNow()
	if s := h.l.State(); s != "" {
		t.Fatalf("state %q after 9 minutes", s)
	}
	h.clock.add(time.Minute)
	if s := h.l.State(); s != StateFailing {
		t.Fatalf("state %q after 10 minutes", s)
	}
	h.fail.Store(false)
	h.l.FlushNow()
	if s := h.l.State(); s != "" {
		t.Fatalf("state %q after a good flush", s)
	}
	es := readAll(t, dir)
	if !slices.Equal(actions(es), []string{ActAuditOn, ActSignIn}) {
		t.Fatalf("wrote %v", actions(es))
	}
}

func TestAStalledFileDelaysNothing(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir, t0)
	mustDo(t, h.l.Start(true, KindOperator))
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	stall := func() error {
		once.Do(func() { close(entered) })
		<-release
		return nil
	}
	h.hook.Store(&stall)
	h.l.Append(sec(0))
	flushed := make(chan struct{})
	go func() {
		h.l.FlushNow()
		close(flushed)
	}()
	released := false
	free := func() {
		if !released {
			released = true
			close(release)
		}
	}
	defer free()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the writer never reached the store")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 10000 {
			if i%2 == 0 {
				h.l.Append(sec(i + 1))
			} else {
				h.l.Append(acc(i + 1))
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Append waited on a stalled file")
	}
	if n := h.l.waited.Load(); n != 0 {
		t.Fatalf("%d Appends waited on the writer", n)
	}
	free()
	<-flushed
	h.hook.Store(nil)
	h.l.Close()
	es := readAll(t, dir)
	if es[1].Target != "0" {
		t.Fatalf("the stalled batch was not written: %+v", es[1])
	}
}

func TestHourlyPrune(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	old := make([]Entry, PruneBatch+5)
	for i := range old {
		old[i] = Entry{At: t0.Add(-40 * 24 * time.Hour), ActorKind: KindSystem, Action: ActSignIn}
	}
	recent := []Entry{
		{At: t0.Add(-10 * 24 * time.Hour), ActorKind: KindSystem, Action: ActSignIn, Target: "recent"},
	}
	mustDo(t, s.Append(old))
	mustDo(t, s.Append(recent))
	mustDo(t, s.Close())

	h := newHarness(t, dir, t0)
	h.days.Store(30)
	mustDo(t, h.l.Start(true, KindOperator))
	h.l.FlushNow()
	if !slices.Equal(h.pruned, []int{PruneBatch}) {
		t.Fatalf("pruned %v", h.pruned)
	}
	h.l.FlushNow()
	if !slices.Equal(h.pruned, []int{PruneBatch, 5}) {
		t.Fatalf("pruned %v", h.pruned)
	}
	if fi, err := os.Stat(filepath.Join(dir, FileName+"-wal")); err == nil && fi.Size() != 0 {
		t.Fatalf("the WAL holds %d bytes after the prune", fi.Size())
	}
	es := readAll(t, dir)
	if !slices.Equal(targets(es), []string{"recent", ""}) || es[1].Action != ActAuditOn {
		t.Fatalf("kept %v %v", actions(es), targets(es))
	}

	// The next pass comes an hour after the last.
	mustDo(t, h.l.do(func() error { return h.l.store.Append(old[:7]) }))
	h.clock.add(30 * time.Minute)
	h.l.FlushNow()
	if len(h.pruned) != 2 {
		t.Fatalf("pruned %v within the hour", h.pruned)
	}
	h.clock.add(30 * time.Minute)
	h.l.FlushNow()
	if !slices.Equal(h.pruned, []int{PruneBatch, 5, 7}) {
		t.Fatalf("pruned %v an hour later", h.pruned)
	}
}

// A retention that cannot be read erases nothing, not even what the default
// would, and the pass comes again an hour later.
func TestAnUnreadableRetentionPrunesNothing(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	old := []Entry{{At: t0.Add(-400 * 24 * time.Hour), ActorKind: KindSystem, Action: ActSignIn, Target: "old"}}
	mustDo(t, s.Append(old))
	mustDo(t, s.Close())

	h := newHarness(t, dir, t0)
	h.days.Store(RetentionMax)
	h.unreadable.Store(true)
	mustDo(t, h.l.Start(true, KindOperator))
	h.l.FlushNow()
	if len(h.pruned) != 0 {
		t.Fatalf("pruned %v by a retention that could not be read", h.pruned)
	}
	h.unreadable.Store(false)
	h.days.Store(30)
	h.clock.add(30 * time.Minute)
	h.l.FlushNow()
	if len(h.pruned) != 0 {
		t.Fatalf("pruned %v within the hour", h.pruned)
	}
	h.clock.add(30 * time.Minute)
	h.l.FlushNow()
	if !slices.Equal(h.pruned, []int{1}) {
		t.Fatalf("pruned %v an hour later", h.pruned)
	}
}

func TestStartSettlesTheSwitch(t *testing.T) {
	prepare := func(t *testing.T, recording string) string {
		dir := t.TempDir()
		s, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		mustDo(t, s.SetState(keyRecording, recording))
		mustDo(t, s.SetState(keyHeartbeat, strconv.FormatInt(t0.UnixNano(), 10)))
		mustDo(t, s.Close())
		return dir
	}
	t.Run("on, started off", func(t *testing.T) {
		dir := prepare(t, "on")
		h := newHarness(t, dir, t0.Add(30*time.Second))
		mustDo(t, h.l.Start(false, KindOperator))
		h.l.Close()
		es := readAll(t, dir)
		if !slices.Equal(actions(es), []string{ActAuditOff}) || es[0].ActorKind != KindOperator {
			t.Fatalf("wrote %+v", es)
		}
		if v := readState(t, dir, keyRecording); v != "off" {
			t.Fatalf("recording %q", v)
		}
	})
	t.Run("no file, started on", func(t *testing.T) {
		dir := t.TempDir()
		h := newHarness(t, dir, t0)
		mustDo(t, h.l.Start(true, KindSystem))
		h.l.Close()
		es := readAll(t, dir)
		if !slices.Equal(actions(es), []string{ActAuditOn}) || es[0].ActorKind != KindSystem {
			t.Fatalf("wrote %+v", es)
		}
		if v := readState(t, dir, keyRecording); v != "on" {
			t.Fatalf("recording %q", v)
		}
	})
	t.Run("off, started on", func(t *testing.T) {
		dir := prepare(t, "off")
		h := newHarness(t, dir, t0.Add(time.Hour))
		mustDo(t, h.l.Start(true, KindOperator))
		h.l.Close()
		es := readAll(t, dir)
		if !slices.Equal(actions(es), []string{ActAuditOn}) || es[0].ActorKind != KindOperator {
			t.Fatalf("wrote %+v", es)
		}
	})
}

// Stats answers from what the writer has counted and from the file's size,
// never by reading the file: the count follows every write and prune.
func TestStatsFollowTheWriter(t *testing.T) {
	empty := newHarness(t, t.TempDir(), t0)
	if n, b, ok := empty.l.Stats(); ok || n != 0 || b != 0 {
		t.Fatalf("no file: Stats = %d, %d, %v", n, b, ok)
	}

	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustDo(t, s.Append([]Entry{
		{At: t0.Add(-40 * 24 * time.Hour), ActorKind: KindSystem, Action: ActSignIn},
		{At: t0.Add(-40 * 24 * time.Hour), ActorKind: KindSystem, Action: ActSignIn},
		{At: t0.Add(-time.Hour), ActorKind: KindSystem, Action: ActSignIn},
	}))
	mustDo(t, s.Close())
	h := newHarness(t, dir, t0)
	h.days.Store(30)
	want := func(step string) {
		t.Helper()
		n, b, ok := h.l.Stats()
		if got := int64(len(readAll(t, dir))); !ok || n != got || b <= 0 {
			t.Fatalf("%s: Stats = %d, %d, %v; the file holds %d", step, n, b, ok, got)
		}
	}
	mustDo(t, h.l.Start(false, KindOperator))
	want("opened off")
	mustDo(t, h.l.TurnOn(auditOn()))
	want("turned on")
	h.l.Append(sec(1))
	h.l.Append(acc(2))
	h.l.FlushNow()
	want("written")
	h.clock.add(time.Hour)
	h.l.FlushNow()
	want("pruned")
	if n, _, _ := h.l.Stats(); n != 4 {
		t.Fatalf("after the prune Stats counts %d, want 4", n)
	}
	mustDo(t, h.l.TurnOff(auditOff()))
	want("turned off")
}

// The count Stats answers is a row of the file kept with every write and
// prune, so the boot reads one row and never counts the file: a file whose
// row says 12345 answers 12345 from the moment Start returns, on or off.
func TestStartReadsTheCountAndCountsNothing(t *testing.T) {
	for _, on := range []bool{true, false} {
		t.Run(fmt.Sprintf("on %v", on), func(t *testing.T) {
			dir := t.TempDir()
			s, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			mustDo(t, s.Append([]Entry{sec(1), sec(2), sec(3)}))
			if n, known, err := s.Count(); err != nil || !known || n != 3 {
				t.Fatalf("the store's own count = %d, %v, %v; want 3", n, known, err)
			}
			mustDo(t, s.SetState(keyRecording, "on"))
			mustDo(t, s.SetState(keyEntries, "12345"))
			mustDo(t, s.Close())
			h := newHarness(t, dir, t0)
			mustDo(t, h.l.Start(on, KindOperator))
			n, _, ok := h.l.Stats()
			want := int64(12345)
			if !on {
				want++ // the audit-off the settle wrote
			}
			if !ok || n != want {
				t.Fatalf("Stats after Start = %d, want %d: Start counted the file", n, want)
			}
		})
	}
}

// A file with no count row is counted by the writer in its first cycle,
// never at Start; until then Stats answers 0.
func TestAFileWithoutItsCountIsCountedByTheWriter(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustDo(t, s.Append([]Entry{sec(1), sec(2)}))
	if _, err := s.w.Exec(`DELETE FROM state WHERE key = ?`, keyEntries); err != nil {
		t.Fatal(err)
	}
	mustDo(t, s.Close())
	h := newHarness(t, dir, t0)
	mustDo(t, h.l.Start(true, KindOperator))
	if n, _, _ := h.l.Stats(); n != 0 {
		t.Fatalf("Stats after Start = %d, want 0 until the writer counts", n)
	}
	h.l.FlushNow()
	if n, _, _ := h.l.Stats(); n != 3 {
		t.Fatalf("Stats after the first cycle = %d, want 3", n)
	}
	if v := readState(t, dir, keyEntries); v != "3" {
		t.Fatalf("the count row reads %q after the writer counted, want 3", v)
	}
	h.l.Append(sec(4))
	h.l.FlushNow()
	if n, _, _ := h.l.Stats(); n != 4 || readState(t, dir, keyEntries) != "4" {
		t.Fatalf("after a write Stats = %d and the row %q, want 4", n, readState(t, dir, keyEntries))
	}
}

// A Close whose final write fails leaves a gap file beside audit.db, and the
// next start writes its gap however soon it comes, then removes the file.
func TestAFailedCloseIsAGapAtTheNextStart(t *testing.T) {
	for _, on := range []bool{true, false} {
		t.Run(fmt.Sprintf("next start on %v", on), func(t *testing.T) {
			dir := t.TempDir()
			h := newHarness(t, dir, t0)
			mustDo(t, h.l.Start(true, KindOperator))
			h.l.FlushNow()
			h.clock.add(10 * time.Second)
			h.l.Append(sec(1))
			h.l.Append(acc(2))
			h.fail.Store(true)
			h.clock.add(5 * time.Second)
			h.l.Close()
			fi, err := os.Stat(filepath.Join(dir, GapFileName))
			if err != nil {
				t.Fatalf("no gap file after a failed close: %v", err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Errorf("the gap file's mode is %v, want 0600", fi.Mode().Perm())
			}

			h2 := newHarness(t, dir, t0.Add(45*time.Second))
			mustDo(t, h2.l.Start(on, KindOperator))
			h2.l.Close()
			es := readAll(t, dir)
			want := []string{ActAuditOn, ActAuditGap}
			if !on {
				want = append(want, ActAuditOff)
			}
			if !slices.Equal(actions(es), want) {
				t.Fatalf("wrote %v, want %v", actions(es), want)
			}
			g := gapOf(t, es[1])
			if g.Dropped != 2 || !g.From.Equal(t0.Add(10*time.Second)) || !g.To.Equal(t0.Add(15*time.Second)) || g.Why != WhyNotWritten {
				t.Fatalf("gap %+v", g)
			}
			if _, err := os.Stat(filepath.Join(dir, GapFileName)); !os.IsNotExist(err) {
				t.Fatalf("the gap file outlived the start that wrote it: %v", err)
			}
		})
	}
}

// A start that cannot write the gap keeps the file for the next one, and a
// close that fails again adds to it.
func TestTheGapFileWaitsForAWrite(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir, t0)
	mustDo(t, h.l.Start(true, KindOperator))
	h.l.Append(sec(1))
	h.fail.Store(true)
	h.l.Close()

	h2 := newHarness(t, dir, t0.Add(time.Minute))
	h2.fail.Store(true)
	if err := h2.l.Start(true, KindOperator); err == nil {
		t.Fatal("Start answered nil with the store failing")
	}
	h2.l.Append(sec(2))
	h2.l.Close()

	h3 := newHarness(t, dir, t0.Add(2*time.Minute))
	mustDo(t, h3.l.Start(true, KindOperator))
	h3.l.Close()
	es := readAll(t, dir)
	if !slices.Equal(actions(es), []string{ActAuditOn, ActAuditGap}) {
		t.Fatalf("wrote %v", actions(es))
	}
	if g := gapOf(t, es[1]); g.Dropped != 2 || !g.From.Equal(t0) || !g.To.Equal(t0.Add(time.Minute)) {
		t.Fatalf("gap %+v", g)
	}
}

func TestSettledOnlyOnceTheLogHasWritten(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir, t0)
	if !h.l.Settled() {
		t.Fatal("a log that is off is settled")
	}
	h.fail.Store(true)
	_ = h.l.Start(true, KindOperator)
	if h.l.Settled() {
		t.Fatal("a log that is on and has not written is settled")
	}
	h.fail.Store(false)
	h.l.FlushNow()
	if !h.l.Settled() {
		t.Fatal("a log that has written is not settled")
	}
}

// A gap file whose gap was written but whose removal failed is removed at
// the next start, never written as a second gap.
func TestAGapFileAlreadyWrittenIsNotWrittenAgain(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir, t0)
	mustDo(t, h.l.Start(true, KindOperator))
	h.l.FlushNow()
	h.clock.add(10 * time.Second)
	h.l.Append(sec(1))
	h.fail.Store(true)
	h.clock.add(5 * time.Second)
	h.l.Close()
	marker := filepath.Join(dir, GapFileName)
	b, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}

	h2 := newHarness(t, dir, t0.Add(45*time.Second))
	mustDo(t, h2.l.Start(true, KindOperator))
	h2.l.Close()
	if err := os.WriteFile(marker, b, 0o600); err != nil {
		t.Fatal(err)
	}

	h3 := newHarness(t, dir, t0.Add(60*time.Second))
	mustDo(t, h3.l.Start(true, KindOperator))
	h3.l.Close()
	gaps := 0
	for _, a := range actions(readAll(t, dir)) {
		if a == ActAuditGap {
			gaps++
		}
	}
	if gaps != 1 {
		t.Fatalf("the gap was written %d times, want 1", gaps)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("the written gap file was not removed: %v", err)
	}
}

// A gap file beside no audit.db is removed and writes no gap.
func TestAGapFileWithoutAFileIsRemoved(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, GapFileName)
	if err := os.WriteFile(marker, []byte(`{"from":"2026-01-01T00:00:00Z","to":"2026-01-01T00:00:05Z","dropped":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, dir, t0)
	mustDo(t, h.l.Start(true, KindOperator))
	h.l.Close()
	if got := actions(readAll(t, dir)); !slices.Equal(got, []string{ActAuditOn}) {
		t.Fatalf("wrote %v, want only audit-on", got)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("the gap file was not removed: %v", err)
	}
}

// A log that is off counts nothing into a file that has no count row: the
// file stays byte for byte as it was.
func TestAnOffLogWritesNoCountRow(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustDo(t, s.Append([]Entry{sec(1), sec(2)}))
	mustDo(t, s.SetState(keyRecording, "off"))
	if _, err := s.w.Exec(`DELETE FROM state WHERE key = ?`, keyEntries); err != nil {
		t.Fatal(err)
	}
	mustDo(t, s.Close())
	path := filepath.Join(dir, FileName)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, dir, t0)
	mustDo(t, h.l.Start(false, KindOperator))
	h.l.FlushNow()
	h.l.Close()
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("the file changed while the log was off")
	}
}

// A gap file that cannot be read as a gap is written at every start that
// finds it, never skipped as already written.
func TestAnUnreadableGapFileIsWrittenEveryTime(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, dir, t0)
	mustDo(t, h.l.Start(true, KindOperator))
	h.l.Close()
	marker := filepath.Join(dir, GapFileName)
	for i := 1; i <= 2; i++ {
		if err := os.WriteFile(marker, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		h := newHarness(t, dir, t0.Add(time.Duration(i)*20*time.Second))
		mustDo(t, h.l.Start(true, KindOperator))
		h.l.Close()
	}
	gaps := 0
	for _, a := range actions(readAll(t, dir)) {
		if a == ActAuditGap {
			gaps++
		}
	}
	if gaps != 2 {
		t.Fatalf("%d gaps written for two unreadable gap files, want 2", gaps)
	}
}

// wakeHarness is a Log whose writer has no tickers and answers only the
// access queue's wake, so what reaches the file within the test got there
// because the queue filled.
func wakeHarness(t *testing.T) (*Log, string) {
	t.Helper()
	dir := t.TempDir()
	l := build(Options{Dir: dir, Logf: t.Logf}, true)
	l.wakeManual = true
	l.begin()
	t.Cleanup(l.Close)
	mustDo(t, l.Start(true, KindOperator))
	return l, dir
}

func TestAccessQueueIsWrittenWhenHalfFull(t *testing.T) {
	l, dir := wakeHarness(t)
	const total = 3 * AccessQueue
	for i := range total {
		l.Append(acc(i))
		if i%1024 == 1023 {
			// Pace the producer below the store's rate: wait for the
			// writer to take what the wake asked it to write.
			deadline := time.Now().Add(10 * time.Second)
			for {
				l.mu.Lock()
				queued := len(l.acc) + l.accHeld
				l.mu.Unlock()
				if queued < AccessWake {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("the writer left %d entries queued for 10 s", queued)
				}
				time.Sleep(time.Millisecond)
			}
		}
	}
	l.mu.Lock()
	dropped := l.full.n
	l.mu.Unlock()
	if dropped != 0 {
		t.Fatalf("%d entries dropped", dropped)
	}
	l.FlushNow()
	n := 0
	for _, e := range readAll(t, dir) {
		if e.Action == ActAuditGap {
			t.Fatalf("an audit-gap was written: %+v", e)
		}
		if e.Action == ActFileViewed {
			n++
		}
	}
	if n != total {
		t.Fatalf("%d of %d entries written", n, total)
	}
}

func TestAccessQueueStaysBoundedAboveTheStoresRate(t *testing.T) {
	l, dir := wakeHarness(t)
	release := make(chan struct{})
	// The store stalls: the writer is woken, takes the half, and cannot
	// finish writing it while the producer goes on.
	var once sync.Once
	stalled := make(chan struct{})
	if err := l.do(func() error {
		l.writeHook = func() error {
			once.Do(func() { close(stalled) })
			<-release
			return nil
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	const total = 3 * AccessQueue
	for i := range total {
		l.Append(acc(i))
		if i == AccessWake {
			<-stalled
		}
	}
	l.mu.Lock()
	queued, dropped := len(l.acc)+l.accHeld, l.full.n
	l.mu.Unlock()
	if queued > AccessQueue {
		t.Fatalf("%d entries queued, bound %d", queued, AccessQueue)
	}
	if dropped != total-queued {
		t.Fatalf("%d dropped, %d queued of %d", dropped, queued, total)
	}
	close(release)
	l.FlushNow()
	gaps, n := 0, 0
	for _, e := range readAll(t, dir) {
		switch e.Action {
		case ActAuditGap:
			gaps++
			if g := gapOf(t, e); g.Why != WhyQueueFull || g.Dropped != dropped {
				t.Fatalf("gap %+v", g)
			}
		case ActFileViewed:
			n++
		}
	}
	if gaps != 1 || n != queued {
		t.Fatalf("%d gaps, %d entries written, %d queued", gaps, n, queued)
	}
}
