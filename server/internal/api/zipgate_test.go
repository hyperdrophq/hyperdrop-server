package api

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// gateClock is a clock a test steps while the gate's waiters read it.
type gateClock struct{ ns atomic.Int64 }

func (c *gateClock) step(d time.Duration) { c.ns.Add(int64(d)) }

// testGate is a gate on a clock of its own.
func testGate(room func(int64) bool) (*zipGate, *gateClock) {
	start := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	clock := &gateClock{}
	g := newZipGate(room)
	g.now = func() time.Time { return start.Add(time.Duration(clock.ns.Load())) }
	return g, clock
}

func TestTheFloorRunsWhateverTheLoad(t *testing.T) {
	g, _ := testGate(func(int64) bool { return false })
	for i := range zipFloor {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if !g.acquire(ctx, "a", 0) {
			t.Fatalf("zip %d waited under a full load", i)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if g.acquire(ctx, "a", 0) {
		t.Fatal("past the floor under a full load")
	}
	if g.hasWaiter() {
		t.Fatal("the gave-up waiter is still in line")
	}
}

// There is no number a strong server stops at: while the load allows, zips start.
func TestNoCapStopsAServerWithRoom(t *testing.T) {
	g, clock := testGate(func(int64) bool { return true })
	for i := range 1000 {
		clock.step(zipAdmitEvery)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if !g.acquire(ctx, "a", 0) {
			t.Fatalf("zip %d waited with room to spare", i)
		}
		cancel()
	}
}

// Past the floor a burst starts one at a time, since a stream shows in the signals
// only once it runs.
func TestAdmissionsPastTheFloorAreSpaced(t *testing.T) {
	var asked atomic.Int32
	g, clock := testGate(func(int64) bool { asked.Add(1); return true })
	for range zipFloor {
		g.acquire(context.Background(), "a", 0)
	}
	clock.step(zipAdmitEvery)
	g.acquire(context.Background(), "a", 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if g.acquire(ctx, "a", 0) {
		t.Fatal("a second zip in the same instant")
	}
}

// The waiting owner with the fewest zips goes first, so a popular share cannot
// keep another account's first zip waiting behind its own queue.
func TestTheOwnerWithFewestZipsGoesFirst(t *testing.T) {
	room := atomic.Bool{}
	g, clock := testGate(func(int64) bool { return room.Load() })
	for range zipFloor {
		g.acquire(context.Background(), "popular", 0)
	}
	order := make(chan string, 2)
	start := func(owner string) {
		go func() {
			if g.acquire(context.Background(), owner, 0) {
				order <- owner
			}
		}()
	}
	start("popular")
	waitUntilBlocked(t, g.hasWaiter)
	time.Sleep(10 * time.Millisecond)
	start("quiet")
	time.Sleep(10 * time.Millisecond)
	room.Store(true)
	clock.step(zipAdmitEvery)
	if first := <-order; first != "quiet" {
		t.Fatalf("%s started first", first)
	}
}

// A strong server takes a crowd in fast: the share of each window grows with what
// already runs, so no fixed rate holds it back.
func TestTheAdmissionRateGrowsWithWhatRuns(t *testing.T) {
	g, clock := testGate(func(int64) bool { return true })
	g.total = 800
	waiters := make([]*zipWaiter, 150)
	for i := range waiters {
		waiters[i] = &zipWaiter{owner: "a", ready: make(chan struct{})}
	}
	g.waiters = append(g.waiters, waiters...)
	clock.step(zipAdmitEvery)
	g.mu.Lock()
	g.pumpLocked()
	g.mu.Unlock()
	started := 0
	for _, w := range waiters {
		select {
		case <-w.ready:
			started++
		default:
		}
	}
	if started != 800/zipAdmitShare {
		t.Fatalf("started %d in one window, want %d", started, 800/zipAdmitShare)
	}
}

// A crowd too big for the disk or the uplink stops growing, with no number saying
// how big that is: when even the fastest have fallen below a useful speed, the next
// person waits and those running finish.
func TestAnotherZipWaitsWhenEveryoneIsCrawling(t *testing.T) {
	g, clock := testGate(func(int64) bool { return true })
	var counters []*atomic.Int64
	for range zipFloor {
		g.acquire(context.Background(), "a", 0)
		sent, _ := g.track()
		counters = append(counters, sent)
	}
	step := func(perStream int64) {
		clock.step(zipSpeedWindow)
		for _, c := range counters {
			c.Add(perStream * int64(zipSpeedWindow/time.Second))
		}
	}
	step(zipUsefulRate / 4)
	step(zipUsefulRate / 4)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if g.acquire(ctx, "b", 0) {
		t.Fatal("started another while everyone crawled")
	}
	step(zipUsefulRate * 4)
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	if !g.acquire(ctx2, "b", 0) {
		t.Fatal("waited with the running zips moving well")
	}
}

// One fast zip among slow ones shows the server still has speed to give: those
// others are slow because of their own links, which no amount of waiting fixes.
func TestSlowClientsAloneDoNotStopTheLine(t *testing.T) {
	g, clock := testGate(func(int64) bool { return true })
	var counters []*atomic.Int64
	for range 8 {
		clock.step(zipAdmitEvery)
		g.acquire(context.Background(), "a", 0)
		sent, _ := g.track()
		counters = append(counters, sent)
	}
	for range 2 {
		clock.step(zipSpeedWindow)
		counters[0].Add(zipUsefulRate * 10 * int64(zipSpeedWindow/time.Second))
		for _, c := range counters[1:] {
			c.Add(1024)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if !g.acquire(ctx, "b", 0) {
		t.Fatal("slow clients held the line")
	}
}

// A zip ending lets the next one start.
func TestReleaseMovesTheLine(t *testing.T) {
	g, clock := testGate(func(int64) bool { return false })
	for range zipFloor {
		g.acquire(context.Background(), "a", 0)
	}
	done := make(chan bool, 1)
	go func() { done <- g.acquire(context.Background(), "b", 0) }()
	waitUntilBlocked(t, g.hasWaiter)
	clock.step(zipAdmitEvery)
	g.release("a", 0)
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("refused")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the line did not move")
	}
}

// What a file list needs is reserved until the zip ends, so the memory check sees
// the lists of streams still starting.
func TestAListsMemoryIsReservedUntilItsZipEnds(t *testing.T) {
	var seen []int64
	g, clock := testGate(func(b int64) bool { seen = append(seen, b); return true })
	for range zipFloor {
		g.acquire(context.Background(), "a", 100)
	}
	clock.step(zipAdmitEvery)
	g.acquire(context.Background(), "a", 100)
	if len(seen) != 1 || seen[0] != 500 {
		t.Fatalf("asked %v, want the 4 running and this one", seen)
	}
	g.release("a", 100)
	if g.reserved != 400 {
		t.Fatalf("reserved %d", g.reserved)
	}
}

// A client that takes its bytes at once is not slow, however long the disk took to
// find them: only the time spent waiting on the client counts against it.
func TestASlowDiskIsNotASlowClient(t *testing.T) {
	waiting := true
	s, clock := yieldingWriter(&waiting, 0)
	s.minRate = zipMinRate
	for range 60 {
		*clock = clock.Add(time.Minute) // the disk: nothing is being written
		if _, err := s.Write(make([]byte, 1<<10)); err != nil {
			t.Fatalf("a client waiting on a slow disk was dropped: %v", err)
		}
	}
}

// The real load reader answers, and on an idle process it finds room.
func TestTheMachineReadsAndFindsRoom(t *testing.T) {
	if !newZipMachine().hasRoom(1 << 10) {
		t.Skip("this machine is busy right now")
	}
}

// The CPU's reading covers a whole window, however often room is asked for: a line
// of waiters each asking many times a second must not read a calm few milliseconds
// out of a machine that is falling behind.
func TestTheCPUReadingHoldsForItsWindow(t *testing.T) {
	clock := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	m := newZipMachine()
	m.now = func() time.Time { return clock }
	m.delay, m.readAt = zipSchedLimit*2, clock
	for range 100 {
		if m.hasRoom(0) {
			t.Fatal("a reading from this window was dropped for a newer, emptier one")
		}
		clock = clock.Add(time.Millisecond)
	}
	clock = m.readAt.Add(zipSchedWindow)
	m.hasRoom(0)
	if !m.readAt.Equal(clock) {
		t.Fatal("the window ended and nothing was reread")
	}
}
