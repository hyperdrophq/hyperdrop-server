package api

import (
	"context"
	"runtime/debug"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// zipFloor is how many zips run whatever the server's load: a brief spike, or
	// a signal that misreads, must never stop every download.
	zipFloor = 4
	// zipListBytesPerFile is what a zip's file list costs for each file it holds,
	// measured over real streams, garbage included.
	zipListBytesPerFile = 1 << 10
	// zipAdmitEvery is how often more zips start past zipFloor, and zipAdmitShare
	// how many: one in eight of those already running, at least one. A stream
	// starting shows in the signals only once it runs, so a burst of waiters must
	// not all read the same calm numbers and start together, and growing with what
	// runs means a strong server takes a crowd in within seconds rather than at a
	// fixed rate.
	zipAdmitEvery = 250 * time.Millisecond
	zipAdmitShare = 8
	// zipUsefulRate is the slowest a download is worth starting more of, in bytes a
	// second. Below it a person is better served by waiting for their turn and then
	// getting the file than by joining a crowd in which nobody finishes.
	zipUsefulRate = 256 << 10
	// zipSpeedWindow is how often the running zips' speed is read, and how old a
	// stream must be to count.
	zipSpeedWindow = 5 * time.Second
	// zipSpeedShare is how many of the running zips must be able to beat
	// zipUsefulRate for the server to take another: 10%. A client on a slow link is
	// slow whatever the server does, so it is the fastest that show whether the
	// server, its disk or its uplink has run out.
	zipSpeedShare = 10
	// zipMemoryShare is how much of the memory the server may use it lets its heap
	// and file lists reach before a new zip waits.
	zipMemoryShare = 0.8
)

// zipLoad answers whether the server has room for one more zip whose file list
// needs bytes more memory. It reads the machine as it is now, because the same
// number of zips is nothing on one server and too many on another.
type zipLoad func(bytes int64) bool

// zipWaiter is one request waiting for its turn.
type zipWaiter struct {
	owner string
	bytes int64
	ready chan struct{}
}

// zipGate decides when a zip starts. There is no cap on how many run: past zipFloor
// one starts whenever the server's load allows and the running zips still move at
// a useful speed, so a stronger server serves more, and a crowd too big for the
// disk or the uplink waits its turn rather than everyone crawling.
// A request waits holding nothing but its goroutine, in a line that serves the
// owner with the fewest zips running first, oldest first among equals, so one
// account's popular share cannot keep another account's waiting.
type zipGate struct {
	load zipLoad
	now  func() time.Time

	mu        sync.Mutex
	running   map[string]int
	total     int
	reserved  int64
	waiters   []*zipWaiter
	window    time.Time
	windowFor int
	streams   map[*zipTracked]struct{}
	readAt    time.Time
	crawling  bool
}

// zipTracked is one running stream's bytes, read for its speed.
type zipTracked struct {
	sent   atomic.Int64
	began  time.Time
	seen   int64
	seenAt time.Time
}

func newZipGate(load zipLoad) *zipGate {
	return &zipGate{load: load, now: time.Now, running: map[string]int{}, streams: map[*zipTracked]struct{}{}}
}

// acquire waits for owner's turn to start a zip whose file list needs bytes,
// reporting false when ctx ends first, in which case nothing is held.
func (g *zipGate) acquire(ctx context.Context, owner string, bytes int64) bool {
	w := &zipWaiter{owner: owner, bytes: bytes, ready: make(chan struct{})}
	g.mu.Lock()
	g.waiters = append(g.waiters, w)
	g.pumpLocked()
	g.mu.Unlock()
	tick := time.NewTicker(zipAdmitEvery)
	defer tick.Stop()
	for {
		select {
		case <-w.ready:
			return true
		case <-tick.C:
			g.mu.Lock()
			g.pumpLocked()
			g.mu.Unlock()
		case <-ctx.Done():
			g.mu.Lock()
			defer g.mu.Unlock()
			select {
			case <-w.ready:
				g.releaseLocked(owner, bytes)
			default:
				g.dropLocked(w)
			}
			return false
		}
	}
}

// release ends a zip acquire admitted.
func (g *zipGate) release(owner string, bytes int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.releaseLocked(owner, bytes)
}

func (g *zipGate) releaseLocked(owner string, bytes int64) {
	g.total--
	g.reserved -= bytes
	if g.running[owner]--; g.running[owner] == 0 {
		delete(g.running, owner)
	}
	g.pumpLocked()
}

func (g *zipGate) dropLocked(w *zipWaiter) {
	for i, other := range g.waiters {
		if other == w {
			g.waiters = append(g.waiters[:i], g.waiters[i+1:]...)
			return
		}
	}
}

// pumpLocked starts every waiter the floor covers, and past it as many as this
// window's share while the load allows.
func (g *zipGate) pumpLocked() {
	for len(g.waiters) > 0 {
		next := g.nextLocked()
		if g.total >= zipFloor {
			if now := g.now(); now.Sub(g.window) >= zipAdmitEvery {
				g.window, g.windowFor = now, max(1, g.total/zipAdmitShare)
			}
			if g.windowFor == 0 || g.crawlingLocked() || !g.load(g.reserved+next.bytes) {
				return
			}
			g.windowFor--
		}
		g.dropLocked(next)
		g.total++
		g.reserved += next.bytes
		g.running[next.owner]++
		close(next.ready)
	}
}

// track registers a running stream, answering the counter its writes add to and the
// call that ends it.
func (g *zipGate) track() (*atomic.Int64, func()) {
	t := &zipTracked{began: g.now(), seenAt: g.now()}
	g.mu.Lock()
	g.streams[t] = struct{}{}
	g.mu.Unlock()
	return &t.sent, func() {
		g.mu.Lock()
		delete(g.streams, t)
		g.mu.Unlock()
	}
}

// crawlingLocked reports whether the running zips have run out of speed: too few of
// them beat zipUsefulRate. It rereads them every zipSpeedWindow, and counts only
// streams that have run for a whole window.
func (g *zipGate) crawlingLocked() bool {
	now := g.now()
	if now.Sub(g.readAt) < zipSpeedWindow {
		return g.crawling
	}
	g.readAt = now
	counted, fast := 0, 0
	for t := range g.streams {
		sent, elapsed := t.sent.Load(), now.Sub(t.seenAt).Seconds()
		if elapsed > 0 && now.Sub(t.began) >= zipSpeedWindow {
			counted++
			if float64(sent-t.seen)/elapsed >= zipUsefulRate {
				fast++
			}
		}
		t.seen, t.seenAt = sent, now
	}
	g.crawling = counted >= zipFloor && fast*100 < counted*zipSpeedShare
	return g.crawling
}

// nextLocked is the waiter whose owner has the fewest zips running, the oldest of
// those.
func (g *zipGate) nextLocked() *zipWaiter {
	best := g.waiters[0]
	for _, w := range g.waiters[1:] {
		if g.running[w.owner] < g.running[best.owner] {
			best = w
		}
	}
	return best
}

// hasWaiter reports whether a request is waiting for a zip to end.
func (g *zipGate) hasWaiter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.waiters) > 0
}

// zipSchedWindow is how long a reading of the CPU covers. The delay is only
// meaningful over a stretch of work: every waiting request asks for room, and a
// reading of the last few milliseconds holds too little to show anything.
const zipSchedWindow = time.Second

// zipSchedLimit is how long the slowest 1% of the server's work may wait for a
// core before a new zip waits. Past it the machine's CPU is what is holding work
// back, and every request is paying for it. Measured on one core of a real server:
// held here, sixty fast downloads settled at twenty running with pages under half a
// second and the total throughput unchanged; let through, pages took over two.
var zipSchedLimit = 100 * time.Millisecond

// zipMachine reads the running server's load for a zipGate.
type zipMachine struct {
	mu     sync.Mutex
	now    func() time.Time
	sample []metrics.Sample
	last   []uint64
	limit  int64
	// delay is the last reading of the CPU, taken at readAt.
	delay  time.Duration
	readAt time.Time
}

func newZipMachine() *zipMachine {
	limit := debug.SetMemoryLimit(-1)
	if total, _ := machineMemory(); limit <= 0 || limit == 1<<63-1 {
		limit = total
	}
	return &zipMachine{now: time.Now, limit: limit, sample: []metrics.Sample{
		{Name: "/sched/latencies:seconds"}, {Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}}
}

// hasRoom is the zipLoad of the running server: CPU, memory and open files.
func (m *zipMachine) hasRoom(bytes int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	metrics.Read(m.sample)
	if now := m.now(); now.Sub(m.readAt) >= zipSchedWindow {
		m.delay, m.readAt = m.schedDelayLocked(), now
	}
	if m.delay > zipSchedLimit {
		return false
	}
	used := int64(m.sample[1].Value.Uint64()) - int64(m.sample[2].Value.Uint64())
	if m.limit > 0 && float64(used+bytes) > float64(m.limit)*zipMemoryShare {
		return false
	}
	if total, avail := machineMemory(); total > 0 && avail-bytes < total/10 {
		return false
	}
	return filesToSpare()
}

// schedDelayLocked is the 99th percentile of the time work waited for a core since
// the last reading.
func (m *zipMachine) schedDelayLocked() time.Duration {
	h := m.sample[0].Value.Float64Histogram()
	delta := make([]uint64, len(h.Counts))
	var total uint64
	for i, c := range h.Counts {
		delta[i] = c
		if len(m.last) == len(h.Counts) {
			delta[i] = c - m.last[i]
		}
		total += delta[i]
	}
	m.last = append(m.last[:0], h.Counts...)
	var seen uint64
	for i, c := range delta {
		seen += c
		if total > 0 && seen*100 >= total*99 {
			return time.Duration(h.Buckets[i+1] * float64(time.Second))
		}
	}
	return 0
}
