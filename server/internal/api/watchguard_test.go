package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

// parkedWatches runs n requests from addr through the guard, each holding a
// watch until release is closed, and answers once each has tried: held
// counts the ones the guard let hold. A request starts once the one before it
// holds or was turned away, because requests that do not hold yet share their
// address's allowance for waiting routes; one the guard refuses before the
// handler counts as tried and not held.
func parkedWatches(t *testing.T, g *LoadGuard, n int, addr string, conn func(i int) *fakeConn) (held int, release func()) {
	t.Helper()
	done := make(chan struct{})
	var finished sync.WaitGroup
	var unguarded atomic.Int64
	for i := range n {
		tried := make(chan bool, 1)
		next := g.Wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			end, ok := holdWatch(r, &unguarded)
			tried <- ok
			if ok {
				<-done
				end()
			}
		}))
		finished.Add(1)
		go func() {
			defer finished.Done()
			r := httptest.NewRequest(http.MethodGet, "/api/shares/watch", nil)
			r.RemoteAddr = addr
			if conn != nil {
				r = r.WithContext(g.connContext(context.Background(), conn(i)))
			}
			next.ServeHTTP(httptest.NewRecorder(), r)
			select {
			case tried <- false:
			default:
			}
		}()
		if <-tried {
			held++
		}
	}
	return held, func() { close(done); finished.Wait() }
}

// A held watch is no running request: an office behind one address holds a
// watch per app and still uploads and reads pages.
func TestAHeldWatchLeavesItsAddressRunningAllowance(t *testing.T) {
	g, _ := testGuard(2)
	g.watchFloor = 100
	held, release := parkedWatches(t, g, 5, "203.0.113.5:1", nil)
	if held != 5 {
		t.Fatalf("%d of 5 watches held past an allowance of 2 running requests", held)
	}
	if _, served := guardGet(g, "/share/x", "203.0.113.5:9"); !served {
		t.Fatal("a page from the address of the held watches was refused")
	}
	release()
	if g.running != 0 || len(g.inFlight) != 0 || g.watching != 0 {
		t.Fatalf("running %d, in flight %v, watching %d once every watch ended", g.running, g.inFlight, g.watching)
	}
}

// The server holds as many watches as half the connections free memory pays
// for, and never fewer than its floor.
func TestTheServerHoldsHalfItsConnectionsInWatches(t *testing.T) {
	g, _ := testGuard(1000)
	g.watchFloor = 2
	g.maxConns = 10
	held, release := parkedWatches(t, g, 7, "203.0.113.5:1", nil)
	release()
	if held != 5 {
		t.Fatalf("%d watches held of a server paying for 10 connections, want 5", held)
	}
	g.maxConns = 2
	held, release = parkedWatches(t, g, 4, "203.0.113.5:1", nil)
	release()
	if held != 2 {
		t.Fatalf("%d watches held below the floor of 2", held)
	}
	g.maxConns = 0
	held, release = parkedWatches(t, g, 4, "203.0.113.5:1", nil)
	release()
	if held != 2 {
		t.Fatalf("%d watches held on a system that reports no memory, want the floor of 2", held)
	}
}

// A connection holding a watch is counted against the account, not its
// address: it leaves its address's count while the watch is held and comes
// back when it ends, unless it closed meanwhile.
func TestAConnectionHoldingAWatchLeavesItsAddressCount(t *testing.T) {
	g, _ := testGuard(1000)
	g.watchFloor = 100
	g.connsPerAddress = 1
	const addr = "203.0.113.5:1"
	open := func() *fakeConn {
		c := &fakeConn{addr: addr}
		g.ConnState(c, http.StateNew)
		g.ConnState(c, http.StateActive)
		return c
	}
	var watchers []*fakeConn
	for range 3 {
		c := open()
		if c.closed {
			t.Fatal("a connection was closed while the others held watches")
		}
		watchers = append(watchers, c)
		held, release := parkedWatches(t, g, 1, addr, func(int) *fakeConn { return c })
		if held != 1 {
			t.Fatal("a watch was refused")
		}
		defer release()
	}
	if other := open(); other.closed {
		t.Fatal("the address's one connection that holds no watch was refused")
	} else if third := open(); !third.closed {
		t.Fatal("a second connection holding no watch went past the address's limit")
	} else {
		g.ConnState(third, http.StateClosed)
		g.ConnState(other, http.StateClosed)
	}
	g.ConnState(watchers[0], http.StateClosed)
	if n := g.addrConns["203.0.113.5"]; n != 0 {
		t.Fatalf("the address counts %d connections, want 0 while the rest hold watches", n)
	}
}

// When a watch ends, its connection counts against its address again.
func TestAWatchEndedPutsItsConnectionBackInItsAddressCount(t *testing.T) {
	g, _ := testGuard(1000)
	g.watchFloor = 100
	g.connsPerAddress = 1
	c := &fakeConn{addr: "203.0.113.5:1"}
	g.ConnState(c, http.StateNew)
	g.ConnState(c, http.StateActive)
	held, release := parkedWatches(t, g, 1, "203.0.113.5:1", func(int) *fakeConn { return c })
	if held != 1 {
		t.Fatal("the watch was refused")
	}
	if n := g.addrConns["203.0.113.5"]; n != 0 {
		t.Fatalf("held: the address counts %d", n)
	}
	release()
	if n := g.addrConns["203.0.113.5"]; n != 1 {
		t.Fatalf("ended: the address counts %d, want 1", n)
	}
	g.ConnState(c, http.StateClosed)
	if len(g.addrConns) != 0 {
		t.Fatalf("addresses left: %v", g.addrConns)
	}
}

// A request to a route that waits (a share watch, a sharer's poll) enters
// under an allowance of its own for its address until it holds: a burst of an
// office's apps coming back at once never takes the places its uploads and
// pages run in, and theirs never refuse its watches.
func TestAWaitRouteEntersUnderItsOwnAddressAllowance(t *testing.T) {
	g, _ := testGuard(2)
	block := make(chan struct{})
	entered := make(chan struct{}, 8)
	next := g.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		entered <- struct{}{}
		<-block
	}))
	var wg sync.WaitGroup
	start := func(path string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest(http.MethodGet, path, nil)
			r.RemoteAddr = "203.0.113.5:1"
			next.ServeHTTP(httptest.NewRecorder(), r)
		}()
		<-entered
	}
	// Two watches arriving, not yet held, fill the wait routes' allowance.
	start("/api/shares/watch")
	start("/api/live-share/abc/jobs")
	if rec, _ := guardGet(g, "/api/shares/watch", "203.0.113.5:2"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("a third arriving watch = %d, want 503", rec.Code)
	}
	// The address's other requests keep their own places.
	if _, served := guardGet(g, "/share/x", "203.0.113.5:3"); !served {
		t.Fatal("a page was refused while watches were arriving")
	}
	start("/share/a")
	start("/share/b")
	if _, served := guardGet(g, "/share/x", "203.0.113.5:4"); served {
		t.Fatal("a third page ran past an allowance of 2")
	}
	close(block)
	wg.Wait()
	if g.running != 0 || len(g.inFlight) != 0 || len(g.waitFlight) != 0 {
		t.Fatalf("running %d, in flight %v, waits in flight %v at the end", g.running, g.inFlight, g.waitFlight)
	}
}
