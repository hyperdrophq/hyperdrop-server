package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// A sharer's parked poll for work is a held wait like a share watch: while
// it waits it leaves its address's running requests, so an office behind
// one address keeps its allowance for work. A share holds liveShareHeldPolls
// such polls; one more on it waits as a running request.
func TestAParkedLiveSharePollLeavesItsAddressRunningAllowance(t *testing.T) {
	h := newTestLiveShareHandler(t)
	h.liveSharePollPark = 10 * time.Second
	mux := h.routes()
	sh := createLiveShare(t, mux, testToken, liveShareCreateBody)
	g, _ := testGuard(liveShareHeldPolls + 1)
	g.watchFloor = 100
	guarded := g.Wrap(mux)

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	poll := func() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest(http.MethodGet, "/api/live-share/"+sh.ID+"/jobs", nil).WithContext(ctx)
			r.Header.Set("Authorization", "Bearer "+testToken)
			r.RemoteAddr = "203.0.113.5:1"
			guarded.ServeHTTP(httptest.NewRecorder(), r)
		}()
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !cond(); {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	watching := func() int { g.mu.Lock(); defer g.mu.Unlock(); return g.watching }
	running := func() int { g.mu.Lock(); defer g.mu.Unlock(); return g.running }

	for range liveShareHeldPolls {
		poll()
	}
	waitFor("the polls to park", func() bool { return watching() == liveShareHeldPolls })
	if n := running(); n != 0 {
		t.Fatalf("%d running requests while only parked polls wait", n)
	}
	poll()
	waitFor("the poll past the share's held polls to run", func() bool { return running() == 1 })
	if watching() != liveShareHeldPolls {
		t.Fatalf("watching %d, want %d", watching(), liveShareHeldPolls)
	}
	if _, served := guardGet(g, "/share/x", "203.0.113.5:9"); !served {
		t.Fatal("a page from the sharer's address was refused while its polls waited")
	}
	cancel()
	wg.Wait()
	if g.running != 0 || len(g.inFlight) != 0 || g.watching != 0 {
		t.Fatalf("running %d, in flight %v, watching %d once every poll ended", g.running, g.inFlight, g.watching)
	}
}
