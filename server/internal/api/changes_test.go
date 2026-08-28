package api

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestCursorChangesOnlyForTheOwnerThatChanged(t *testing.T) {
	tr := newChangeTracker()
	a0 := tr.Cursor("alice", false)
	b0 := tr.Cursor("bob", false)
	tr.Bump("alice")
	if tr.Cursor("alice", false) == a0 {
		t.Fatal("alice's cursor must move when alice's shares change")
	}
	if got := tr.Cursor("bob", false); got != b0 {
		t.Fatalf("bob's cursor moved on alice's change: %q -> %q", b0, got)
	}
}

func TestAdminCursorMovesOnAnyOwnersChange(t *testing.T) {
	tr := newChangeTracker()
	before := tr.Cursor("admin", true)
	tr.Bump("bob")
	if tr.Cursor("admin", true) == before {
		t.Fatal("admin sees every owner's shares, so its cursor must move")
	}
}

func TestAStaleCursorReturnsImmediately(t *testing.T) {
	tr := newChangeTracker()
	tr.Bump("alice")
	start := time.Now()
	cur, changed := tr.Wait(context.Background(), "alice", false, "stale", time.Minute)
	if !changed {
		t.Fatal("a cursor that is not the current one must report changed")
	}
	if cur != tr.Cursor("alice", false) {
		t.Fatalf("returned cursor %q is not the current one", cur)
	}
	if time.Since(start) > time.Second {
		t.Fatal("a stale cursor must not block — that is what covers a disconnect")
	}
}

func TestAnEmptySinceReturnsImmediately(t *testing.T) {
	tr := newChangeTracker()
	start := time.Now()
	if _, changed := tr.Wait(context.Background(), "alice", false, "", time.Minute); !changed {
		t.Fatal("no cursor means the client has nothing to compare — answer at once")
	}
	if time.Since(start) > time.Second {
		t.Fatal("first call must never block")
	}
}

func TestWaitWakesOnABump(t *testing.T) {
	tr := newChangeTracker()
	cur := tr.Cursor("alice", false)
	done := make(chan bool, 1)
	go func() {
		_, changed := tr.Wait(context.Background(), "alice", false, cur, 5*time.Second)
		done <- changed
	}()
	time.Sleep(50 * time.Millisecond) // let the waiter park
	tr.Bump("alice")
	select {
	case changed := <-done:
		if !changed {
			t.Fatal("a bump must wake the waiter with changed=true")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("waiter never woke")
	}
}

func TestWaitIgnoresAnotherOwnersBump(t *testing.T) {
	tr := newChangeTracker()
	cur := tr.Cursor("alice", false)
	done := make(chan bool, 1)
	go func() {
		_, changed := tr.Wait(context.Background(), "alice", false, cur, 900*time.Millisecond)
		done <- changed
	}()
	time.Sleep(50 * time.Millisecond)
	tr.Bump("bob")
	select {
	case changed := <-done:
		if changed {
			t.Fatal("bob's change must not wake alice's waiter")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("waiter never returned")
	}
}

func TestTimeoutReportsUnchangedWithTheSameCursor(t *testing.T) {
	tr := newChangeTracker()
	cur := tr.Cursor("alice", false)
	got, changed := tr.Wait(context.Background(), "alice", false, cur, 100*time.Millisecond)
	if changed {
		t.Fatal("nothing happened, so changed must be false")
	}
	if got != cur {
		t.Fatalf("cursor moved without a change: %q -> %q", cur, got)
	}
}

func TestACancelledContextReturnsUnchanged(t *testing.T) {
	tr := newChangeTracker()
	cur := tr.Cursor("alice", false)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	if _, changed := tr.Wait(ctx, "alice", false, cur, time.Minute); changed {
		t.Fatal("a client that hung up has not been told anything")
	}
}

// A 765k-file share calls the store's change hook once per committed file.
// Waiters must not wake once per file — they wake once per debounce window.
func TestABurstOfBumpsCollapsesIntoOneWake(t *testing.T) {
	tr := newChangeTracker()
	cur := tr.Cursor("alice", false)
	var mu sync.Mutex
	var wakes int
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c := cur
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			next, changed := tr.Wait(context.Background(), "alice", false, c, 300*time.Millisecond)
			if changed {
				mu.Lock()
				wakes++
				mu.Unlock()
				c = next
			}
		}
	}()
	time.Sleep(50 * time.Millisecond)
	for i := 0; i < 5000; i++ {
		tr.Bump("alice")
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if wakes == 0 {
		t.Fatal("the burst must produce at least one wake")
	}
	if wakes > 20 {
		t.Fatalf("5000 bumps woke the waiter %d times — debounce is not working", wakes)
	}
}

// A change the waiter was NOT told about must not advance the cursor it hands
// back. The client loops with whatever it is given, so an advanced cursor
// alongside changed=false swallows that change for good - the share never
// reaches the mount or the Shared Files list until some later, unrelated
// change moves the counter again. Reachable whenever the poll deadline lands
// inside the 500 ms debounce window, which on a 50 s poll is one turn in a
// hundred.
func TestAnUnreportedChangeDoesNotAdvanceTheCursor(t *testing.T) {
	tr := newChangeTracker()
	cur := tr.Cursor("alice", false)
	type result struct {
		cursor  string
		changed bool
	}
	done := make(chan result, 1)
	go func() {
		next, changed := tr.Wait(context.Background(), "alice", false, cur, 150*time.Millisecond)
		done <- result{next, changed}
	}()
	time.Sleep(50 * time.Millisecond) // let the waiter park
	// The bump opens the debounce window; the 150 ms deadline expires well
	// inside its 500 ms, so the waiter times out holding an advanced cursor.
	tr.Bump("alice")
	select {
	case got := <-done:
		if !got.changed && got.cursor != cur {
			t.Fatalf("changed=false but the cursor moved %q -> %q: the client "+
				"adopts it and never hears about the change", cur, got.cursor)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("waiter never returned")
	}
}

// The counter resets on restart; the instance id is what keeps a client from
// mistaking a fresh server's cursor for the one it already holds.
func TestARestartYieldsADifferentCursor(t *testing.T) {
	a := newChangeTracker()
	b := newChangeTracker()
	if a.Cursor("alice", false) == b.Cursor("alice", false) {
		t.Fatal("two instances must not share a cursor namespace")
	}
}

// Shutdown must not wait out parked long-polls: SIGTERM drains them so the
// restart gap is startup time, not the watch timeout.
func TestDrainReleasesParkedWaitersAndParksNothingAfter(t *testing.T) {
	tr := newChangeTracker()
	cur := tr.Cursor("amy", false)
	start := time.Now()
	done := make(chan bool, 1)
	go func() {
		_, changed := tr.Wait(context.Background(), "amy", false, cur, 10*time.Second)
		done <- changed
	}()
	time.Sleep(50 * time.Millisecond) // let the waiter park
	tr.Drain()
	select {
	case changed := <-done:
		if changed {
			t.Fatal("a drain is not a change")
		}
		if time.Since(start) > 2*time.Second {
			t.Fatal("the waiter held past the drain")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the drain did not release the parked waiter")
	}

	// A waiter arriving after the drain must answer immediately: shutdown is
	// in progress and a fresh park would hold the listener open again.
	start = time.Now()
	if _, changed := tr.Wait(context.Background(), "amy", false,
		tr.Cursor("amy", false), 10*time.Second); changed {
		t.Fatal("a post-drain wait reported a change")
	}
	if time.Since(start) > time.Second {
		t.Fatal("a post-drain wait parked")
	}
}
