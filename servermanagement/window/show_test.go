//go:build !nowebview && (darwin || linux || windows)

package window

import (
	"context"
	"net/url"
	"sync"
	"testing"
	"time"
)

// fakeEngine is an engine with no window: Run blocks until Terminate, and
// Dispatch runs f on its own goroutine, standing in for the window's thread.
type fakeEngine struct {
	mu         sync.Mutex
	bound      map[string]interface{}
	dispatched int
	running    chan struct{}
	stop       chan struct{}
	stopOnce   sync.Once
}

func newFakeEngine() *fakeEngine {
	return &fakeEngine{bound: map[string]interface{}{}, running: make(chan struct{}), stop: make(chan struct{})}
}

func (e *fakeEngine) Bind(name string, f interface{}) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.bound[name] = f
	return nil
}
func (e *fakeEngine) Init(string)     {}
func (e *fakeEngine) Navigate(string) {}
func (e *fakeEngine) Run()            { close(e.running); <-e.stop }
func (e *fakeEngine) Dispatch(f func()) {
	e.mu.Lock()
	e.dispatched++
	e.mu.Unlock()
	go f()
}
func (e *fakeEngine) Terminate() { e.stopOnce.Do(func() { close(e.stop) }) }

func (e *fakeEngine) dispatches() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dispatched
}

// pageCloses is the name app.js calls to close its window; the page's own
// test pins the call.
const pageCloses = "hdpCloseWindow"

// closeFunc is the page's close binding as the engine holds it. It takes
// one string, the only kind of function gtkView binds.
func (e *fakeEngine) closeFunc(t *testing.T) func(string) {
	t.Helper()
	e.mu.Lock()
	f, ok := e.bound[pageCloses]
	e.mu.Unlock()
	if !ok {
		t.Fatalf("show binds no %s, so a page has no way to close its window", pageCloses)
	}
	fn, ok := f.(func(string))
	if !ok {
		t.Fatalf("%s is a %T; gtkView binds only func(string)", pageCloses, f)
	}
	return fn
}

func startShow(t *testing.T, ctx context.Context, e *fakeEngine) <-chan struct{} {
	t.Helper()
	base, _ := url.Parse("http://127.0.0.1:4242/")
	returned := make(chan struct{})
	go func() {
		show(ctx, e, base, "http://127.0.0.1:4242/#t=abc", func(string) {})
		close(returned)
	}()
	select {
	case <-e.running:
	case <-time.After(5 * time.Second):
		t.Fatal("show never ran the window")
	}
	return returned
}

// A finished job's Close calls the window's close binding, which ends the
// window from the program's side on every system: no system webview closes
// its window on window.close(). Pressing it twice dispatches one close.
func TestThePageClosesItsWindowThroughTheBinding(t *testing.T) {
	e := newFakeEngine()
	returned := startShow(t, context.Background(), e)
	closeWindow := e.closeFunc(t)
	closeWindow("")
	closeWindow("")
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		e.Terminate()
		t.Fatal("the window stayed open after the page asked to close it")
	}
	if n := e.dispatches(); n != 1 {
		t.Fatalf("two presses dispatched %d closes, want 1", n)
	}
}

// Once show has returned, the caller destroys the window, so the close
// binding dispatches nothing against the freed handle.
func TestTheCloseBindingDispatchesNothingAfterShowReturns(t *testing.T) {
	e := newFakeEngine()
	ctx, cancel := context.WithCancel(context.Background())
	returned := startShow(t, ctx, e)
	cancel()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		e.Terminate()
		t.Fatal("show did not return when its context ended")
	}
	before := e.dispatches()
	e.closeFunc(t)("")
	if n := e.dispatches(); n != before {
		t.Fatalf("the close binding dispatched after show returned (%d, then %d)", before, n)
	}
}
