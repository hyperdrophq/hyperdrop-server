package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestWaitAtMostAnswersWhetherTheWaitEnded(t *testing.T) {
	if !waitAtMost(func() {}, time.Second) {
		t.Fatal("a wait that ends at once reported a timeout")
	}
	block := make(chan struct{})
	defer close(block)
	start := time.Now()
	if waitAtMost(func() { <-block }, 20*time.Millisecond) {
		t.Fatal("a wait that never ends reported it ended")
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("gave up after %v, want about 20ms", took)
	}
}

type fakeExit struct {
	block    chan struct{}
	closeErr error
	closed   bool
}

func (f *fakeExit) Wait() {
	if f.block != nil {
		<-f.block
	}
}

func (f *fakeExit) Close(context.Context) error { f.closed = true; return f.closeErr }

// The exit signs out whether or not the flow's work ended in time, and
// writes a failed sign-out to stderr, the one place left to report it.
func TestTheExitSignsOutAndReportsAFailure(t *testing.T) {
	var out bytes.Buffer
	f := &fakeExit{closeErr: errors.New("server gone")}
	exitFlow(f, &out, time.Second, time.Second)
	if !f.closed || !strings.Contains(out.String(), "server gone") {
		t.Fatalf("closed %v, stderr %q", f.closed, out.String())
	}
	out.Reset()
	stuck := &fakeExit{block: make(chan struct{})}
	defer close(stuck.block)
	exitFlow(stuck, &out, 10*time.Millisecond, time.Second)
	if !stuck.closed || !strings.Contains(out.String(), "still running") {
		t.Fatalf("closed %v, stderr %q", stuck.closed, out.String())
	}
}
