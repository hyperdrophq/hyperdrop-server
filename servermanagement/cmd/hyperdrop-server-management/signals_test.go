package main

import (
	"os"
	"testing"
	"time"
)

func TestHandleSignalsRestoresAndCancelsOnFirstSignalThenExitsOnSecond(t *testing.T) {
	sig := make(chan os.Signal)
	restored := make(chan struct{})
	cancelled := make(chan struct{})
	exited := make(chan int, 1)
	go handleSignals(sig, func() { close(cancelled) }, func() { close(restored) }, func(code int) { exited <- code })

	sig <- os.Interrupt
	waitFor(t, restored, "restore")
	waitFor(t, cancelled, "cancel")

	select {
	case code := <-exited:
		t.Fatalf("exited with %d after only one signal", code)
	case <-time.After(20 * time.Millisecond):
	}

	sig <- os.Interrupt
	select {
	case code := <-exited:
		if code != 130 {
			t.Fatalf("exit code %d, want 130", code)
		}
	case <-time.After(time.Second):
		t.Fatal("a second signal did not exit")
	}
}

func TestHandleSignalsReturnsWhenTheChannelClosesFirst(t *testing.T) {
	sig := make(chan os.Signal)
	done := make(chan struct{})
	go func() {
		handleSignals(sig, func() { t.Error("cancel called") }, func() { t.Error("restore called") }, func(int) { t.Error("exit called") })
		close(done)
	}()
	close(sig)
	waitFor(t, done, "handleSignals to return")
}

func TestCaptureTerminalIsSafeOffATerminal(t *testing.T) {
	// Under go test, stdin is not a terminal, so this is the no-op path;
	// the call must still return a restore func that is safe to call.
	restore := captureTerminal()
	if restore == nil {
		t.Fatal("captureTerminal returned a nil restore func")
	}
	restore()
}

func waitFor(t *testing.T, c chan struct{}, what string) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}
