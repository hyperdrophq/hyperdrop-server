package main

import (
	"context"
	"os"

	"golang.org/x/term"
)

// handleSignals answers the CLI's own SIGINT/SIGTERM rule: the first value
// read from sig restores the terminal and cancels the running command's
// context; the second calls exit(130), because a prompt already blocked on
// stdin does not observe a cancelled context. sig closing before either
// arrives ends the goroutine without calling any of the three.
func handleSignals(sig <-chan os.Signal, cancel context.CancelFunc, restore func(), exit func(int)) {
	if _, ok := <-sig; !ok {
		return
	}
	restore()
	cancel()
	if _, ok := <-sig; !ok {
		return
	}
	exit(130)
}

// captureTerminal saves stdin's terminal state so the answered func can put
// it back once a no-echo prompt has changed it; the func is a no-op when
// stdin is not a terminal or its state cannot be read.
func captureTerminal() func() {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return func() {}
	}
	state, err := term.GetState(fd)
	if err != nil {
		return func() {}
	}
	return func() { term.Restore(fd, state) }
}
