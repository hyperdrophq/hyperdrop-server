//go:build !windows

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// watchSelfUpdateSwitch calls reread on every SIGUSR1 until ctx ends: the
// operator's auto-update or audit-log command turned a switch in the
// database, and reread has the running server follow both switches at once.
// reread returns without waiting on the audit log's file, so the loop is
// free for the next signal.
func watchSelfUpdateSwitch(ctx context.Context, reread func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGUSR1)
	go func() {
		defer signal.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				reread()
			}
		}
	}()
}
