//go:build unix

package metadb

import (
	"syscall"
	"testing"
	"time"
)

// publishClock counts user and system time across the test process's threads.
// The scaling test runs serially within this process.
func publishClock(t *testing.T) time.Duration {
	t.Helper()
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Fatal(err)
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}
