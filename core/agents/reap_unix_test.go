//go:build unix

package agents

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// A server the client refuses at initialize is killed and reaped before
// the check returns: no process, not even a zombie, is left behind.
func TestSelfCheckReapsARefusedServer(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	err := checkServer(context.Background(), testBin(t), []string{"badproto", pidFile})
	if err == nil {
		t.Fatal("an unsupported protocol version must fail the check")
	}
	pid, perr := strconv.Atoi(strings.TrimSpace(readFile(t, pidFile)))
	if perr != nil {
		t.Fatal(perr)
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("process %d is still there (running or unreaped) when the check returns", pid)
	}
}
