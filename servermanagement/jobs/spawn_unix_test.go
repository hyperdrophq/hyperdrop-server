//go:build unix

package jobs

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// A detached job window must survive a signal sent to this process's own
// process group (a Ctrl-C in the terminal running an MCP server, or the
// group being torn down): it needs its own session.
func TestNewDetachedCmdStartsItsOwnSession(t *testing.T) {
	exe, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep on PATH")
	}
	cmd := newDetachedCmd(exe, []string{"2"})
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
	}()
	pgid, err := syscall.Getpgid(cmd.Process.Pid)
	if err != nil {
		t.Fatalf("Getpgid: %v", err)
	}
	if pgid == syscall.Getpgrp() {
		t.Fatal("the detached child shares this process's process group")
	}
	if pgid != cmd.Process.Pid {
		t.Fatalf("child pgid %d, want its own pid %d (Setsid did not take)", pgid, cmd.Process.Pid)
	}
}

// A window process that exits is reaped rather than left a zombie for the
// life of a long-running MCP server: once it has exited, its process is
// done (a zombie still answers signal 0).
func TestADetachedWindowIsReapedWhenItExits(t *testing.T) {
	exe, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true on PATH")
	}
	cmd, err := startDetached(exe, nil)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := cmd.Process.Signal(syscall.Signal(0))
		if errors.Is(err, os.ErrProcessDone) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the exited window process was never reaped: signal 0 answers %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
