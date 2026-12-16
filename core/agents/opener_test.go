package agents

import (
	"os/exec"
	"runtime"
	"testing"
	"time"
)

func TestWaitOpenerReportsTheOpenersExit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	start := time.Now()
	if err := WaitOpener(exec.Command("sh", "-c", "exit 1"), 10*time.Second); err == nil {
		t.Fatal("a failed opener counted as opened")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("a failed opener was not reported at once")
	}
	if err := WaitOpener(exec.Command("sh", "-c", "exit 0"), 10*time.Second); err != nil {
		t.Fatalf("a finished opener: %v", err)
	}
	if err := WaitOpener(exec.Command("sh", "-c", "sleep 5"), 50*time.Millisecond); err != nil {
		t.Fatalf("an opener still running at the bound: %v", err)
	}
}
