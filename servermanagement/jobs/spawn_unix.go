//go:build unix

package jobs

import (
	"os/exec"
	"syscall"
)

// newDetachedCmd builds exe with args in its own session (setsid), so a
// signal delivered to this process's process group (a terminal's Ctrl-C
// over the MCP server it runs, or the group being torn down) never reaches
// the job's window.
func newDetachedCmd(exe string, args []string) *exec.Cmd {
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd
}
