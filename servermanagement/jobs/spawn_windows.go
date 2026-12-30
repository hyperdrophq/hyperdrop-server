//go:build windows

package jobs

import (
	"os/exec"
	"syscall"
)

// createNewProcessGroup and detachedProcess are the Windows process
// creation flags that give a child its own process group with no console,
// so a Ctrl-C delivered to this process's console never reaches it.
const (
	createNewProcessGroup = 0x00000200
	detachedProcess       = 0x00000008
)

// newDetachedCmd builds exe with args as a new, detached process group, so
// a signal delivered to this process (a terminal's Ctrl-C over the MCP
// server it runs, or the group being torn down) never reaches the job's
// window.
func newDetachedCmd(exe string, args []string) *exec.Cmd {
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNewProcessGroup | detachedProcess}
	return cmd
}
