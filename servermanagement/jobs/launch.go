package jobs

import (
	"fmt"
	"os"
	"os/exec"

	"hyperdrop/servermanagement/window"
)

// URL is the address a job's window loads: the loopback page carrying the
// record's one-time token. It is the only URL a job window ever opens; a
// link elsewhere goes to the external browser instead.
func (r Record) URL() string {
	return fmt.Sprintf("http://127.0.0.1:%d/#t=%s", r.Port, r.Token)
}

// launchWebviewAvailable, launchSpawn, launchOpenBrowser and
// launchExecutable are Launch's dependencies, replaced in tests so a test
// never starts a real process, window or browser.
var (
	launchWebviewAvailable = window.WebviewAvailable
	launchSpawn            = spawnDetached
	launchOpenBrowser      = window.OpenInBrowser
	launchExecutable       = os.Executable
)

// Launch opens id's window: the running executable relaunched as
// "--job <id>", detached from this process so it outlives it and never
// reads this process's stdin (a caller may be an MCP server for which
// stdin is the client's own command stream). A build with no webview never
// spawns that process; it opens the job's URL in the default browser
// directly instead. Launch answers once the window is asked for, never
// waiting on it to appear or close. An id with no record, or one naming
// another job, is refused.
func Launch(configDir, id string) error {
	r, err := ReadRecord(configDir, id)
	if err != nil {
		return err
	}
	if !launchWebviewAvailable() {
		return launchOpenBrowser(r.URL())
	}
	exe, err := launchExecutable()
	if err != nil {
		return err
	}
	return launchSpawn(exe, []string{"--job", id})
}

// CanOpenWindow reports whether a job's window can open on this machine,
// before a job starts: on darwin and windows always; elsewhere only with
// a display (DISPLAY or WAYLAND_DISPLAY set, read through getenv) and
// xdg-open on the PATH (found through lookPath), which the browser
// fallback and a window's links go through. A caller that gets false
// refuses the job before it dials, since a job whose window never opens
// can neither ask for a secret nor hand back an install's credentials.
func CanOpenWindow(goos string, getenv func(string) string, lookPath func(string) (string, error)) bool {
	switch goos {
	case "darwin", "windows":
		return true
	}
	if getenv("DISPLAY") == "" && getenv("WAYLAND_DISPLAY") == "" {
		return false
	}
	_, err := lookPath("xdg-open")
	return err == nil
}

// spawnDetached starts exe with args as a new process that does not share
// this one's standard streams or its process group (newDetachedCmd), and
// answers without waiting for it to exit (startDetached).
func spawnDetached(exe string, args []string) error {
	_, err := startDetached(exe, args)
	return err
}

// startDetached is spawnDetached answering the started command. A
// goroutine waits for the process, so one that exits is reaped at once
// rather than left a zombie (a handle on Windows) for as long as this
// process runs.
func startDetached(exe string, args []string) (*exec.Cmd, error) {
	cmd := newDetachedCmd(exe, args)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go cmd.Wait()
	return cmd, nil
}
