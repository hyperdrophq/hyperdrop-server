package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	servermanagement "hyperdrop/servermanagement"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/window"
)

// jobWindowTitle names the window --job opens: one agent job's own page,
// never the wizard's chooser or a flow screen.
const jobWindowTitle = "Server Management: agent job"

// jobDialTimeout bounds how long runJob waits to learn whether a record's
// port still answers before giving up on it.
const jobDialTimeout = 500 * time.Millisecond

// runJob opens id's window when its record names a port that answers, and
// does nothing when the record is missing, names another job, or its port
// answers nobody: a stale link or a record whose process is already gone
// is an ordinary event, never an error to report. dial and open are real
// ones by default (dialJobPort, openJobWindow) and replaced in a test.
func runJob(configDir, id string, preferBrowser bool, dial func(port int) bool, open func(preferBrowser bool, u, title string) error) {
	r, err := jobs.ReadRecord(configDir, id)
	if err != nil {
		return
	}
	if !dial(r.Port) {
		return
	}
	open(preferBrowser, r.URL(), jobWindowTitle)
}

// dialJobPort reports whether some listener answers port on 127.0.0.1.
func dialJobPort(port int) bool {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), jobDialTimeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// openJobWindow shows u in a window titled title, or in the default
// browser when preferBrowser is set or no webview can start.
func openJobWindow(preferBrowser bool, u, title string) error {
	if window.Choose(preferBrowser, window.WebviewAvailable()) == window.Webview {
		err := window.Open(context.Background(), u, title, servermanagement.Icon, openExternal)
		if !errors.Is(err, window.ErrNoWebview) {
			return err
		}
	}
	return window.OpenInBrowser(u)
}
