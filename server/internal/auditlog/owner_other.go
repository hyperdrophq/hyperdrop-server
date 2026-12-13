//go:build !(linux || darwin)

package auditlog

import "os"

func chownFile(*os.File, int, int) error { return nil }

// matchOwner does nothing on a system the server does not run as a Unix
// service on.
func matchOwner(string, int, func(f *os.File, uid, gid int) error) error { return nil }
