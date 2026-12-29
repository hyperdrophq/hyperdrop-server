//go:build (!linux && !darwin) || android || ios

package loopbackpeer

import "net"

// SameUser is true on Windows, which shows no user another user's command
// lines, and on a phone, where the address is handed to no command line at
// all.
func SameUser(net.Conn) bool { return true }
