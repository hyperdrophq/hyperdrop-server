//go:build !linux || android

package loopbackpeer

import "net"

// SameUser is true off Linux: on macOS the address is handed to the opener
// on standard input (agents.darwinOpener), Windows shows no user another
// user's command lines, and on a phone the address is handed to no command
// line at all.
func SameUser(net.Conn) bool { return true }
