// Package loopbackpeer tells whose process is at the other end of a loopback
// connection, so a listener on 127.0.0.1 answers this user's programs only.
// An address a local page or preview is served at can travel on a command
// line (an opener's on Linux, a converter's on Linux and macOS), which every
// user of a shared machine can read; with the listener closed to their
// connections, the address alone opens nothing for them.
package loopbackpeer

import (
	"net"
	"strconv"
	"strings"
)

// Listener wraps ln so Accept hands back only connections whose other end
// this user owns; any other is closed unread. On Windows and the phones (see
// SameUser) every connection is handed back.
func Listener(ln net.Listener) net.Listener { return &listener{ln} }

type listener struct{ net.Listener }

func (l *listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if SameUser(c) {
			return c, nil
		}
		c.Close()
	}
}

// mappedLoopback is 127.0.0.1 as /proc/net/tcp6 spells it for a dual-stack
// socket (::ffff:127.0.0.1).
const mappedLoopback = "0000000000000000FFFF00000100007F"

// socketOwner is the uid owning the loopback socket bound to peerPort and
// connected to ourPort, read from the text of /proc/net/tcp or tcp6: its
// rows are "sl local rem st tx rx tr when retrnsmt uid ...", addresses as
// "0100007F:PORT" in hex (tcp6: mappedLoopback). listed says the table holds
// that socket; ok, that it is established (state 01) and so names its owner:
// one that is closing is listed as root's or still as its creator's, and
// names nobody.
func socketOwner(table string, peerPort, ourPort int) (uid int, listed, ok bool) {
	port := func(field string) int {
		addr, p, found := strings.Cut(field, ":")
		if !found || (addr != "0100007F" && addr != mappedLoopback) {
			return -1
		}
		n, err := strconv.ParseUint(p, 16, 16)
		if err != nil {
			return -1
		}
		return int(n)
	}
	for i, row := range strings.Split(table, "\n") {
		f := strings.Fields(row)
		if i == 0 || len(f) < 8 || port(f[1]) != peerPort || port(f[2]) != ourPort {
			continue
		}
		if f[3] != "01" {
			return 0, true, false
		}
		n, err := strconv.Atoi(f[7])
		if err != nil {
			return 0, true, false
		}
		return n, true, true
	}
	return 0, false, false
}
