//go:build linux && !android

package loopbackpeer

import (
	"net"
	"os"
	"strconv"
	"strings"
)

// SameUser reports whether the loopback connection c may be answered: it
// comes from 127.0.0.1 itself, and the socket at its other end is one the
// kernel records (/proc/net/tcp, and /proc/net/tcp6 for a dual-stack socket)
// as an established socket owned by this user, or by the invoking user when
// this program runs under sudo or pkexec. A connection from any other loopback address, one owned by
// another user, one that is listed but not established (half closed), and
// one neither table lists are refused. The tables are read
// in pieces while sockets come and go, so a row that is there can be missed
// once: a second reading is taken before refusing.
//
// Under WSL a Windows browser reaches the port through the system's own
// relay, whose socket is root's or in no table here; there, and only there,
// those two are answered as well. A listed socket that is not established is
// refused there too.
func SameUser(c net.Conn) bool {
	peer, ok1 := c.RemoteAddr().(*net.TCPAddr)
	ours, ok2 := c.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 || !peer.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		return false
	}
	relayed := underWSL()
	allowed := map[int]bool{os.Getuid(): true}
	for _, name := range []string{"SUDO_UID", "PKEXEC_UID"} {
		if uid, err := strconv.Atoi(os.Getenv(name)); err == nil && os.Getuid() == 0 {
			allowed[uid] = true
		}
	}
	if relayed {
		allowed[0] = true
	}
	for range 2 {
		for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
			text, err := os.ReadFile(table)
			if err != nil {
				if table == "/proc/net/tcp" {
					return false
				}
				continue
			}
			uid, listed, ok := socketOwner(string(text), peer.Port, ours.Port)
			if ok {
				return allowed[uid]
			}
			if listed {
				return false
			}
		}
	}
	return relayed
}

// underWSL reports whether this Linux is the Windows Subsystem for Linux.
func underWSL() bool {
	if _, err := os.Stat("/proc/sys/fs/binfmt_misc/WSLInterop"); err == nil {
		return true
	}
	version, err := os.ReadFile("/proc/sys/kernel/osrelease")
	return err == nil && strings.Contains(strings.ToLower(string(version)), "microsoft")
}
