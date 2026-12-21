//go:build darwin && !ios

package loopbackpeer

import (
	"encoding/binary"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// The proc_info system call and the parts of <sys/proc_info.h> read here.
const (
	sysProcInfo = 336

	callListPIDs  = 1
	callPIDInfo   = 2
	callPIDFDInfo = 3

	procUIDOnly       = 4 // proc_listpids: the processes of one user
	pidListFDs        = 1 // proc_pidinfo: a process's open files
	pidFDSocketInfo   = 3 // proc_pidfdinfo: one socket
	fdTypeSocket      = 2
	fdInfoSize        = 8   // struct proc_fdinfo: fd, then its type
	socketInfoSize    = 792 // struct socket_fdinfo
	socketKindOffset  = 256 // soi_kind
	socketKindTCP     = 2
	foreignPortOffset = 264 // insi_fport, network byte order
	localPortOffset   = 268 // insi_lport, network byte order
	foreignAddrOffset = 308 // insi_faddr as IPv4
)

// procInfo is one proc_info call; n is the bytes it wrote into buf.
func procInfo(call, pid, flavor int, arg uint64, buf []byte) (n int, ok bool) {
	if len(buf) == 0 {
		return 0, false
	}
	r, _, errno := syscall.Syscall6(sysProcInfo, uintptr(call), uintptr(pid), uintptr(flavor),
		uintptr(arg), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return 0, false
	}
	return int(r), true
}

// userPIDs lists the processes uid runs.
func userPIDs(uid int) []int {
	buf := make([]byte, 4*4096)
	n, ok := procInfo(callListPIDs, procUIDOnly, uid, 0, buf)
	if !ok {
		return nil
	}
	pids := make([]int, 0, n/4)
	for i := 0; i+4 <= n; i += 4 {
		if pid := int(int32(binary.LittleEndian.Uint32(buf[i:]))); pid > 0 {
			pids = append(pids, pid)
		}
	}
	return pids
}

// holdsSocket reports whether pid holds the TCP socket bound to peerPort and
// connected to 127.0.0.1:ourPort; read says its files could be listed at all.
func holdsSocket(pid, peerPort, ourPort int) (holds, read bool) {
	fds := make([]byte, fdInfoSize*4096)
	n, ok := procInfo(callPIDInfo, pid, pidListFDs, 0, fds)
	if !ok {
		return false, false
	}
	info := make([]byte, socketInfoSize)
	for i := 0; i+fdInfoSize <= n; i += fdInfoSize {
		if binary.LittleEndian.Uint32(fds[i+4:]) != fdTypeSocket {
			continue
		}
		fd := binary.LittleEndian.Uint32(fds[i:])
		if got, ok := procInfo(callPIDFDInfo, pid, pidFDSocketInfo, uint64(fd), info); !ok || got < socketInfoSize {
			continue
		}
		if binary.LittleEndian.Uint32(info[socketKindOffset:]) == socketKindTCP &&
			int(binary.BigEndian.Uint16(info[localPortOffset:])) == peerPort &&
			int(binary.BigEndian.Uint16(info[foreignPortOffset:])) == ourPort &&
			net.IP(info[foreignAddrOffset:foreignAddrOffset+4]).Equal(net.IPv4(127, 0, 0, 1)) {
			return true, true
		}
	}
	return false, true
}

// lastHolder is the process the last answered connection came from: a
// player or a browser connects many times, so it is looked at first.
var lastHolder atomic.Int64

// amongUsersProcesses reports whether a process of one of uids holds the
// socket at the other end; judged says at least one process other than this
// one could be looked into, without which nothing can be told.
func amongUsersProcesses(uids []int, peerPort, ourPort int) (found, judged bool) {
	self := os.Getpid()
	if last := int(lastHolder.Load()); last > 0 {
		if holds, _ := holdsSocket(last, peerPort, ourPort); holds {
			return true, true
		}
	}
	for _, uid := range uids {
		for _, pid := range userPIDs(uid) {
			holds, read := holdsSocket(pid, peerPort, ourPort)
			if holds {
				lastHolder.Store(int64(pid))
				return true, true
			}
			judged = judged || (read && pid != self)
		}
	}
	return false, judged
}

// canJudge is whether this system's answers are understood: a socket this
// process opens to itself is found where the system says it is.
var canJudge = sync.OnceValue(func() bool {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return false
	}
	defer ln.Close()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		return false
	}
	defer c.Close()
	holds, _ := holdsSocket(os.Getpid(), c.LocalAddr().(*net.TCPAddr).Port, ln.Addr().(*net.TCPAddr).Port)
	return holds
})

// SameUser reports whether the loopback connection c may be answered: it
// comes from 127.0.0.1, and the socket at its other end is held by a process
// of this user, or of the invoking user when this program runs under sudo.
// The address of a preview reaches a converter on its command line, which
// other users of a shared Mac can read; a process of theirs is not among
// this user's, so its connection is refused. macOS shows a process only its
// own user's processes' sockets, so the peer is looked for among those (two
// readings before refusing, since files open and close meanwhile). Where the
// system's answers cannot be read at all (the self check fails, or no other
// process can be looked into, as inside a sandbox), every loopback
// connection is answered.
func SameUser(c net.Conn) bool {
	peer, ok1 := c.RemoteAddr().(*net.TCPAddr)
	ours, ok2 := c.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 || !peer.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		return false
	}
	if !canJudge() {
		return true
	}
	uids := []int{os.Getuid()}
	if uid, err := strconv.Atoi(os.Getenv("SUDO_UID")); err == nil && os.Getuid() == 0 {
		uids = append(uids, uid)
	}
	for range 2 {
		found, judged := amongUsersProcesses(uids, peer.Port, ours.Port)
		if found || !judged {
			return true
		}
	}
	return false
}
