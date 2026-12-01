//go:build darwin && !ios

package loopbackpeer

import (
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

func TestTheSystemsAnswersAreUnderstood(t *testing.T) {
	if !canJudge() {
		t.Fatal("this macOS's socket records are not where the check reads them")
	}
}

// A connection from another process of this user is found among this user's
// processes, and a socket nobody of this user holds is not.
func TestAPeerIsFoundAmongThisUsersProcesses(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	nc := exec.Command("/usr/bin/nc", "127.0.0.1", strconv.Itoa(port))
	stdin, _ := nc.StdinPipe()
	if err := nc.Start(); err != nil {
		t.Skip("no nc to connect from")
	}
	defer func() { stdin.Close(); nc.Process.Kill(); nc.Wait() }()
	ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !SameUser(c) {
		t.Fatal("this user's own program was refused")
	}
	if int(lastHolder.Load()) != nc.Process.Pid {
		t.Fatalf("the peer was found in process %d, want %d", lastHolder.Load(), nc.Process.Pid)
	}
	peer := c.RemoteAddr().(*net.TCPAddr).Port
	if found, judged := amongUsersProcesses([]int{os.Getuid()}, peer, port); !found || !judged {
		t.Fatalf("found=%v judged=%v", found, judged)
	}
	lastHolder.Store(0)
	// The same ports seen from the other side name no socket: the listening
	// end is bound to port, not to peer.
	if found, judged := amongUsersProcesses([]int{os.Getuid()}, port+1, peer); found || !judged {
		t.Fatalf("a socket nobody holds: found=%v judged=%v", found, judged)
	}
}

func BenchmarkSameUser(b *testing.B) {
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer ln.Close()
	go net.Dial("tcp4", ln.Addr().String())
	c, _ := ln.Accept()
	defer c.Close()
	for b.Loop() {
		lastHolder.Store(0)
		SameUser(c)
	}
}
