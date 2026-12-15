package loopbackpeer

import (
	"io"
	"net"
	"testing"
)

const table = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:9C40 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11 1 0 100 0 0 10 0
   1: 0100007F:D431 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1001        0 12 1 0 20 4 30 10 -1
   2: 0100007F:9C40 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 13 1 0 20 4 30 10 -1
   3: 0A00020F:D431 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 14 1 0 20 4 30 10 -1
`

func TestTheTableNamesTheConnectingSocketsOwner(t *testing.T) {
	if uid, _, ok := socketOwner(table, 0xD431, 0x9C40); !ok || uid != 1001 {
		t.Fatalf("socketOwner = %d, %v, want 1001", uid, ok)
	}
	if _, listed, ok := socketOwner(table, 0xD432, 0x9C40); ok || listed {
		t.Fatal("a socket the table does not list has an owner")
	}
	const six = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0000000000000000FFFF00000100007F:D431 0000000000000000FFFF00000100007F:9C40 01 00000000:00000000 00:00000000 00000000  1002        0 12 1 0 20 4 30 10 -1\n"
	if uid, _, ok := socketOwner(six, 0xD431, 0x9C40); !ok || uid != 1002 {
		t.Fatalf("a dual-stack socket: %d, %v, want 1002", uid, ok)
	}
	const closed = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:D431 0100007F:9C40 06 00000000:00000000 00:00000000 00000000     0        0 0 1 0 20 4 30 10 -1\n"
	if uid, listed, ok := socketOwner(closed, 0xD431, 0x9C40); ok || !listed {
		t.Fatalf("a closing socket: uid %d, listed %v, ok %v, want listed and no owner", uid, listed, ok)
	}
	if _, listed, ok := socketOwner("", 1, 2); ok || listed {
		t.Fatal("an empty table names an owner")
	}
}

// This user's own connection is answered on every system.
func TestTheListenerAnswersThisUsersConnection(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wrapped := Listener(ln)
	defer wrapped.Close()
	go func() {
		c, err := net.Dial("tcp4", ln.Addr().String())
		if err == nil {
			io.WriteString(c, "x")
			// Stays connected until the listener has answered, as a browser does.
			io.ReadAll(c)
			c.Close()
		}
	}()
	c, err := wrapped.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b := make([]byte, 1)
	if _, err := io.ReadFull(c, b); err != nil || b[0] != 'x' {
		t.Fatalf("read %q, %v", b, err)
	}
}
