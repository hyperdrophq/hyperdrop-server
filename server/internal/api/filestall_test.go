package api

import (
	"bufio"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A reader of /view, /download or /site that stops taking bytes is dropped
// once one chunk has waited fileStallTimeout on it, rather than holding the
// connection and the open file for as long as it stays connected.
func TestFileRoutesDropAStalledReader(t *testing.T) {
	saved := fileStallTimeout
	fileStallTimeout = 300 * time.Millisecond
	t.Cleanup(func() { fileStallTimeout = saved })

	h := newTestAPI(t)
	// Far more than the loopback socket buffers hold, so the response blocks
	// on the client rather than finishing into the kernel.
	const size = 32 << 20
	id, slugs := shareWithFiles(t, h, "big", map[string]string{
		"big.bin": strings.Repeat("x", size),
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	for _, path := range []string{
		"/download/" + id + "/" + slugs["big.bin"],
		"/view/" + id + "/" + slugs["big.bin"],
		"/site/" + id + "/big.bin",
	} {
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetReadBuffer(4096)
		}
		if _, err := io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil || !strings.Contains(line, "200") {
			t.Fatalf("%s: status line = %q, %v", path, line, err)
		}
		// Nothing more is read for several stall timeouts; then whatever the
		// server sent before it gave up is drained.
		time.Sleep(5 * fileStallTimeout)
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		got, _ := io.Copy(io.Discard, br)
		if got >= size {
			t.Fatalf("%s: the stalled reader was sent all %d bytes, want it dropped", path, got)
		}
	}
}
