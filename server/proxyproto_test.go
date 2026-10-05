package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseTrustedProxies(t *testing.T) {
	loopback := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	cases := []struct {
		in   string
		want []netip.Prefix
	}{
		{"", loopback},
		{"192.168.1.30", append(append([]netip.Prefix{}, loopback...), netip.MustParsePrefix("192.168.1.30/32"))},
		{"10.0.0.0/8, 192.168.1.30", append(append([]netip.Prefix{}, loopback...),
			netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.1.30/32"))},
		{"::ffff:192.168.1.30", append(append([]netip.Prefix{}, loopback...), netip.MustParsePrefix("192.168.1.30/32"))},
		{" , 2001:db8::/32 ,", append(append([]netip.Prefix{}, loopback...), netip.MustParsePrefix("2001:db8::/32"))},
	}
	for _, c := range cases {
		got, err := parseTrustedProxies(c.in)
		if err != nil {
			t.Fatalf("parseTrustedProxies(%q): %v", c.in, err)
		}
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("parseTrustedProxies(%q) = %v, want %v", c.in, got, c.want)
		}
	}
	for _, bad := range []string{"bogus", "10.0.0.0/8, bogus", "192.168.1.300", "10.0.0.0/33"} {
		_, err := parseTrustedProxies(bad)
		if err == nil {
			t.Errorf("parseTrustedProxies(%q) accepted a malformed entry", bad)
			continue
		}
		entry := strings.TrimSpace(bad[strings.LastIndex(bad, ",")+1:])
		if !strings.Contains(err.Error(), entry) {
			t.Errorf("parseTrustedProxies(%q) error %q does not name %q", bad, err, entry)
		}
	}
}

func TestResolveBootParsesTrustedProxies(t *testing.T) {
	env := map[string]string{"HYPERDROP_ALLOW_PRIVATE": "1", "HYPERDROP_TRUSTED_PROXIES": "192.168.1.30"}
	bc, err := resolveBoot(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if !proxyTrusted(bc.TrustedProxies, netip.MustParseAddr("192.168.1.30")) {
		t.Fatalf("TrustedProxies = %v, want 192.168.1.30 in it", bc.TrustedProxies)
	}
	env["HYPERDROP_TRUSTED_PROXIES"] = "192.168.1.30, nope"
	if _, err := resolveBoot(func(k string) string { return env[k] }); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("a malformed entry must refuse to boot naming it, got %v", err)
	}
}

func TestProxyTrustedUnmapsIPv4MappedPeers(t *testing.T) {
	trusted, _ := parseTrustedProxies("192.168.1.30")
	if !proxyTrusted(trusted, netip.MustParseAddr("::ffff:192.168.1.30")) {
		t.Fatal("an IPv4-mapped peer must match its IPv4 entry")
	}
	if !proxyTrusted(trusted, netip.MustParseAddr("::ffff:127.0.0.1")) {
		t.Fatal("IPv4-mapped loopback must be trusted")
	}
	if proxyTrusted(trusted, netip.MustParseAddr("192.168.1.31")) {
		t.Fatal("a neighbouring address must not be trusted")
	}
}

// startEchoServer serves r.RemoteAddr over a proxy-wrapped listener on
// 127.0.0.1, the same http.Server shape main uses.
func startEchoServer(t *testing.T, wrap func(net.Listener) net.Listener) (addr string, hits *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hits = new(atomic.Int32)
	srv := newServer("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, r.RemoteAddr)
	}))
	go srv.Serve(wrap(ln))
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String(), hits
}

func proxyV1(src string) []byte {
	ap := netip.MustParseAddrPort(src)
	return fmt.Appendf(nil, "PROXY TCP4 %s 127.0.0.1 %d 80\r\n", ap.Addr(), ap.Port())
}

func proxyV2(src string) []byte {
	ap := netip.MustParseAddrPort(src)
	b := []byte("\r\n\r\n\x00\r\nQUIT\n")
	b = append(b, 0x21, 0x11) // v2 PROXY, TCP over IPv4
	b = binary.BigEndian.AppendUint16(b, 12)
	a := ap.Addr().As4()
	b = append(b, a[:]...)
	b = append(b, 127, 0, 0, 1)
	b = binary.BigEndian.AppendUint16(b, ap.Port())
	b = binary.BigEndian.AppendUint16(b, 80)
	return b
}

// rawGet sends prefix then a GET over one fresh connection and answers the
// response body, or an error when the server closed the connection instead.
func rawGet(addr string, prefix []byte) (string, error) {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(append(append([]byte{}, prefix...), "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"...)); err != nil {
		return "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return string(body), err
}

func TestProxyListenerTrustedPeer(t *testing.T) {
	trusted, _ := parseTrustedProxies("")
	addr, _ := startEchoServer(t, func(ln net.Listener) net.Listener { return wrapProxyListener(ln, trusted) })

	for name, hdr := range map[string][]byte{"v2": proxyV2("203.0.113.9:4444"), "v1": proxyV1("203.0.113.9:4444")} {
		got, err := rawGet(addr, hdr)
		if err != nil || got != "203.0.113.9:4444" {
			t.Errorf("trusted %s header: got %q, %v; want 203.0.113.9:4444", name, got, err)
		}
	}
	// The health self-check and local tools dial loopback with no header.
	got, err := rawGet(addr, nil)
	if err != nil || !strings.HasPrefix(got, "127.0.0.1:") {
		t.Errorf("trusted peer without a header: got %q, %v; want 127.0.0.1:…", got, err)
	}
}

func TestProxyListenerUntrustedPeer(t *testing.T) {
	addr, hits := startEchoServer(t, func(ln net.Listener) net.Listener {
		return wrapProxyListenerWith(ln, nil, false) // loopback NOT trusted, for this test only
	})

	if got, err := rawGet(addr, proxyV2("203.0.113.9:4444")); err == nil {
		t.Errorf("untrusted peer with a v2 header was served: %q", got)
	}
	if got, err := rawGet(addr, proxyV1("203.0.113.9:4444")); err == nil {
		t.Errorf("untrusted peer with a v1 header was served: %q", got)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the handler ran %d times for a forged header", n)
	}
	got, err := rawGet(addr, nil)
	if err != nil || !strings.HasPrefix(got, "127.0.0.1:") {
		t.Errorf("untrusted peer without a header: got %q, %v; want 127.0.0.1:…", got, err)
	}
}

func TestProxyListenerSilentClientDoesNotBlockOthers(t *testing.T) {
	trusted, _ := parseTrustedProxies("")
	addr, _ := startEchoServer(t, func(ln net.Listener) net.Listener { return wrapProxyListener(ln, trusted) })

	silent, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	time.Sleep(100 * time.Millisecond) // let the server accept it first

	done := make(chan error, 1)
	go func() {
		got, err := rawGet(addr, proxyV2("203.0.113.9:4444"))
		if err == nil && got != "203.0.113.9:4444" {
			err = fmt.Errorf("got %q", got)
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a silent client blocked another client's request")
	}
}
