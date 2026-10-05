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
	P := netip.MustParsePrefix
	cases := []struct {
		in   string
		want []netip.Prefix
	}{
		{"", nil},
		{"192.168.1.30", []netip.Prefix{P("192.168.1.30/32")}},
		{"10.0.0.0/8, 192.168.1.30", []netip.Prefix{P("10.0.0.0/8"), P("192.168.1.30/32")}},
		{"::ffff:192.168.1.30", []netip.Prefix{P("192.168.1.30/32")}},
		{"::ffff:10.0.0.0/104", []netip.Prefix{P("10.0.0.0/8")}},
		{" , 2001:db8::/32 ,", []netip.Prefix{P("2001:db8::/32")}},
		{"127.0.0.1, ::1", []netip.Prefix{P("127.0.0.1/32"), P("::1/128")}},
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
	for _, bad := range []string{"bogus", "10.0.0.0/8, bogus", "192.168.1.300", "10.0.0.0/33", "fe80::1%en0"} {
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
	// A catch-all lets anyone forge an address, however it is spelled.
	for _, all := range []string{"0.0.0.0/0", "::/0", "::ffff:0:0/96", "10.0.0.0/8, 0.0.0.0/0"} {
		_, err := parseTrustedProxies(all)
		entry := strings.TrimSpace(all[strings.LastIndex(all, ",")+1:])
		if err == nil || !strings.Contains(err.Error(), entry) || !strings.Contains(err.Error(), "every address") {
			t.Errorf("parseTrustedProxies(%q) = %v, want a refusal naming %q", all, err, entry)
		}
	}
}

func TestResolveBootParsesTrustedProxies(t *testing.T) {
	env := map[string]string{"HYPERDROP_ALLOW_PRIVATE": "1"}
	bc, err := resolveBoot(func(k string) string { return env[k] })
	if err != nil || len(bc.TrustedProxies) != 0 {
		t.Fatalf("unset variable: TrustedProxies = %v, %v; want none (PROXY protocol off)", bc.TrustedProxies, err)
	}
	env["HYPERDROP_TRUSTED_PROXIES"] = "192.168.1.30"
	bc, err = resolveBoot(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if !proxyTrusted(bc.TrustedProxies, netip.MustParseAddr("192.168.1.30")) {
		t.Fatalf("TrustedProxies = %v, want 192.168.1.30 in it", bc.TrustedProxies)
	}
	for _, bad := range []string{"192.168.1.30, nope", "0.0.0.0/0"} {
		env["HYPERDROP_TRUSTED_PROXIES"] = bad
		entry := strings.TrimSpace(bad[strings.LastIndex(bad, ",")+1:])
		if _, err := resolveBoot(func(k string) string { return env[k] }); err == nil || !strings.Contains(err.Error(), entry) {
			t.Fatalf("%q must refuse to boot naming %q, got %v", bad, entry, err)
		}
	}
}

func TestProxyTrustedUnmapsAndTrustsNothingImplicitly(t *testing.T) {
	trusted, _ := parseTrustedProxies("192.168.1.30")
	if !proxyTrusted(trusted, netip.MustParseAddr("::ffff:192.168.1.30")) {
		t.Fatal("an IPv4-mapped peer must match its IPv4 entry")
	}
	if proxyTrusted(trusted, netip.MustParseAddr("192.168.1.31")) {
		t.Fatal("a neighbouring address must not be trusted")
	}
	for _, lo := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1"} {
		if proxyTrusted(trusted, netip.MustParseAddr(lo)) {
			t.Fatalf("%s is trusted without being listed", lo)
		}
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

// proxyV2Local is a v2 LOCAL header (a proxy's own health check).
func proxyV2Local() []byte {
	b := []byte("\r\n\r\n\x00\r\nQUIT\n")
	return append(b, 0x20, 0x00, 0x00, 0x00)
}

// proxyV2Unix is a v2 PROXY header whose source is an AF_UNIX socket.
func proxyV2Unix() []byte {
	b := []byte("\r\n\r\n\x00\r\nQUIT\n")
	b = append(b, 0x21, 0x31) // v2 PROXY, UNIX stream
	b = binary.BigEndian.AppendUint16(b, 216)
	src := make([]byte, 108)
	copy(src, "/tmp/forged.sock")
	return append(append(b, src...), make([]byte, 108)...)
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

func listed(t *testing.T, s string) func(net.Listener) net.Listener {
	trusted, err := parseTrustedProxies(s)
	if err != nil {
		t.Fatal(err)
	}
	return func(ln net.Listener) net.Listener { return wrapProxyListener(ln, trusted) }
}

func TestProxyListenerListedPeer(t *testing.T) {
	addr, hits := startEchoServer(t, listed(t, "127.0.0.1"))

	for name, hdr := range map[string][]byte{"v2": proxyV2("203.0.113.9:4444"), "v1": proxyV1("203.0.113.9:4444")} {
		got, err := rawGet(addr, hdr)
		if err != nil || got != "203.0.113.9:4444" {
			t.Errorf("listed peer, %s header: got %q, %v; want 203.0.113.9:4444", name, got, err)
		}
	}
	// A LOCAL header carries no client: the address is the proxy's own.
	if got, err := rawGet(addr, proxyV2Local()); err != nil || !strings.HasPrefix(got, "127.0.0.1:") {
		t.Errorf("listed peer, LOCAL header: got %q, %v; want 127.0.0.1:…", got, err)
	}
	before := hits.Load()
	// A listed proxy that forgot send-proxy-v2 must fail loudly, or a
	// client's own leading header would be believed through it.
	if got, err := rawGet(addr, nil); err == nil {
		t.Errorf("listed peer without a header was served: %q", got)
	}
	// A non-TCP source would make RemoteAddr a socket path.
	if got, err := rawGet(addr, proxyV2Unix()); err == nil {
		t.Errorf("listed peer, AF_UNIX source was served: %q", got)
	}
	if got, err := rawGet(addr, []byte("PROXY UNKNOWN\r\n")); err == nil {
		t.Errorf("listed peer, PROXY UNKNOWN was served: %q", got)
	}
	if n := hits.Load() - before; n != 0 {
		t.Fatalf("the handler ran %d times for refused connections", n)
	}
}

func TestProxyListenerUnlistedPeer(t *testing.T) {
	// Loopback is NOT trusted unless listed: dial from 127.0.0.1 against a
	// list that names someone else.
	addr, hits := startEchoServer(t, listed(t, "192.0.2.1"))

	if got, err := rawGet(addr, proxyV2("203.0.113.9:4444")); err == nil {
		t.Errorf("unlisted peer with a v2 header was served: %q", got)
	}
	if got, err := rawGet(addr, proxyV1("203.0.113.9:4444")); err == nil {
		t.Errorf("unlisted peer with a v1 header was served: %q", got)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the handler ran %d times for a forged header", n)
	}
	got, err := rawGet(addr, nil)
	if err != nil || !strings.HasPrefix(got, "127.0.0.1:") {
		t.Errorf("unlisted peer without a header: got %q, %v; want 127.0.0.1:…", got, err)
	}
}

func TestProxyListenerOffWhenNothingIsListed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if wrapProxyListener(ln, nil) != ln {
		t.Fatal("an empty list must leave the listener unwrapped")
	}
	addr, hits := startEchoServer(t, listed(t, ""))
	if got, err := rawGet(addr, proxyV2("203.0.113.9:4444")); err == nil && strings.HasPrefix(got, "203.0.113.9") {
		t.Fatalf("a header changed the address with PROXY protocol off: %q", got)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the handler ran %d times for a header-prefixed request", n)
	}
	if got, err := rawGet(addr, nil); err != nil || !strings.HasPrefix(got, "127.0.0.1:") {
		t.Errorf("no header: got %q, %v; want 127.0.0.1:…", got, err)
	}
}

func TestProxyListenerSilentClientDoesNotBlockOthers(t *testing.T) {
	addr, _ := startEchoServer(t, listed(t, "127.0.0.1"))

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
