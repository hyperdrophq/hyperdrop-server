package outbound

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestPublic(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1111": true,
		"127.0.0.1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "224.0.0.1": false, "0.0.0.0": false,
		"::1": false, "fe80::1": false, "fc00::1": false, "::": false, "ff02::1": false,
		"::ffff:10.0.0.1": false, "::ffff:8.8.8.8": true,
	} {
		if got := Public(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Public(%s) = %v, want %v", addr, got, want)
		}
	}
}

// Every transition, reserved, documentation and benchmarking range is
// refused whole, whatever address it embeds; a public neighbour just outside
// one is not.
func TestReservedRangesAreRefused(t *testing.T) {
	for _, addr := range []string{
		"64:ff9b::808:808", "64:ff9b::a00:1", "64:ff9b:1::1", "64:ff9b:1:ffff::1",
		"2002:808:808::1", "2002:a00:1::1", "2001::1", "2001:0:ffff::1",
		"::808:808", "::a00:1", "0.1.2.3", "0.255.255.255", "255.255.255.255",
		"fec0::1", "feff::1", "198.18.0.1", "198.19.255.255",
		"192.0.2.1", "198.51.100.1", "203.0.113.1", "2001:db8::1", "2001:db8:ffff::1",
		"192.0.0.1", "192.0.0.255", "240.0.0.1", "254.255.255.255",
		"100::1", "100::ffff:ffff:ffff:ffff",
		"::ffff:198.18.0.1", "::ffff:0.1.2.3",
		"::ffff:0:a9fe:a9fe", "::ffff:0:808:808", "::ffff:0:0:0", "::ffff:0:ffff:ffff",
		"2001:10::1", "2001:1f:ffff::1", "2001:20::1", "2001:2f:ffff:ffff::1",
	} {
		if Public(netip.MustParseAddr(addr)) {
			t.Errorf("Public(%s) = true, want refused", addr)
		}
	}
	for _, addr := range []string{
		"198.17.255.255", "198.20.0.1", "192.0.3.1", "198.51.101.1", "203.0.114.1", "192.0.1.255",
		"1.0.0.1", "2001:4860:4860::8888", "2003::1", "64:ff9a::1",
		"64:ff9b:2::1", "2001:1::1", "2001:db9::1", "fbff::1", "100:0:0:1::1", "::1:0:0:1",
		"::ffff:1:808:808", "::fffe:ffff:808:808", "2001:f:ffff::1", "2001:30::1",
	} {
		if !Public(netip.MustParseAddr(addr)) {
			t.Errorf("Public(%s) = false, want public", addr)
		}
	}
}

// resolverTo answers every name with addrs.
func resolverTo(addrs ...string) func(context.Context, string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, a := range addrs {
		out = append(out, netip.MustParseAddr(a))
	}
	return func(context.Context, string) ([]netip.Addr, error) { return out, nil }
}

// tlsServer starts a TLS test server and answers it with a client that
// trusts its certificate under the policy p, plus the address of the server
// and the count of requests it saw.
func tlsServer(t *testing.T, p Policy, h http.Handler) (*http.Client, string, *atomic.Int32) {
	t.Helper()
	var seen atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c := newClient(p, &tls.Config{RootCAs: pool, ServerName: "example.com"}, Timeout)
	return c, srv.Listener.Addr().String(), &seen
}

func port(t *testing.T, hostport string) string {
	t.Helper()
	_, p, err := net.SplitHostPort(hostport)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func ok(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }

func TestHTTPIsRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(ok))
	defer srv.Close()
	c := New(Policy{Resolver: resolverTo("8.8.8.8")})
	_, err := c.Get("http://idp.test:" + port(t, srv.Listener.Addr().String()) + "/")
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("err = %v, want ErrRefused", err)
	}
}

func TestAPrivateAddressIsRefused(t *testing.T) {
	c, addr, seen := tlsServer(t, Policy{Resolver: resolverTo("127.0.0.1")}, http.HandlerFunc(ok))
	_, err := c.Get("https://idp.test:" + port(t, addr) + "/")
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("err = %v, want ErrRefused", err)
	}
	if seen.Load() != 0 {
		t.Fatal("the server saw a request")
	}
	if _, err := c.Get("https://127.0.0.1:" + port(t, addr) + "/"); !errors.Is(err, ErrRefused) {
		t.Fatalf("literal: err = %v, want ErrRefused", err)
	}
}

func TestAListedHostMayBePrivate(t *testing.T) {
	c, addr, _ := tlsServer(t, Policy{PrivateHosts: []string{"idp.test"}, Resolver: resolverTo("127.0.0.1")}, http.HandlerFunc(ok))
	resp, err := c.Get("https://IDP.test:" + port(t, addr) + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if _, err := c.Get("https://other.test:" + port(t, addr) + "/"); !errors.Is(err, ErrRefused) {
		t.Fatalf("an unlisted name: err = %v, want ErrRefused", err)
	}
}

func TestOnlyAllowedAddressesAreDialled(t *testing.T) {
	c, addr, seen := tlsServer(t, Policy{Resolver: resolverTo("10.0.0.1", "127.0.0.1")}, http.HandlerFunc(ok))
	if _, err := c.Get("https://idp.test:" + port(t, addr) + "/"); !errors.Is(err, ErrRefused) {
		t.Fatalf("unlisted: err = %v, want ErrRefused", err)
	}
	if seen.Load() != 0 {
		t.Fatal("the server saw a request")
	}
	c, addr, _ = tlsServer(t, Policy{PrivateHosts: []string{"idp.test"}, Resolver: resolverTo("127.0.0.1", "10.0.0.1")}, http.HandlerFunc(ok))
	resp, err := c.Get("https://idp.test:" + port(t, addr) + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func TestRedirects(t *testing.T) {
	var hops atomic.Int32
	var target string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/chain":
			n := hops.Add(1)
			if n <= 4 {
				http.Redirect(w, r, "/chain", http.StatusFound)
				return
			}
			io.WriteString(w, "end")
		case "/plain":
			http.Redirect(w, r, "http://idp.test/x", http.StatusFound)
		case "/private":
			http.Redirect(w, r, target, http.StatusFound)
		default:
			io.WriteString(w, "ok")
		}
	})
	p := Policy{PrivateHosts: []string{"idp.test"}, Resolver: func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "evil.test" {
			return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}}
	c, addr, _ := tlsServer(t, p, h)
	base := "https://idp.test:" + port(t, addr)

	hops.Store(0)
	// The first request plus three followed redirects end at the fourth answer.
	resp, err := c.Get(base + "/chain")
	if err == nil {
		resp.Body.Close()
		t.Fatal("a fourth redirect was followed")
	}
	if got := hops.Load(); got != 4 {
		t.Fatalf("answers seen = %d, want 4", got)
	}
	if _, err := c.Get(base + "/plain"); !errors.Is(err, ErrRefused) {
		t.Fatalf("http hop: err = %v, want ErrRefused", err)
	}
	target = "https://evil.test:" + port(t, addr) + "/"
	if _, err := c.Get(base + "/private"); !errors.Is(err, ErrRefused) {
		t.Fatalf("private hop: err = %v, want ErrRefused", err)
	}
}

func TestThreeHopsAreFollowed(t *testing.T) {
	var hops atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hops.Add(1) <= 3 {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		io.WriteString(w, "end")
	})
	c, addr, _ := tlsServer(t, Policy{PrivateHosts: []string{"idp.test"}, Resolver: resolverTo("127.0.0.1")}, h)
	resp, err := c.Get("https://idp.test:" + port(t, addr) + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func TestALongAnswerFails(t *testing.T) {
	c, addr, _ := tlsServer(t, Policy{PrivateHosts: []string{"idp.test"}, Resolver: resolverTo("127.0.0.1")},
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write(make([]byte, MaxBody+1))
		}))
	resp, err := c.Get("https://idp.test:" + port(t, addr) + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Fatal("a body past MaxBody was read whole")
	}
}

func TestAnAnswerOfMaxBodyIsRead(t *testing.T) {
	c, addr, _ := tlsServer(t, Policy{PrivateHosts: []string{"idp.test"}, Resolver: resolverTo("127.0.0.1")},
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write(make([]byte, MaxBody))
		}))
	resp, err := c.Get("https://idp.test:" + port(t, addr) + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || len(b) != MaxBody {
		t.Fatalf("read %d bytes, err %v", len(b), err)
	}
}

func TestASlowAnswerFails(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	c := newClient(Policy{AllowPrivate: true}, nil, 100*time.Millisecond)
	if _, err := c.Get(srv.URL); err == nil {
		t.Fatal("a slow answer was waited for")
	}
	if Timeout != 5*time.Second {
		t.Fatalf("Timeout = %v", Timeout)
	}
}

func TestAllowPrivate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(ok))
	defer srv.Close()
	resp, err := New(Policy{AllowPrivate: true}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

// A policy's RootCAs are the certificates a server's chain must lead to: a
// test server's own certificate is refused without them and taken with them,
// the rest of the policy still applying.
func TestRootCAs(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(ok))
	defer srv.Close()
	var unverified *tls.CertificateVerificationError
	if _, err := New(Policy{AllowPrivate: true}).Get(srv.URL); !errors.As(err, &unverified) {
		t.Fatalf("a certificate no root vouches for: err = %v, want a certificate verification error", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	resp, err := New(Policy{AllowPrivate: true, RootCAs: pool}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if _, err := New(Policy{RootCAs: pool}).Get(srv.URL); !errors.Is(err, ErrRefused) {
		t.Fatalf("a loopback address under a strict policy: err = %v, want ErrRefused", err)
	}
}

func TestPolicyFromEnv(t *testing.T) {
	p := PolicyFromEnv(func(k string) string {
		if k == "HYPERDROP_LOGIN_PRIVATE_HOSTS" {
			return " Keycloak.lan , sso.corp "
		}
		return ""
	})
	if !slices.Equal(p.PrivateHosts, []string{"keycloak.lan", "sso.corp"}) || p.AllowPrivate {
		t.Fatalf("policy = %+v", p)
	}
	p = PolicyFromEnv(func(k string) string {
		if k == "HYPERDROP_ALLOW_PRIVATE" {
			return "1"
		}
		return ""
	})
	if !p.AllowPrivate || len(p.PrivateHosts) != 0 {
		t.Fatalf("policy = %+v", p)
	}
}

// An address a client takes names a scheme its policy takes: https, and
// http too on a development policy; a client New did not make takes https
// alone, and an address with no host none.
func TestSchemeAllowed(t *testing.T) {
	strict, dev := New(Policy{}), New(Policy{AllowPrivate: true})
	for _, c := range []struct {
		hc   *http.Client
		url  string
		want bool
	}{
		{strict, "https://idp.example/authorize", true},
		{strict, "http://idp.example/authorize", false},
		{strict, "javascript:alert(1)", false},
		{strict, "data:text/html,x", false},
		{strict, "https:///authorize", false},
		{strict, "//idp.example/authorize", false},
		{dev, "http://127.0.0.1:8080/authorize", true},
		{dev, "https://idp.example/authorize", true},
		{dev, "javascript:alert(1)", false},
		{&http.Client{Transport: wrapped{dev.Transport}}, "http://127.0.0.1:8080/authorize", true},
		{&http.Client{Transport: wrapped{strict.Transport}}, "http://idp.example/authorize", false},
		{http.DefaultClient, "https://idp.example/authorize", true},
		{http.DefaultClient, "http://idp.example/authorize", false},
	} {
		if got := SchemeAllowed(c.hc, c.url); got != c.want {
			t.Errorf("SchemeAllowed(%q) = %v, want %v", c.url, got, c.want)
		}
	}
}

// wrapped is a transport over another that names it by Unwrap.
type wrapped struct{ next http.RoundTripper }

func (w wrapped) Unwrap() http.RoundTripper                         { return w.next }
func (w wrapped) RoundTrip(r *http.Request) (*http.Response, error) { return w.next.RoundTrip(r) }

// A dial attempt takes an equal share of the time left among the addresses
// left, never less than minAttempt unless the deadline is sooner.
func TestAttemptDeadline(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		left     time.Duration
		addrs    int
		wantTook time.Duration
	}{
		{5 * time.Second, 1, 5 * time.Second},
		{5 * time.Second, 2, 2500 * time.Millisecond},
		{5 * time.Second, 10, minAttempt},
		{500 * time.Millisecond, 3, 500 * time.Millisecond},
		{0, 2, 0},
	} {
		if got := attemptDeadline(now, now.Add(c.left), c.addrs).Sub(now); got != c.wantTook {
			t.Errorf("%v left among %d addresses: an attempt takes %v, want %v", c.left, c.addrs, got, c.wantTook)
		}
	}
}

// An address that never answers takes its share of the time, and the next
// address is dialled within the request's limit.
func TestASilentAddressLeavesTimeForTheNext(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(ok))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	real := dialAddress
	t.Cleanup(func() { dialAddress = real })
	dialAddress = func(ctx context.Context, network, address string) (net.Conn, error) {
		if host, _, _ := net.SplitHostPort(address); host == "10.0.0.9" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return real(ctx, network, address)
	}
	p := Policy{PrivateHosts: []string{"idp.test"}, Resolver: resolverTo("10.0.0.9", "127.0.0.1")}
	c := newClient(p, &tls.Config{RootCAs: pool, ServerName: "example.com"}, 2*time.Second)
	resp, err := c.Get("https://idp.test:" + port(t, srv.Listener.Addr().String()) + "/")
	if err != nil {
		t.Fatalf("the second address was not reached: %v", err)
	}
	resp.Body.Close()
}

// Under WithMaxBody a request reads up to its limit in place of MaxBody;
// without it the limit stays MaxBody.
func TestWithMaxBody(t *testing.T) {
	var size atomic.Int64
	c, addr, _ := tlsServer(t, Policy{PrivateHosts: []string{"idp.test"}, Resolver: resolverTo("127.0.0.1")},
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write(make([]byte, size.Load()))
		}))
	read := func(ctx context.Context) (int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://idp.test:"+port(t, addr)+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return len(b), err
	}
	wide := WithMaxBody(context.Background(), 2<<20)

	size.Store(2 << 20)
	if n, err := read(wide); err != nil || n != 2<<20 {
		t.Fatalf("2 MiB under WithMaxBody: read %d bytes, err %v", n, err)
	}
	size.Store(2<<20 + 1)
	if _, err := read(wide); err == nil {
		t.Fatal("2 MiB + 1 under WithMaxBody was read whole")
	}
	size.Store(MaxBody + 1)
	if _, err := read(context.Background()); err == nil {
		t.Fatal("1 MiB + 1 without WithMaxBody was read whole")
	}
}
