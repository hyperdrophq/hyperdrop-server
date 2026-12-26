package apibase

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"hyperdrop/core/compatwindow"
)

func countingHealthServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok","version":"` + compatwindow.Contract + `"}`))
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, &conns
}

// Three commands in one process, each with its own Client, ride one
// connection: the phone pays DNS, TCP and TLS once.
func TestClientsForOneOriginShareOneConnection(t *testing.T) {
	srv, conns := countingHealthServer(t)
	for i := 0; i < 3; i++ {
		c, err := New(srv.URL, "t")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Health(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if n := conns.Load(); n != 1 {
		t.Fatalf("three clients opened %d connections, want 1", n)
	}
}

// Each Client still asks the server itself: the identity verdict is never
// shared across commands, only the connection.
func TestEachClientStillProbesHealthItself(t *testing.T) {
	var probes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			probes.Add(1)
		}
		w.Write([]byte(`{"status":"ok","version":"` + compatwindow.Contract + `","serverID":"s1"}`))
	}))
	t.Cleanup(srv.Close)
	for i := 0; i < 2; i++ {
		c, _ := New(srv.URL, "t")
		if _, err := c.ServerID(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if n := probes.Load(); n != 2 {
		t.Fatalf("two clients probed health %d times, want 2", n)
	}
}

func TestDifferentOriginsDoNotShare(t *testing.T) {
	a, _ := New("https://one.example:443", "t")
	b, _ := New("https://two.example", "t")
	if a.HTTPClient().Transport == b.HTTPClient().Transport {
		t.Fatal("two origins share one transport")
	}
	c, _ := New("HTTPS://ONE.example", "t")
	if a.HTTPClient().Transport != c.HTTPClient().Transport {
		t.Fatal("one origin spelled two ways got two transports")
	}
	d, _ := New("https://one.example:8443", "t")
	if a.HTTPClient().Transport == d.HTTPClient().Transport {
		t.Fatal("two ports of one host share one transport")
	}
	l, _ := New("https://localhost:443", "t")
	e, _ := New("http://localhost:443", "t")
	if l.HTTPClient().Transport == e.HTTPClient().Transport {
		t.Fatal("two schemes on one port share one transport")
	}
}

// A Client with an injected resolver (tests, the DNS-stale fallback's own
// tests) keeps a transport of its own.
func TestAnInjectedLookupKeepsItsOwnTransport(t *testing.T) {
	a, _ := New("https://three.example", "t")
	b, _ := New("https://three.example", "t")
	b.DNSPublicLookup = func(context.Context, string) ([]string, error) { return nil, nil }
	if a.HTTPClient().Transport == b.HTTPClient().Transport {
		t.Fatal("an injected lookup rode the shared transport")
	}
}

// A caller-supplied client (the LAN shortcut, which verifies the PUBLIC
// name over a LAN dial) is never swapped for the shared one.
func TestASuppliedClientKeepsItsTransport(t *testing.T) {
	own := &http.Transport{}
	c, _ := New("https://three.example", "t")
	c.HTTP = &http.Client{Transport: own}
	if c.HTTPClient().Transport != own {
		t.Fatal("a supplied client lost its transport")
	}
}

func TestTheDefaultClientResumesTLSSessions(t *testing.T) {
	for _, c := range []*Client{
		func() *Client { c, _ := New("https://four.example", "t"); return c }(),
		func() *Client {
			c, _ := New("https://five.example", "t")
			c.DNSPublicLookup = func(context.Context, string) ([]string, error) { return nil, nil }
			return c
		}(),
	} {
		tr := c.HTTPClient().Transport.(*http.Transport)
		if tr.TLSClientConfig == nil || tr.TLSClientConfig.ClientSessionCache == nil {
			t.Fatalf("%s: no TLS session cache", c.BaseURL)
		}
		if !tr.ForceAttemptHTTP2 {
			t.Fatalf("%s: HTTP/2 is off", c.BaseURL)
		}
		// A connection that dies while in use is found by a ping rather
		// than by every later request waiting out its own timeout.
		if tr.HTTP2 == nil || tr.HTTP2.SendPingTimeout != 15*time.Second || tr.HTTP2.PingTimeout != 5*time.Second {
			t.Fatalf("%s: HTTP/2 health check = %+v, want ping after 15s, 5s timeout", c.BaseURL, tr.HTTP2)
		}
	}
	// Two origins never share one session cache.
	a, _ := New("https://four.example", "t")
	b, _ := New("https://six.example", "t")
	if a.HTTPClient().Transport.(*http.Transport).TLSClientConfig.ClientSessionCache ==
		b.HTTPClient().Transport.(*http.Transport).TLSClientConfig.ClientSessionCache {
		t.Fatal("two origins share one TLS session cache")
	}
}

func TestOriginKey(t *testing.T) {
	for in, want := range map[string]string{
		"https://Box.Example":       "https://box.example:443",
		"https://box.example:8443/": "https://box.example:8443",
		"http://localhost:8081":     "http://localhost:8081",
		"http://10.0.0.2":           "http://10.0.0.2:80",
		"https://[::1]:8443":        "https://[::1]:8443",
	} {
		u, _ := url.Parse(in)
		if got := OriginKey(u); got != want {
			t.Errorf("OriginKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// The shared client receives with the same wide windows the server does,
// so a download (a File Provider fetch, a preview) is not held to 1 MiB
// per round trip either.
func TestTheSharedClientOpensWideReceiveWindows(t *testing.T) {
	c, _ := newDefaultHTTP(PublicLookup)
	tr := c.Transport.(*http.Transport)
	if tr.HTTP2 == nil || tr.HTTP2.MaxReceiveBufferPerConnection != h2RecvConnWindow ||
		tr.HTTP2.MaxReceiveBufferPerStream != h2RecvStreamWindow {
		t.Fatalf("HTTP2 = %+v, want %d per connection and %d per stream", tr.HTTP2, h2RecvConnWindow, h2RecvStreamWindow)
	}
	if tr.HTTP2.SendPingTimeout != h2PingAfter || tr.HTTP2.PingTimeout != h2PingTimeout {
		t.Fatalf("the health check was lost: %+v", tr.HTTP2)
	}
}
