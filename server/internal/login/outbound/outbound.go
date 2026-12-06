// Package outbound is the one HTTP client company-login code fetches a
// provider's documents with. An administrator types the provider's address
// and the documents fetched from it name further addresses, so the client
// refuses to reach the server's own network: it takes https only, resolves
// each host itself, keeps only public addresses and dials the addresses it
// checked.
package outbound

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const (
	// Timeout bounds a whole request, its redirects and the reading of its body.
	Timeout = 5 * time.Second
	// MaxBody is the most bytes a response body yields before reading fails.
	MaxBody = 1 << 20
	// MaxRedirects is the most redirects a request follows.
	MaxRedirects = 3
)

// ErrRefused is the error of a request the address rule refuses.
var ErrRefused = errors.New("outbound: the address is not allowed")

// Policy is which addresses the client may reach.
type Policy struct {
	// PrivateHosts are host names, matched exactly and without case or port,
	// that may resolve to a private address.
	PrivateHosts []string
	// AllowPrivate is for development: no address is refused and http is taken.
	AllowPrivate bool
	// Resolver answers a host's addresses; nil is the system's resolver.
	Resolver func(ctx context.Context, host string) ([]netip.Addr, error)
}

// PolicyFromEnv reads HYPERDROP_LOGIN_PRIVATE_HOSTS (comma-separated host
// names) and HYPERDROP_ALLOW_PRIVATE (1).
func PolicyFromEnv(getenv func(string) string) Policy {
	var p Policy
	for _, h := range strings.Split(getenv("HYPERDROP_LOGIN_PRIVATE_HOSTS"), ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			p.PrivateHosts = append(p.PrivateHosts, h)
		}
	}
	p.AllowPrivate = getenv("HYPERDROP_ALLOW_PRIVATE") == "1"
	return p
}

// cgnat is the shared address space 100.64.0.0/10.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Public reports whether a is an address on the public internet: not
// loopback, private, link-local, shared (100.64.0.0/10), multicast or
// unspecified. An IPv4-mapped IPv6 address is judged as its IPv4 address.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	switch {
	case !a.IsValid(), a.IsLoopback(), a.IsPrivate(), a.IsLinkLocalUnicast(),
		a.IsLinkLocalMulticast(), a.IsMulticast(), a.IsUnspecified(), cgnat.Contains(a):
		return false
	}
	return true
}

// New answers a client that applies p to every request and redirect.
func New(p Policy) *http.Client {
	return newClient(p, nil, Timeout)
}

// newClient is New with the TLS configuration and timeout a test sets.
func newClient(p Policy, tlsConfig *tls.Config, timeout time.Duration) *http.Client {
	private := map[string]bool{}
	for _, h := range p.PrivateHosts {
		private[strings.ToLower(h)] = true
	}
	resolve := p.Resolver
	if resolve == nil {
		resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	var d net.Dialer
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		var addrs []netip.Addr
		if lit, err := netip.ParseAddr(host); err == nil {
			addrs = []netip.Addr{lit}
		} else if addrs, err = resolve(ctx, host); err != nil {
			return nil, err
		}
		var allowed []netip.Addr
		for _, a := range addrs {
			if p.AllowPrivate || private[strings.ToLower(host)] || Public(a) {
				allowed = append(allowed, a)
			}
		}
		if len(allowed) == 0 {
			return nil, fmt.Errorf("%w: %s", ErrRefused, host)
		}
		var last error
		for _, a := range allowed {
			c, err := d.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dial,
		TLSClientConfig:       tlsConfig,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	return &http.Client{
		Transport: &guard{next: transport, allowHTTP: p.AllowPrivate},
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > MaxRedirects {
				return fmt.Errorf("outbound: more than %d redirects", MaxRedirects)
			}
			return nil
		},
	}
}

// guard refuses a URL the policy takes no scheme of and limits each body.
type guard struct {
	next      http.RoundTripper
	allowHTTP bool
}

func (g *guard) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" && !(g.allowHTTP && req.URL.Scheme == "http") {
		return nil, fmt.Errorf("%w: %s", ErrRefused, req.URL.Scheme)
	}
	resp, err := g.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body = &limited{body: resp.Body, left: MaxBody}
	return resp, nil
}

// limited yields at most left bytes and then fails.
type limited struct {
	body io.ReadCloser
	left int64
}

var errTooLong = errors.New("outbound: the answer is longer than the limit")

func (l *limited) Read(b []byte) (int, error) {
	if l.left < 0 {
		return 0, errTooLong
	}
	// One byte past the limit is read to tell an answer of exactly MaxBody
	// from a longer one.
	if int64(len(b)) > l.left+1 {
		b = b[:l.left+1]
	}
	n, err := l.body.Read(b)
	if int64(n) > l.left {
		n = int(l.left)
		l.left = -1
		return n, errTooLong
	}
	l.left -= int64(n)
	return n, err
}

func (l *limited) Close() error { return l.body.Close() }
