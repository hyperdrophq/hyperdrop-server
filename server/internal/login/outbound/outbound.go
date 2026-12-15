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
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	// Timeout bounds a whole request, its redirects and the reading of its body.
	Timeout = 5 * time.Second
	// MaxBody is the most bytes a response body yields before reading fails,
	// unless the request's context names another limit (WithMaxBody).
	MaxBody = 1 << 20
	// MaxRedirects is the most redirects a request follows.
	MaxRedirects = 3
)

// maxBodyKey is the context key WithMaxBody stores a limit under.
type maxBodyKey struct{}

// WithMaxBody answers a context under which a request reads up to n bytes of
// its body in place of MaxBody. An n of zero or less leaves MaxBody.
func WithMaxBody(ctx context.Context, n int64) context.Context {
	return context.WithValue(ctx, maxBodyKey{}, n)
}

// maxBodyOf answers the body limit a request under ctx is held to.
func maxBodyOf(ctx context.Context) int64 {
	if n, ok := ctx.Value(maxBodyKey{}).(int64); ok && n > 0 {
		return n
	}
	return MaxBody
}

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
	// RootCAs are the certificates a server's chain must lead to; nil is the
	// system's. A test sets them to reach a TLS server of its own.
	RootCAs *x509.CertPool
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

// refused are ranges no login reaches, beside what the netip predicates
// name. A transition prefix is refused whole, whatever address it embeds.
var refused = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),      // shared address space
	netip.MustParsePrefix("192.0.0.0/24"),       // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),       // documentation
	netip.MustParsePrefix("198.18.0.0/15"),      // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"),    // documentation
	netip.MustParsePrefix("203.0.113.0/24"),     // documentation
	netip.MustParsePrefix("240.0.0.0/4"),        // reserved, the broadcast address with it
	netip.MustParsePrefix("::/96"),              // IPv4-compatible
	netip.MustParsePrefix("::ffff:0:0:0/96"),    // IPv4-translated (SIIT)
	netip.MustParsePrefix("64:ff9b::/96"),       // NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"),     // local-use NAT64
	netip.MustParsePrefix("100::/64"),           // discard
	netip.MustParsePrefix("2001::/32"),          // Teredo
	netip.MustParsePrefix("2001:10::/28"),       // ORCHID
	netip.MustParsePrefix("2001:20::/28"),       // ORCHIDv2
	netip.MustParsePrefix("2001:db8::/32"),      // documentation
	netip.MustParsePrefix("2002::/16"),          // 6to4
	netip.MustParsePrefix("fec0::/10"),          // deprecated site-local
	netip.MustParsePrefix("255.255.255.255/32"), // limited broadcast
}

// Public reports whether a is an address on the public internet: not
// loopback, private, link-local, multicast or unspecified, and in none of
// the refused ranges (this network, shared, IETF protocol assignments,
// documentation, benchmarking, reserved and broadcast; IPv4-compatible,
// IPv4-translated, NAT64, 6to4, Teredo, ORCHID, discard and site-local). An IPv4-mapped IPv6
// address is judged as its IPv4 address.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	switch {
	case !a.IsValid(), a.IsLoopback(), a.IsPrivate(), a.IsLinkLocalUnicast(),
		a.IsLinkLocalMulticast(), a.IsMulticast(), a.IsUnspecified():
		return false
	}
	for _, p := range refused {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// New answers a client that applies p to every request and redirect.
func New(p Policy) *http.Client {
	var tlsConfig *tls.Config
	if p.RootCAs != nil {
		tlsConfig = &tls.Config{RootCAs: p.RootCAs}
	}
	return newClient(p, tlsConfig, Timeout)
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
		deadline, ok := ctx.Deadline()
		if !ok {
			deadline = time.Now().Add(timeout)
		}
		var last error
		for i, a := range allowed {
			actx, cancel := context.WithDeadline(ctx, attemptDeadline(time.Now(), deadline, len(allowed)-i))
			c, err := dialAddress(actx, network, net.JoinHostPort(a.String(), port))
			cancel()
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

// minAttempt is the least time one dial attempt is given while the request's
// deadline allows it.
const minAttempt = time.Second

// dialAddress dials one checked address.
var dialAddress = (&net.Dialer{}).DialContext

// attemptDeadline is when a dial attempt started at now ends, left addresses
// still to try before deadline: an equal share of the time left, at least
// minAttempt, never past deadline. So an address that never answers leaves
// time for the next.
func attemptDeadline(now, deadline time.Time, left int) time.Time {
	share := deadline.Sub(now) / time.Duration(max(left, 1))
	end := now.Add(max(share, minAttempt))
	if end.After(deadline) {
		return deadline
	}
	return end
}

// SchemeAllowed reports whether hc takes the address raw by its scheme:
// https, and http too when New made hc from a development policy
// (AllowPrivate). The guard is found through transports that wrap it and
// name it by Unwrap; a client whose transport leads to no guard takes https
// alone, and an address with no host is taken by none. A discovered address
// the server never fetches itself, such as where it sends a browser, is
// held to the same rule with it.
func SchemeAllowed(hc *http.Client, raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	return guardOf(hc.Transport).takes(u.Scheme)
}

// guardOf answers the guard rt is or wraps, through Unwrap; nil for none.
func guardOf(rt http.RoundTripper) *guard {
	for rt != nil {
		if g, ok := rt.(*guard); ok {
			return g
		}
		w, ok := rt.(interface{ Unwrap() http.RoundTripper })
		if !ok {
			return nil
		}
		rt = w.Unwrap()
	}
	return nil
}

// guard refuses a URL the policy takes no scheme of and limits each body to
// the limit its request's context names (maxBodyOf).
type guard struct {
	next      http.RoundTripper
	allowHTTP bool
}

// takes reports whether the policy takes scheme; a nil guard takes https alone.
func (g *guard) takes(scheme string) bool {
	return scheme == "https" || (g != nil && g.allowHTTP && scheme == "http")
}

func (g *guard) RoundTrip(req *http.Request) (*http.Response, error) {
	if !g.takes(req.URL.Scheme) {
		return nil, fmt.Errorf("%w: %s", ErrRefused, req.URL.Scheme)
	}
	resp, err := g.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body = &limited{body: resp.Body, left: maxBodyOf(req.Context())}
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
	// One byte past the limit is read to tell an answer of exactly the limit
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
