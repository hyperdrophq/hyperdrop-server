package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
)

// Behind a TCP pass-through proxy (HAProxy, nginx stream, Traefik TCP, the
// guide at /downloads/server/proxy/) every visitor arrives from the proxy's
// address, so the per-IP lockout and visitor counting would be shared by
// everyone. A proxy that speaks the PROXY protocol prepends the real source,
// and the HTTPS listener believes it from the peers the operator LISTED in
// HYPERDROP_TRUSTED_PROXIES and from nobody else:
//
//   - empty variable: PROXY protocol is off and the listener is not wrapped
//     at all (a header then simply breaks the TLS parse);
//   - listed peer: the header is REQUIRED (v1 or v2). A listed proxy that
//     forgot send-proxy-v2 fails loudly rather than forwarding raw TCP, in
//     which a client's OWN leading header would be believed;
//   - any other peer: a header refuses the connection, and a connection
//     without one is served as an ordinary TLS connection.
//
// Nothing is trusted implicitly, loopback included: an on-box forwarder
// (SSH tunnel, docker-proxy, a proxy without send-proxy) would otherwise let
// any client forge its address. An on-box proxy is listed as 127.0.0.1 or ::1.
//
// Only the HTTPS listener is wrapped. Port 80 holds no lockout (redirects,
// health, ACME, well-known), and the boot self-check and the provisioner dial
// its health route over loopback with no header, which REQUIRE would refuse.
//
// go-proxyproto v0.15 maps this directly onto its policies: REQUIRE for a
// listed upstream (a missing header fails the first Read with
// ErrNoProxyProtocol) and REJECT for the rest (a present header fails it with
// ErrSuperfluousProxyHeader; a header-less connection passes untouched). The
// header is read lazily on the connection's first Read or RemoteAddr, which
// net/http does on the connection's own goroutine, so a silent client never
// stalls Accept, and ReadHeaderTimeout bounds how long it can sit there.

// errProxySource refuses a header whose source is not a TCP address.
var errProxySource = errors.New("PROXY header source is not TCP over IPv4 or IPv6")

// parseTrustedProxies parses HYPERDROP_TRUSTED_PROXIES: a comma-separated
// list of addresses and CIDR prefixes, spaces tolerated. Empty means none. An
// IPv4-mapped IPv6 entry is normalised to IPv4, the form a peer is matched
// in. A malformed entry, or a catch-all that trusts every address on the
// internet, is an error naming it: an unnoticed typo would silently leave the
// lockout shared, and a catch-all lets anyone forge an address.
func parseTrustedProxies(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, entry := range strings.Split(s, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		var p netip.Prefix
		if strings.Contains(entry, "/") {
			pp, err := netip.ParsePrefix(entry)
			if err != nil {
				return nil, fmt.Errorf("HYPERDROP_TRUSTED_PROXIES entry %q is not an address or CIDR prefix", entry)
			}
			if a := pp.Addr(); a.Is4In6() && pp.Bits() >= 96 {
				pp = netip.PrefixFrom(a.Unmap(), pp.Bits()-96)
			}
			p = pp.Masked()
		} else {
			a, err := netip.ParseAddr(entry)
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("HYPERDROP_TRUSTED_PROXIES entry %q is not an address or CIDR prefix", entry)
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("HYPERDROP_TRUSTED_PROXIES entry %q trusts every address on the internet: "+
				"list the proxy's own address instead", entry)
		}
		out = append(out, p)
	}
	return out, nil
}

// proxyTrusted reports whether a peer is a listed proxy.
func proxyTrusted(trusted []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// validateProxyHeader keeps RemoteAddr a client's host:port, refusing the
// connection otherwise (never falling back to the proxy's address, which
// would share the lockout again):
//
//   - a v2 LOCAL command is a proxy's own connection (its health check),
//     with no client in it; the library then answers the TCP peer, the
//     listed proxy itself, which only that proxy can produce. Accepted;
//   - v1 "PROXY UNKNOWN" (which the library also reports as LOCAL) is what a
//     proxy sends for a client it cannot name, an AF_UNIX one among them, so
//     it is ambiguous between "the proxy itself" and "some client": refused;
//   - a PROXY command must name a TCP source over IPv4 or IPv6: an AF_UNIX
//     or UNSPEC source would make RemoteAddr a socket path or the proxy's
//     own address. Refused.
func validateProxyHeader(h *proxyproto.Header) error {
	if h.Command.IsLocal() {
		if h.Version == 2 {
			return nil
		}
		return errProxySource
	}
	if h.TransportProtocol != proxyproto.TCPv4 && h.TransportProtocol != proxyproto.TCPv6 {
		return errProxySource
	}
	if _, ok := h.SourceAddr.(*net.TCPAddr); !ok {
		return errProxySource
	}
	return nil
}

// wrapProxyListener makes ln (the raw TCP listener under TLS: net.Listen,
// then this, then tls.NewListener, because the header precedes the
// ClientHello) take the visitor's address from a listed proxy's PROXY
// header. With nothing listed it answers ln unchanged.
func wrapProxyListener(ln net.Listener, trusted []netip.Prefix) net.Listener {
	if len(trusted) == 0 {
		return ln
	}
	return &proxyproto.Listener{
		Listener:          ln,
		ReadHeaderTimeout: 10 * time.Second,
		ValidateHeader:    validateProxyHeader,
		ConnPolicy: func(o proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
			if tcp, ok := o.Upstream.(*net.TCPAddr); ok {
				if a, ok := netip.AddrFromSlice(tcp.IP); ok && proxyTrusted(trusted, a) {
					return proxyproto.REQUIRE, nil
				}
			}
			return proxyproto.REJECT, nil
		},
	}
}

// joinPrefixes names the listed proxies for the boot log line.
func joinPrefixes(ps []netip.Prefix) string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return strings.Join(out, ", ")
}
