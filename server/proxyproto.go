package main

import (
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
// everyone. A proxy that speaks the PROXY protocol prepends the real source;
// the listeners accept it ONLY from a trusted peer, because a header from
// anyone else is a forged address:
//
//   - trusted peer (loopback, or HYPERDROP_TRUSTED_PROXIES): a v1 or v2 header
//     is used, and its absence is fine (the health self-check and local tools
//     dial loopback with no header);
//   - any other peer: a header refuses the connection, and a connection
//     without one is served exactly as before.
//
// go-proxyproto v0.15 maps that onto its policies directly: USE ("use the
// header when present", not REQUIRE) for a trusted upstream and REJECT ("the
// first read fails with ErrSuperfluousProxyHeader when a header is present,
// a header-less connection passes untouched") for the rest. The header is
// read lazily on the connection's first Read or RemoteAddr, which net/http
// does on the connection's own goroutine, so a silent client never stalls
// Accept, and ReadHeaderTimeout bounds how long it can sit there.

// loopbackPrefixes are always trusted: the variable adds to them and never
// removes them.
var loopbackPrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
}

// parseTrustedProxies parses HYPERDROP_TRUSTED_PROXIES: a comma-separated
// list of addresses and CIDR prefixes, spaces tolerated. The answer always
// starts with loopback. An IPv4-mapped IPv6 entry is normalised to IPv4, the
// form a peer is matched in. Any malformed entry is an error naming it: an
// unnoticed typo would silently leave the lockout shared.
func parseTrustedProxies(s string) ([]netip.Prefix, error) {
	out := append([]netip.Prefix{}, loopbackPrefixes...)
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
		out = append(out, p)
	}
	return out, nil
}

// proxyTrusted reports whether a peer may send a PROXY header.
func proxyTrusted(trusted []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// wrapProxyListener makes ln accept PROXY headers from trusted peers (always
// including loopback). A TLS listener wraps it BELOW TLS: net.Listen, then
// this, then tls.NewListener, because the header precedes the ClientHello.
func wrapProxyListener(ln net.Listener, trusted []netip.Prefix) net.Listener {
	return wrapProxyListenerWith(ln, trusted, true)
}

// wrapProxyListenerWith is wrapProxyListener with loopback's trust optional,
// so a test can dial from 127.0.0.1 as an UNTRUSTED peer. Production always
// passes includeLoopback=true.
func wrapProxyListenerWith(ln net.Listener, trusted []netip.Prefix, includeLoopback bool) net.Listener {
	if includeLoopback {
		trusted = append(append([]netip.Prefix{}, loopbackPrefixes...), trusted...)
	}
	return &proxyproto.Listener{
		Listener:          ln,
		ReadHeaderTimeout: 10 * time.Second,
		ConnPolicy: func(o proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
			if tcp, ok := o.Upstream.(*net.TCPAddr); ok {
				if a, ok := netip.AddrFromSlice(tcp.IP); ok && proxyTrusted(trusted, a) {
					return proxyproto.USE, nil
				}
			}
			return proxyproto.REJECT, nil
		},
	}
}

// nonLoopbackProxies is the trusted list minus the always-trusted loopback,
// for the boot log line.
func nonLoopbackProxies(trusted []netip.Prefix) []string {
	var out []string
	for _, p := range trusted {
		if !p.Addr().IsLoopback() {
			out = append(out, p.String())
		}
	}
	return out
}
