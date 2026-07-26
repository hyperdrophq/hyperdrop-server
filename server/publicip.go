package main

import "net/netip"

// The public-IP predicate exists three times (here, core/provision/publicip.go,
// the app's PublicIP.swift) and can't share code across modules — each copy is
// tested against the shared vectors in testdata/public-ipv4.json and
// testdata/public-ip.json, so a divergent edit fails somewhere.

var (
	// globalUnicastV6 is the only IPv6 space routed on the public internet
	// today (RFC 4291 §2.4).
	globalUnicastV6 = netip.MustParsePrefix("2000::/3")
	// documentation (RFC 3849) sits inside it but is never routed.
	documentation = netip.MustParsePrefix("2001:db8::/32")
	// cgnat is carrier-grade NAT (RFC 6598): routable-looking, but not yours.
	cgnat = netip.MustParsePrefix("100.64.0.0/10")
)

// isPublicIP reports whether s is an IP literal — v4 OR v6 — eligible for a
// public ACME certificate. Let's Encrypt issues short-lived certificates for
// both since 2026-01-15.
func isPublicIP(s string) bool {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	switch {
	case addr.IsPrivate(), // 10/8, 172.16/12, 192.168/16 and IPv6 ULA fc00::/7
		addr.IsLoopback(), addr.IsLinkLocalUnicast(), addr.IsLinkLocalMulticast(),
		addr.IsMulticast(), addr.IsUnspecified(), addr.IsInterfaceLocalMulticast():
		return false
	}
	if addr.Is4() {
		if cgnat.Contains(addr) {
			return false
		}
		// Ranges the stdlib predicates miss: 0.0.0.0/8 (this-network) and
		// class E 240.0.0.0/4 incl. broadcast.
		v4 := addr.As4()
		return v4[0] != 0 && v4[0] < 240
	}
	return globalUnicastV6.Contains(addr) && !documentation.Contains(addr)
}

// isPublicIPv4 is the v4-only form, for the places that mean an A record.
func isPublicIPv4(s string) bool {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	return addr.Unmap().Is4() && isPublicIP(s)
}

// urlHost formats a host for use inside a URL: an IPv6 literal MUST be
// bracketed ("https://[2606:4700::1111]/s/abc").
func urlHost(host string) string {
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() && !addr.Is4In6() {
		return "[" + host + "]"
	}
	return host
}
