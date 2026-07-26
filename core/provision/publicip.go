package provision

import "net/netip"

// IsPublicIPv4 reports whether host is a publicly routable IPv4 address.
// Kept for the places that are genuinely v4-only (a DNS A record, the
// custom-domain resolve check); use IsPublicIP for "can this host get an
// HTTPS-on-IP certificate".
func IsPublicIPv4(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.Unmap().Is4() && isPublicAddr(addr.Unmap())
}

// IsPublicIP reports whether host is a publicly routable IP literal, v4 OR
// v6 — the trigger for HTTPS-on-IP. Let's Encrypt issues short-lived
// certificates for both since 2026-01-15. Hostnames and private/LAN targets
// get plain HTTP.
func IsPublicIP(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return isPublicAddr(addr.Unmap())
}

// documentation is the IPv6 documentation range (RFC 3849). It sits inside
// global unicast but is never routed, so no CA will certify it.
var documentation = netip.MustParsePrefix("2001:db8::/32")

// globalUnicastV6 is the only IPv6 space routed on the public internet today
// (RFC 4291 §2.4). Everything else — ULA, link-local, multicast, the
// discard prefix — is either local or unroutable.
var globalUnicastV6 = netip.MustParsePrefix("2000::/3")

// cgnat is carrier-grade NAT (RFC 6598): routable-looking, but not yours.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// isPublicAddr is the shared verdict for an already-unmapped address. Keep in
// agreement with server/publicip.go and the app's PublicIP.swift —
// testdata/public-ipv4.json and testdata/public-ip.json hold the vectors all
// three are tested against.
func isPublicAddr(addr netip.Addr) bool {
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

// URLHost formats a host for use inside a URL. An IPv6 literal MUST be
// bracketed ("https://[2606:4700::1111]/s/abc"); anything else is returned
// unchanged, including a host that is already bracketed.
func URLHost(host string) string {
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() && !addr.Is4In6() {
		return "[" + host + "]"
	}
	return host
}

// IPv6OnlyWarning is the caveat a v6-only server owes its owner. HyperDrop
// exists to hand a link to ANYONE, and roughly half the internet still can't
// open an IPv6 one — Google measured IPv6 at ~50% of its traffic in 2026, but
// that average hides Italy at 17%, Spain at 10%, Egypt at 4%. A v6-only
// install works perfectly for the owner and fails silently for recipients, so
// say it out loud rather than let them learn it from "your link is broken".
// Empty when the host is IPv4 or dual-stack.
func IPv6OnlyWarning(host string) string {
	if !IsPublicIP(host) || IsPublicIPv4(host) {
		return ""
	}
	return "this server is reachable over IPv6 only — recipients on IPv4-only networks (still around half the internet, and far more in some countries) will NOT be able to open its links. Add an IPv4 address to the server, or use it only with recipients you know have IPv6."
}
