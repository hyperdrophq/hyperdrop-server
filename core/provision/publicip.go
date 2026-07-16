package provision

import "net/netip"

// IsPublicIPv4 reports whether host is a publicly routable IPv4 address — the
// trigger for HTTPS-on-IP. Hostnames and private/LAN targets get plain HTTP.
func IsPublicIPv4(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is4() {
		return false
	}
	cgn := netip.MustParsePrefix("100.64.0.0/10")
	switch {
	case addr.IsPrivate(), addr.IsLoopback(), addr.IsLinkLocalUnicast(),
		addr.IsMulticast(), addr.IsUnspecified(), cgn.Contains(addr):
		return false
	}
	return true
}
