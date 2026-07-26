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
	// Ranges the stdlib predicates miss: 0.0.0.0/8 (this-network) and class E
	// 240.0.0.0/4 incl. broadcast. Keep in agreement with server/main.go
	// isPublicIPv4 and the app's PublicIPv4.swift (testdata/public-ipv4.json
	// holds the shared vectors all three are tested against).
	if v4 := addr.As4(); v4[0] == 0 || v4[0] >= 240 {
		return false
	}
	return true
}
