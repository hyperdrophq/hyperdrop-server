// Package netprobe answers one question for a server behind NAT: can a
// router forward ever deliver inbound traffic here? It compares the
// router's WAN address (asked over UPnP) with the address the internet sees
// (a DNS query to OpenDNS) and classifies the difference. Everything here
// is advisory: an unreachable router or resolver yields "unknown", which
// callers must treat as no information, never as a fault.
package netprobe

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/huin/goupnp/dcps/internetgateway1"
	"github.com/huin/goupnp/dcps/internetgateway2"
)

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Verdict classifies the NAT above this server. "direct": the router holds
// the public address, forwarding works. "cgnat": the router's WAN address is
// carrier-grade, forwarding cannot work. "layered": a second NAT sits above
// the router. "unknown": a probe failed, nothing is claimed.
func Verdict(routerWAN, publicIP string) string {
	r, err := netip.ParseAddr(routerWAN)
	if err != nil {
		return "unknown"
	}
	if cgnat.Contains(r) {
		return "cgnat"
	}
	if publicIP == "" {
		return "unknown"
	}
	if r.IsPrivate() {
		return "layered"
	}
	if routerWAN == publicIP {
		return "direct"
	}
	return "layered"
}

var errNoGateway = errors.New("no UPnP gateway answered")

// RouterExternalIP asks the LAN's UPnP gateway for its WAN address, trying
// the three service types consumer routers actually expose.
func RouterExternalIP(ctx context.Context) (string, error) {
	if c, _, err := internetgateway1.NewWANIPConnection1ClientsCtx(ctx); err == nil && len(c) > 0 {
		if ip, err := c[0].GetExternalIPAddress(); err == nil && ip != "" {
			return ip, nil
		}
	}
	if c, _, err := internetgateway1.NewWANPPPConnection1ClientsCtx(ctx); err == nil && len(c) > 0 {
		if ip, err := c[0].GetExternalIPAddress(); err == nil && ip != "" {
			return ip, nil
		}
	}
	c, _, err := internetgateway2.NewWANIPConnection1ClientsCtx(ctx)
	if err != nil {
		return "", err
	}
	if len(c) == 0 {
		return "", errNoGateway
	}
	return c[0].GetExternalIPAddress()
}

// PublicIPv4 learns this network's egress IPv4 with a plain DNS query to
// resolver1.opendns.com (myip.opendns.com); no HTTP request leaves the box.
func PublicIPv4(ctx context.Context) (string, error) {
	r := &net.Resolver{PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, "resolver1.opendns.com:53")
		}}
	addrs, err := r.LookupHost(ctx, "myip.opendns.com")
	if err != nil {
		return "", err
	}
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a)
		if err == nil && ip.Is4() && !ip.IsPrivate() && !cgnat.Contains(ip) {
			return a, nil
		}
	}
	return "", nil
}
