// Package dnssetup is the shared "point a domain at this server" machinery:
// which two A records a domain needs, planning them for the operator to
// create at their registrar, and waiting until public resolvers see them.
// Used by `domain set`, `dns records` and `setup --dns`, never duplicated
// between them.
package dnssetup

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"hyperdrop/core/apibase"
)

// FileRelHost is the RELATIVE record host for the file origin: "files" for
// the apex, else "files." prefixed onto the links host. apibase.ShareHost owns
// the label; this owns the relative-name arithmetic ("@" is not a label).
func FileRelHost(host string) string {
	if host == "@" || host == "" {
		return strings.TrimSuffix(apibase.FileOriginLabel, ".")
	}
	return apibase.ShareHost(host)
}

// FQDNs returns the two absolute names (no trailing dot) a domain needs, in
// the same order Records returns them: the links host, then the file origin.
func FQDNs(zone, host string) (links, file string) {
	base := strings.TrimSuffix(zone, ".")
	links = base
	if host != "@" && host != "" {
		links = host + "." + base
	}
	return links, apibase.ShareHost(links)
}

// Record is one of the two A records a domain needs, in both the spelling a
// registrar UI wants (Host relative to Zone, "@" for the apex) and the
// absolute name the propagation wait resolves (FQDN).
type Record struct {
	Type  string // always "A"
	Host  string
	Zone  string // no trailing dot
	FQDN  string
	Value string // the server's public IPv4
	TTL   int
}

// Records plans BOTH A records for domain pointing at ip: the links host and
// its file origin. Uploaded bytes are served from files.<domain>, a separate
// origin, so that an uploaded page cannot run first-party on the page origin;
// without the second record its certificate never issues and every file link
// dies.
func Records(domain, ip string, ttl int) ([]Record, error) {
	zone, host, err := SplitZone(domain)
	if err != nil {
		return nil, err
	}
	links, file := FQDNs(zone, host)
	bare := strings.TrimSuffix(zone, ".")
	return []Record{
		{Type: "A", Host: host, Zone: bare, FQDN: links, Value: ip, TTL: ttl},
		{Type: "A", Host: FileRelHost(host), Zone: bare, FQDN: file, Value: ip, TTL: ttl},
	}, nil
}

// Wait blocks until every name resolves to ip on public resolvers.
func Wait(ctx context.Context, w *Waiter, names []string, ip netip.Addr, onAttempt func(attempt int)) error {
	for _, name := range names {
		if err := w.WaitForA(ctx, name, ip, onAttempt); err != nil {
			return err
		}
	}
	return nil
}

// AddressHelp is the page that explains the two records, a router's forwards
// and what an ISP's shared address means.
const AddressHelp = "https://gethyperdrop.com/docs/address/"

// Server is what a client knows about where a server can be reached, read
// from GET /api/domain and GET /api/ddns.
type Server struct {
	// IP is the server's own public IPv4; "" behind a router and on a server
	// started without HTTPS.
	IP string
	// BehindRouter is the server's own word that it runs behind a router.
	BehindRouter bool
	// NAT is the server's verdict on the network above it; "" when it did
	// not probe one.
	NAT string
	// Observed is the public IPv4 the server saw itself leave from, and
	// FreeNameIP the one its free name was last published at.
	Observed, FreeNameIP string
	// Override is an address the person typed for the router.
	Override string
}

// Target is the address a domain's two records point at.
type Target struct {
	IP string
	// BehindRouter says IP is the router's public address: the server cannot
	// check that a name points at it, so the name is adopted.
	BehindRouter bool
}

// ErrRouterAddressUnknown refuses a domain on a server behind a router that
// has not yet learned the router's public address.
var ErrRouterAddressUnknown = errors.New("This server is behind a router and has not learned the router's public address yet. " +
	"Try again in a few minutes; if this stays, update the server: " + AddressHelp + "#own-domain")

// TargetOf answers the address a domain's records must carry for this
// server, or the reason it cannot take a domain and what to do about it.
func TargetOf(s Server) (Target, error) {
	if s.IP != "" {
		if s.Override != "" && s.Override != s.IP {
			return Target{}, fmt.Errorf("this server's public address is %s: an address of your own is only for a server behind a router", s.IP)
		}
		return Target{IP: s.IP}, nil
	}
	behind := s.BehindRouter || s.NAT != "" || s.Observed != "" || s.FreeNameIP != "" || s.Override != ""
	if !behind {
		return Target{}, errors.New("This server was started without HTTPS, so it cannot take a domain. " +
			"Install it on a machine with a public IPv4, or behind a router that forwards port 443 to it: " + AddressHelp)
	}
	if s.NAT == "cgnat" && s.Override == "" {
		return Target{}, errors.New("Your internet provider shares one public address between several customers (carrier-grade NAT), " +
			"so a domain cannot reach this server. Ask the provider for a public IPv4 address, then set up the domain again: " + AddressHelp + "#cgnat")
	}
	ip := s.Override
	if ip == "" {
		ip = s.FreeNameIP
	}
	if ip == "" {
		ip = s.Observed
	}
	if ip == "" {
		return Target{}, ErrRouterAddressUnknown
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() || addr.IsPrivate() || addr.IsLoopback() || addr.IsUnspecified() {
		return Target{}, fmt.Errorf("%q is not a public IPv4 address. Use the address your router has on the internet: "+AddressHelp+"#own-domain", ip)
	}
	return Target{IP: addr.String(), BehindRouter: true}, nil
}
