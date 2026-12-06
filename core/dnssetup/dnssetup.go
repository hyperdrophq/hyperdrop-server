// Package dnssetup is the shared "point a domain at this server" machinery:
// which two A records a domain needs, planning them for the operator to
// create at their registrar, and waiting until public resolvers see them.
// Used by `domain set`, `dns records` and `setup --dns`, never duplicated
// between them.
package dnssetup

import (
	"context"
	"errors"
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

// CheckServerIP refuses a server that reported no public address: a custom
// domain needs the HTTPS setup, which a plain-HTTP server does not have.
func CheckServerIP(ip string) error {
	if ip == "" {
		return errors.New("the server has no public IP (plain-HTTP mode) — a custom domain needs the HTTPS setup")
	}
	return nil
}
