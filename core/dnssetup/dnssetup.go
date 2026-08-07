// Package dnssetup is the shared "point a domain at this server" machinery:
// which two records a domain needs, creating them through a dnsprov adapter,
// and waiting until public resolvers see them. Used by `domain set` and by
// `setup --dns-provider`, never duplicated between them.
package dnssetup

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"hyperdrop/core/api"
	"hyperdrop/core/dnsprov"
)

// FileRelHost is the RELATIVE record host for the file origin: "file" for
// the apex, else "file." prefixed onto the links host. api.ShareHost owns
// the label; this owns the relative-name arithmetic ("@" is not a label).
func FileRelHost(host string) string {
	if host == "@" || host == "" {
		return strings.TrimSuffix(api.FileOriginLabel, ".")
	}
	return api.ShareHost(host)
}

// EnsureRecords upserts BOTH A records a domain needs: the links host and
// its file origin. Uploaded bytes are served from file.<domain>, a separate
// origin, so that an uploaded page cannot run first-party on the page
// origin; without the second record its certificate never issues and every
// file link dies.
func EnsureRecords(ctx context.Context, p dnsprov.Provider, zone, host string, ip netip.Addr, ttl time.Duration) error {
	for _, h := range []string{host, FileRelHost(host)} {
		if err := p.SetA(ctx, zone, h, ip, ttl); err != nil {
			return err
		}
	}
	return nil
}

// FQDNs returns the two absolute names (no trailing dot) EnsureRecords
// creates, in the same order: the links host, then the file origin.
func FQDNs(zone, host string) (links, file string) {
	base := strings.TrimSuffix(zone, ".")
	links = base
	if host != "@" && host != "" {
		links = host + "." + base
	}
	return links, api.ShareHost(links)
}

// Wait blocks until every name resolves to ip on public resolvers.
func Wait(ctx context.Context, w *dnsprov.Waiter, names []string, ip netip.Addr, onAttempt func(attempt int)) error {
	for _, name := range names {
		if err := w.WaitForA(ctx, name, ip, onAttempt); err != nil {
			return err
		}
	}
	return nil
}
