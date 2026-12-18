package apibase

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// DNSFallbackDialer wraps the transport's dial with a second-opinion DNS
// lookup. The system resolver can hold a stale NEGATIVE answer for the
// server's hostname (macOS caches "no such host" from the window in which a
// DNS record was deleted and re-created), and while it does, every command
// reports "unreachable" against a perfectly healthy server. When the system
// resolver says definitively not-found, the dialer asks a public resolver
// directly and dials the address it returns; TLS above this still verifies
// the HOSTNAME, so the certificate and serverID gates are untouched.
//
// Only a definitive not-found triggers it, never a timeout or a refused
// connection: a name a split-horizon resolver answers differently on purpose
// resolves locally and is never overridden, and a name that is gone from
// public DNS too keeps its truthful "no such host".
type DNSFallbackDialer struct {
	Dial         func(ctx context.Context, network, addr string) (net.Conn, error)
	LookupPublic func(ctx context.Context, host string) ([]string, error)

	mu    sync.Mutex
	stale string
}

func (d *DNSFallbackDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := d.Dial(ctx, network, addr)
	if err == nil {
		// The system resolver answers this host again: whatever it healed
		// before has cleared, and status stops saying so.
		if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
			d.mu.Lock()
			if d.stale == host {
				d.stale = ""
			}
			d.mu.Unlock()
		}
		return conn, nil
	}
	var de *net.DNSError
	if !errors.As(err, &de) || !de.IsNotFound {
		return nil, err
	}
	host, port, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		return nil, err
	}
	ips, lookupErr := d.LookupPublic(ctx, host)
	if lookupErr != nil || len(ips) == 0 {
		return nil, err
	}
	for _, ip := range ips {
		c, dialErr := d.Dial(ctx, network, net.JoinHostPort(ip, port))
		if dialErr == nil {
			d.mu.Lock()
			d.stale = host
			d.mu.Unlock()
			return c, nil
		}
	}
	return nil, err
}

// staleHost reports the hostname the fallback last healed while the system
// resolver still fails it, "" once a system dial to it succeeds again. Status reads it to explain the condition.
func (d *DNSFallbackDialer) staleHost() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stale
}

// publicResolvers are asked in order when the system resolver says a name
// does not exist. The same direct-to-resolver pattern `dns myip` uses.
var publicResolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}

// PublicLookup resolves host against the public resolvers, bypassing the
// system resolver and its cache entirely.
func PublicLookup(ctx context.Context, host string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var lastErr error
	for _, rs := range publicResolvers {
		rs := rs
		r := &net.Resolver{PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, rs)
			}}
		addrs, err := r.LookupHost(ctx, host)
		if err == nil && len(addrs) > 0 {
			return addrs, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
