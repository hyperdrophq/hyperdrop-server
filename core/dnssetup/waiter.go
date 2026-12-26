package dnssetup

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"
)

// Waiter polls public resolvers until a domain's A records include the
// server IP. Public resolvers (not the OS default) sidestep local negative
// caching while the user's freshly-created record propagates.
type Waiter struct {
	Resolvers []string      // default: Cloudflare then Google public DNS
	Interval  time.Duration // default 5s
	// LookupNetIP is injectable for tests; nil uses a net.Resolver dialed
	// at the given resolver address.
	LookupNetIP func(ctx context.Context, resolver, host string) ([]netip.Addr, error)
}

func (w *Waiter) resolvers() []string {
	if len(w.Resolvers) > 0 {
		return w.Resolvers
	}
	return []string{"1.1.1.1:53", "8.8.8.8:53"}
}

func (w *Waiter) interval() time.Duration {
	if w.Interval > 0 {
		return w.Interval
	}
	return 5 * time.Second
}

func (w *Waiter) lookup(ctx context.Context, resolver, host string) ([]netip.Addr, error) {
	if w.LookupNetIP != nil {
		return w.LookupNetIP(ctx, resolver, host)
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, resolver)
	}}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return r.LookupNetIP(ctx, "ip4", host)
}

// LookupA queries the resolvers in order, returning the first successful
// non-empty answer.
func (w *Waiter) LookupA(ctx context.Context, domain string) ([]netip.Addr, error) {
	var lastErr error
	for _, res := range w.resolvers() {
		addrs, err := w.lookup(ctx, res, domain)
		if err == nil && len(addrs) > 0 {
			return addrs, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no A records for %s", domain)
	}
	return nil, lastErr
}

// WaitForA polls until domain's A records include ip, calling progress
// (when non-nil) once per attempt. Ends only on success or ctx done.
func (w *Waiter) WaitForA(ctx context.Context, domain string, ip netip.Addr, progress func(attempt int)) error {
	ticker := time.NewTicker(w.interval())
	defer ticker.Stop()
	for attempt := 1; ; attempt++ {
		addrs, _ := w.LookupA(ctx, domain)
		for _, a := range addrs {
			if a.Unmap() == ip.Unmap() {
				return nil
			}
		}
		if progress != nil {
			progress(attempt)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// Resolves reports, from one look at the resolvers and without waiting,
// whether every name's A records already include ip.
func (w *Waiter) Resolves(ctx context.Context, names []string, ip netip.Addr) bool {
	for _, name := range names {
		addrs, _ := w.LookupA(ctx, name)
		if !slices.ContainsFunc(addrs, func(a netip.Addr) bool { return a.Unmap() == ip.Unmap() }) {
			return false
		}
	}
	return true
}
