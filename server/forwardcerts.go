package main

import (
	"context"
	"log"
	"sync"
	"time"

	"hyperdrop/server/internal/api"
	"hyperdrop/server/internal/domain"
	"hyperdrop/server/internal/forward"
)

const (
	// forwardCheckEvery is how often an old address is looked at again: do
	// an own domain's records still point here, did they come back.
	forwardCheckEvery = 24 * time.Hour
	// forwardCertFailures is how many certificate failures in a row put an
	// old own domain in waiting on a server that knows no public address to
	// compare its records against.
	forwardCertFailures = 3
	// forwardCertRetry is how long such a domain waits before its
	// certificate is tried again.
	forwardCertRetry = 7 * 24 * time.Hour
)

// forwardCerts keeps the old address's certificate pair under management
// for as long as the address forwards, and apart from the current domain's:
// the old name is a subject of its own, with its own order and retries, and
// leaves management when it stops forwarding or its records stop pointing
// here.
//
// An old free name is always managed: its heartbeat keeps its records on
// this server. An old own domain is managed while there is evidence its
// records point here. With a public address known (the server's own, or the
// one the reachability probe saw behind a router) the evidence is a lookup
// of both names; with none, ACME arbitrates, and forwardCertFailures
// failures in a row put the domain in waiting for forwardCertRetry.
type forwardCerts struct {
	fwd *forward.Store
	dom *domain.Manager
	// manage puts a domain under certificate management, and unmanage takes
	// it out. Neither may call into the domain manager: unmanage runs under
	// its lock when a move ends an older address.
	manage   func(domain string) error
	unmanage func(domain string)
	now      func() time.Time

	mu       sync.Mutex
	managed  map[string]bool
	failures map[string]int
	wake     chan struct{}
}

func newForwardCerts(fwd *forward.Store, dom *domain.Manager, manage func(string) error, unmanage func(string)) *forwardCerts {
	return &forwardCerts{fwd: fwd, dom: dom, manage: manage, unmanage: unmanage, now: time.Now,
		managed: map[string]bool{}, failures: map[string]int{}, wake: make(chan struct{}, 1)}
}

// moved records that from, a domain the process already manages, became
// the old address and that to is the current domain, whose certificate is
// no longer an old address's; then it asks for a check. It runs under the
// domain manager's lock.
func (c *forwardCerts) moved(from, to string) {
	c.mu.Lock()
	if from != "" {
		c.managed[from] = true
		delete(c.failures, from)
	}
	delete(c.managed, to)
	delete(c.failures, to)
	c.mu.Unlock()
	c.kick()
}

// ended takes an old address that stopped forwarding out of management. It
// can run under the domain manager's lock.
func (c *forwardCerts) ended(d string) {
	c.mu.Lock()
	was := c.managed[d]
	delete(c.managed, d)
	delete(c.failures, d)
	c.mu.Unlock()
	if was {
		c.unmanage(d)
		log.Printf("tls: stopped managing the certificate for the old address %s", d)
	}
}

// kick asks the loop for a check now.
func (c *forwardCerts) kick() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// event counts certificate failures of an old name, so a domain whose
// records cannot be looked up against an address is still put in waiting.
func (c *forwardCerts) event(event string, data map[string]any) {
	subject, _ := data["identifier"].(string)
	if subject == "" || (event != "cert_failed" && event != "cert_obtained") {
		return
	}
	c.mu.Lock()
	tracked := c.managed[subject]
	if tracked && event == "cert_failed" {
		c.failures[subject]++
	} else if tracked {
		delete(c.failures, subject)
	}
	over := c.failures[subject] >= forwardCertFailures
	c.mu.Unlock()
	if over {
		c.kick()
	}
}

// old reports whether host is an old address this process manages, or its
// file origin: a name whose certificate events do not describe the current
// domain. It reads no domain state, because certificate events arrive while
// a domain commit holds the manager's lock.
func (c *forwardCerts) old(host string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for d := range c.managed {
		if host == d || host == api.ShareHost(d) {
			return true
		}
	}
	return false
}

// run checks at once, then every forwardCheckEvery and whenever a move or
// a run of failures asks, until ctx ends.
func (c *forwardCerts) run(ctx context.Context) {
	for {
		c.check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-c.wake:
		case <-time.After(forwardCheckEvery):
		}
	}
}

// check brings management and each entry's state in line with what is
// listed now. A failure to manage is logged and never fatal: the current
// domain is served either way.
func (c *forwardCerts) check(ctx context.Context) {
	current := c.dom.Current()
	listed := map[string]bool{}
	for _, e := range c.fwd.Forwarding(current) {
		listed[e.Domain] = true
		if e.Kind == forward.KindFree {
			c.ensure(e.Domain)
			continue
		}
		c.checkOwn(ctx, e)
	}
	c.mu.Lock()
	var gone []string
	for d := range c.managed {
		if d == current {
			delete(c.managed, d)
			delete(c.failures, d)
		} else if !listed[d] {
			gone = append(gone, d)
		}
	}
	c.mu.Unlock()
	for _, d := range gone {
		c.ended(d)
	}
}

// checkOwn decides one old own domain: forwarding and managed, or waiting
// and out of management.
func (c *forwardCerts) checkOwn(ctx context.Context, e forward.Entry) {
	now := c.now().Unix()
	ip := c.dom.IP
	if ip == "" {
		ip = c.dom.PublicIP()
	}
	if ip != "" {
		for _, host := range []string{e.Domain, api.ShareHost(e.Domain)} {
			if !c.dom.PointsAt(ctx, host, ip) {
				c.wait(e, host+" no longer points at this server", now)
				return
			}
		}
		c.forwarding(e, now)
		return
	}
	c.mu.Lock()
	failed := c.failures[e.Domain] >= forwardCertFailures
	c.mu.Unlock()
	switch {
	case failed:
		c.wait(e, "its certificate could not be renewed", now)
	case e.State == forward.StateWaiting && now-e.CheckedAt < int64(forwardCertRetry/time.Second):
	default:
		c.forwarding(e, now)
	}
}

func (c *forwardCerts) forwarding(e forward.Entry, now int64) {
	c.ensure(e.Domain)
	if e.State == forward.StateForwarding && e.Detail == "" {
		return
	}
	c.record(e.Domain, forward.StateForwarding, "", now)
	log.Printf("forward: %s forwards again", e.Domain)
}

func (c *forwardCerts) wait(e forward.Entry, why string, now int64) {
	c.mu.Lock()
	was := c.managed[e.Domain]
	delete(c.managed, e.Domain)
	delete(c.failures, e.Domain)
	c.mu.Unlock()
	if was {
		c.unmanage(e.Domain)
	}
	if e.State == forward.StateWaiting && e.Detail == why {
		return
	}
	c.record(e.Domain, forward.StateWaiting, why, now)
	log.Printf("forward: %s is waiting: %s", e.Domain, why)
}

func (c *forwardCerts) record(d, state, detail string, now int64) {
	if _, err := c.fwd.Change(d, func(e *forward.Entry) { e.State, e.Detail, e.CheckedAt = state, detail, now }); err != nil {
		log.Printf("forward: recording the state of %s: %v", d, err)
	}
}

// ensure puts d under management unless this process already did.
func (c *forwardCerts) ensure(d string) {
	c.mu.Lock()
	have := c.managed[d]
	c.managed[d] = true
	c.mu.Unlock()
	if have {
		return
	}
	if err := c.manage(d); err != nil {
		c.mu.Lock()
		delete(c.managed, d)
		c.mu.Unlock()
		log.Printf("tls: keeping a certificate for the old address %s: %v", d, err)
	}
}
