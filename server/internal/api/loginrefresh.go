package api

import (
	"context"
	"log"
	"time"

	"hyperdrop/server/internal/metadb"
)

// The setup refresh: every hour the server asks each company login whose
// kind reads its details from an address the provider serves (a SAML
// login's metadata address) to read it again when that is due, so a
// provider's certificate rollover is followed with no administrator acting.
// What a kind reads, when it is due and what it keeps on a failure are the
// kind's (loginKind.refresh); this loop only runs the passes.

const (
	// setupRefreshEvery is how often the loop runs a pass, and when it
	// runs the first one after the server starts.
	setupRefreshEvery = time.Hour
	// metadataRefreshAge is how old the last good read of a login's
	// metadata may be before it is read again.
	metadataRefreshAge = 24 * time.Hour
	// metadataRetryAfter is how long after a failed read the metadata is
	// read again.
	metadataRetryAfter = time.Hour
)

// refreshTimes answers how often the loop runs a pass (also the wait for
// the first one), how old a good read may be and how long a failed read
// holds the next one back: the constants above, or
// Deployment.RosterRecheckEvery for all three when it is set.
func (h *handler) refreshTimes() (every, age, retry time.Duration) {
	if d := h.dep.RosterRecheckEvery; d > 0 {
		return d, d, d
	}
	return setupRefreshEvery, metadataRefreshAge, metadataRetryAfter
}

// startSetupRefreshes starts the refresh loop: a pass every
// setupRefreshEvery (refreshTimes), the first that long after the start,
// until stopSetupRefreshes. Starting it again while it runs does nothing.
func (h *handler) startSetupRefreshes() {
	every, _, _ := h.refreshTimes()
	h.setupRefreshes.start(every, every, func(ctx context.Context) {
		if n := h.refreshDue(ctx, h.logins.timeNow()); n > 0 {
			log.Printf("company login: %d logins took new details from their provider", n)
		}
	})
}

// stopSetupRefreshes ends the refresh loop and waits for a pass in flight,
// whose reads end with the loop's context.
func (h *handler) stopSetupRefreshes() { h.setupRefreshes.stop() }

// refreshDue runs one pass at now over every company login whose kind
// refreshes (loginKind.refresh) and answers how many of them took new
// details. Each login's read is bounded by the login client's own timeout,
// so a slow or failing address holds the others back no longer than that;
// one login's failure, or a panic in its refresh, never stops the others.
// A pass already running makes this one do nothing.
func (h *handler) refreshDue(ctx context.Context, now time.Time) (refreshed int) {
	if !h.setupRefreshes.running.TryLock() {
		return 0
	}
	defer h.setupRefreshes.running.Unlock()
	list, err := h.db.LoginProviders()
	if err != nil {
		log.Printf("company login: the refresh could not read the logins: %v", err)
		return 0
	}
	for _, p := range list {
		if ctx.Err() != nil {
			break
		}
		k, ok := kindOf(p.Kind)
		if !ok || k.refresh == nil {
			continue
		}
		if h.refreshLogin(ctx, k, p, now) {
			refreshed++
		}
	}
	return refreshed
}

// refreshLogin is refreshDue's call to the kind k's refresh of the login p,
// with a panic or an error logged and answered as nothing changed.
func (h *handler) refreshLogin(ctx context.Context, k loginKind, p metadb.LoginProvider, now time.Time) (changed bool) {
	defer func() {
		if v := recover(); v != nil {
			log.Printf("company login %s: the refresh stopped: %v", p.ID, v)
			changed = false
		}
	}()
	changed, err := k.refresh(h, ctx, p, now)
	if err != nil {
		log.Printf("company login %s: the refresh could not store what it read: %v", p.ID, err)
		return false
	}
	return changed
}
