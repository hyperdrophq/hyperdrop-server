package api

import (
	"net/http"
	"time"
)

// The long-poll notification route behind the Finder mount's live refresh.
//
// Long-poll rather than SSE or WebSocket, decided 2026-08-01. One bit travels
// one way, so full duplex buys nothing and WebSocket would cost the server its
// first dependency past CertMagic (the stdlib has none) plus an Upgrade path
// to reason about in origins.go. Against SSE the deciding property is the
// "?since=" cursor: a change that lands while the client is disconnected is
// reported the instant it comes back, which an SSE reconnect only matches with
// Last-Event-ID plumbing — and losing a change across a reconnect is exactly
// the bug this route exists to fix. The client's retry loop IS its reconnect
// logic, which is what makes sleep, a Wi-Fi change and a server restart
// uneventful.
const (
	// defaultWatchTimeout is how long a request parks before answering
	// "nothing happened". Comfortably under the 60 s that proxies and load
	// balancers commonly cut idle connections at.
	defaultWatchTimeout = 50 * time.Second
	// watchMaxPerOwner bounds one account's held connections: a Mac may hold
	// the app's watcher plus a stray CLI, and a person may own more than one
	// Mac. Past it the server REFUSES rather than queues — a held connection
	// is the point, so a queued caller would wait for a disconnect that may
	// never come. Refusing lets the client fall back to polling instead.
	watchMaxPerOwner = 4
	// watchMaxTotal bounds the server. This is the guest-containment model:
	// an invited account must not be able to exhaust a 1-vCPU box, and a
	// parked request costs a goroutine and a socket for as long as it holds.
	watchMaxTotal = 256
)

// watchShares blocks until the caller's share listing changes. The response is
// a NOTIFICATION, not data: clients re-read GET /api/shares, so the listing
// shape has no second place to drift.
func (h *handler) watchShares(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	// The key is the authenticated account, never request input — it keys a
	// map, and a caller-controlled key grows it without bound (see fairSem).
	owner := u.Username
	if !h.watchSem.tryAcquire(owner) {
		w.Header().Set("Retry-After", "5")
		writeErrorCode(w, http.StatusTooManyRequests, "too-many-watchers",
			"too many open watchers for this account")
		return
	}
	defer h.watchSem.release(owner)

	timeout := h.watchTimeout
	if timeout <= 0 {
		timeout = defaultWatchTimeout
	}
	cursor, changed := h.changes.Wait(r.Context(), owner, u.IsAdmin(),
		r.URL.Query().Get("since"), timeout)
	writeJSON(w, http.StatusOK, map[string]any{"cursor": cursor, "changed": changed})
}
