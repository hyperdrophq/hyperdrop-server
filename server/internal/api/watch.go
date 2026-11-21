package api

import (
	"context"
	"net/http"
	"time"
)

// The long-poll notification route behind the clients' live refresh of an
// account's shares.
//
// Long-poll rather than SSE or WebSocket. One bit travels
// one way, so full duplex buys nothing and WebSocket would cost the server its
// first dependency past CertMagic (the stdlib has none) plus an Upgrade path
// to reason about in origins.go. Against SSE the deciding property is the
// "?since=" cursor: a change that lands while the client is disconnected is
// reported the instant it comes back, which an SSE reconnect only matches with
// Last-Event-ID plumbing, and a change lost across a reconnect is the one
// thing this route must never allow. The client's retry loop IS its reconnect
// logic, which is what makes sleep, a Wi-Fi change and a server restart
// uneventful.
const (
	// defaultWatchTimeout is how long a request parks before answering
	// "nothing happened". Comfortably under the 60 s that proxies and load
	// balancers commonly cut idle connections at.
	defaultWatchTimeout = 50 * time.Second
	// watchMaxPerOwner bounds one account's held connections. Every running
	// app holds one (each Mac, PC and Linux desktop, each phone in use, a
	// stray CLI), and a device back from sleep holds a new one while its old
	// connection lingers until the park ends. Past it the server REFUSES
	// rather than queues: a held connection is the point, so a queued caller
	// would wait for a disconnect that may never come. Refusing lets the
	// client fall back to polling instead.
	watchMaxPerOwner = 16
	// watchMaxTotal bounds the server. This is the guest-containment model:
	// an invited account must not be able to exhaust a 1-vCPU box, and a
	// parked request costs a goroutine and a socket for as long as it holds.
	watchMaxTotal = 256
)

// watchShares blocks until the caller's share listing changes, or, for a
// caller following upload progress, until the uploads into its inboxes
// move, or, for a caller following Shared with me, until that feed moves.
// A listing change is a NOTIFICATION, not data: clients re-read
// GET /api/shares (or the change feed), so the listing shape has no second
// place to drift. Upload progress is the one thing the watch answers as
// data, because it is never journaled and so has no other place to be
// read from as it moves (inboxprogress.go).
//
// A caller follows progress by sending `progress` (the cursor the last
// answer carried); a call with no `since` always does. Its answers carry
// `progress`, the cursor to send next, and when that differs from the one
// sent, `uploads`: EVERY inbox of the caller's with an upload in flight, so
// an inbox missing from it has none.
//
// A caller follows Shared with me by sending `shared`, the cursor of
// GET /api/shared-with-me/changes its last answer carried, or "" for the
// feed's head. The wait then also ends when that feed holds something for
// the caller past it, and the answer carries `shared`, the feed's cursor to
// send next, only when it moved (or was asked for with ""); the caller reads
// the changes from its own cursor. A wait that ended with nothing of the
// caller's in the feed answers `sharedSeen` instead when it looked past the
// cursor sent: the cursor up to which the feed holds nothing for the caller,
// which it sends as `shared` next, so the next wait reads only the rows
// written after it. It is followed only while Teams is on: one
// setting read per request, none per wake, and nothing held per waiter but
// the cursor.
func (h *handler) watchShares(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	// The key is the authenticated account, never request input: it keys a
	// map, and a caller-controlled key grows it without bound (see fairSem).
	owner := u.Username
	if !h.watch.watchSem.tryAcquire(owner) {
		writeRetry(w, http.StatusTooManyRequests, "too-many-watchers",
			"too many open watchers for this account", 5)
		return
	}
	defer h.watch.watchSem.release(owner)

	q := r.URL.Query()
	since, progress := q.Get("since"), q.Get("progress")
	follow := since == "" || q.Has("progress")
	var grants *grantFollow
	if q.Has("shared") && h.teamsOnNow() {
		grants = &grantFollow{since: q.Get("shared")}
		if grants.since == "" {
			head, err := h.db.GrantCursor()
			if err != nil {
				writeRefusal(w, err)
				return
			}
			grants.since, grants.moved, grants.seed = head, head, true
		}
	}
	cursor, changed, err := h.waitForChange(r.Context(), since, owner, progress, follow, grants)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out := map[string]any{"cursor": cursor, "changed": changed}
	if follow {
		next, uploads, _ := h.claims.progressSince(owner, progress)
		out["progress"] = next
		if len(uploads) > 0 {
			out["uploads"] = uploads
		}
	}
	switch {
	case grants == nil:
	case grants.moved != "":
		out["shared"] = grants.moved
	case grants.since != q.Get("shared"):
		out["sharedSeen"] = grants.since
	}
	writeJSON(w, http.StatusOK, out)
}

// grantFollow is one watch following the caller's Shared with me feed:
// since is the cursor it watches from, and moved, once set, the cursor the
// answer carries. A seed is a caller that sent no cursor: it is answered the
// feed's head and its wait does not end for the feed.
type grantFollow struct {
	since, moved string
	seed         bool
}

// woke reports whether the feed ended the wait.
func (g *grantFollow) woke() bool { return g != nil && !g.seed && g.moved != "" }

// grantsMoved sets g.moved to the feed's head once the feed holds something
// for owner past g.since: a row of theirs, a content row of a share they
// view, or a reset (metadb.GrantSince). The head is read after the check, so
// every row at or below it exists by the time the caller reads the feed, and
// a row past it wakes the next watch. A check that finds nothing moves
// g.since to the head that check judged (the batch's Next, read in the same
// snapshot), so the next wake of the same wait reads only the rows written
// after it, and the answer of a wait that ends so carries it as sharedSeen.
func (h *handler) grantsMoved(g *grantFollow, owner string) error {
	if g == nil || g.seed || g.moved != "" {
		return nil
	}
	b, err := h.db.GrantSince(g.since, owner, 1)
	if err != nil {
		return err
	}
	if !(b.Reset || len(b.Changes) > 0) {
		g.since = b.Next
		return nil
	}
	head, err := h.db.GrantCursor()
	if err != nil {
		return err
	}
	g.moved = head
	return nil
}

// waitForChange parks until something of the caller's changed since the
// cursor, the timeout passes, the request ends or the server drains. The
// cursor is the journal's own (metadb.Cursor); a client that holds no
// cursor is answered at once with the current one, so it can start
// watching without a first re-walk. With follow set, owner's upload
// progress moving past the progress cursor ends the wait too, the journal
// cursor unchanged; with grants set, so does the Shared with me feed moving
// (grantsMoved), which it records in grants.
func (h *handler) waitForChange(ctx context.Context, since, owner, progress string, follow bool, grants *grantFollow) (cursor string, changed bool, err error) {
	if since == "" {
		cursor, err = h.db.Cursor()
		return cursor, false, err
	}
	// Subscribe BEFORE the first check: a change landing between a check
	// and the subscription would otherwise be missed until the timeout.
	wake, cancel := h.db.Subscribe()
	defer cancel()
	var moved <-chan struct{}
	if follow {
		var cancelProgress func()
		moved, cancelProgress = h.claims.subscribe(owner)
		defer cancelProgress()
	}
	changedSince := func() (string, bool, error) {
		b, err := h.db.Since(since, owner, 1)
		if err != nil {
			return "", false, err
		}
		if err := h.grantsMoved(grants, owner); err != nil {
			return "", false, err
		}
		if b.Reset || len(b.Changes) > 0 {
			return b.Next, true, nil
		}
		return since, false, nil
	}
	if cursor, changed, err = changedSince(); err != nil || changed || grants.woke() {
		return cursor, changed, err
	}
	if follow && h.claims.progressMoved(owner, progress) {
		return since, false, nil
	}
	timeout := h.watch.watchTimeout
	if timeout <= 0 {
		timeout = defaultWatchTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-wake:
			if cursor, changed, err = changedSince(); err != nil || changed || grants.woke() {
				return cursor, changed, err
			}
		case <-moved:
			if h.claims.progressMoved(owner, progress) {
				return changedSince()
			}
		case <-timer.C:
			return since, false, nil
		case <-ctx.Done():
			return since, false, nil
		case <-h.watch.drain:
			return since, false, nil
		}
	}
}

// watchState is the long-poll surface's own state. Grouped so watch.go and
// shareschanges.go carry it together rather than as loose fields on a handler
// that has nothing else to do with them.
type watchState struct {
	// watchSem bounds how many connections each account may park at once.
	watchSem *fairSem
	// watchTimeout overrides defaultWatchTimeout in tests, where waiting out
	// the real 50 s park would take minutes. Zero = the default.
	watchTimeout time.Duration
	// drain is closed once at shutdown: a closed channel wins every later
	// select, so parked watchers release and new ones never park.
	drain chan struct{}
}
