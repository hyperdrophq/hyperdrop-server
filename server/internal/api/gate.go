package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"hyperdrop/server/internal/metadb"
)

// bcryptSem caps concurrent bcrypt compares. Each costs ~100 ms of pure CPU
// and the routes are unauthenticated, so without a cap a burst of parallel
// password attempts pegs a 1-vCPU box.
var bcryptSem = make(chan struct{}, 2)

// bcryptHashCost is DefaultCost in every shipped server. Tests lower it for
// hashes they create only to exercise request behavior; compare semantics and
// production work factors stay unchanged.
var bcryptHashCost = bcrypt.DefaultCost

// shareBcryptSem adds per-owner fairness to the share-password compares: one
// account's protected shares can hold at most one of the two slots, so a guest
// (or a stranger hammering that guest's links) can't stall everyone else's
// password checks. Login compares keep the plain global cap: their key would
// have to come from request input, and they already have the per-IP lockout.
var shareBcryptSem = newFairSem(cap(bcryptSem), 1)

// passwordMatchesForOwner runs a share-password compare under the owner-fair
// cap. aborted = ctx ended while queueing for a slot (the client gave up), and
// is reported separately from a wrong password so a disconnect never counts
// against the guess budget of whoever's IP it was.
func passwordMatchesForOwner(ctx context.Context, owner, hash, password string) (matched, aborted bool) {
	if !shareBcryptSem.acquire(ctx, owner) {
		return false, true
	}
	defer shareBcryptSem.release(owner)
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil, false
}

// passwordSubmit verifies a submitted password, sets the access cookie, and
// redirects to `next` (default the listing). Wrong password re-renders the
// form with a 401 and an error message.
func (h *handler) passwordSubmit(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// Any kind: this is how a password-protected INBOX's form
	// submits too, so the kind rule cannot apply here. Every question the
	// form asks is a column of the row, so the row is all it reads.
	sh, ok := h.visibleShareAnyVia(r, h.viewMeta)
	if !ok || sh.PasswordHash == "" {
		http.NotFound(w, r)
		return
	}
	ip, now := clientIP(r), time.Now()
	if until, blocked := h.limits.pw.blockedUntil(ip, now); blocked {
		h.renderLockedOut(w, until, now)
		return
	}
	// The form is tiny; anything bigger is abuse, not a password.
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		writeError(w, http.StatusBadRequest, "bad form")
		return
	}
	// Only accept a genuinely-local path for `next`: no scheme, no host, not
	// a protocol-relative "//evil.com" (which browsers treat as absolute and
	// cross-origin), and no backslash (browsers normalize "\" to "/", so
	// "/\evil.com" would become "//evil.com" too); otherwise fall back to
	// the share's own listing.
	next := "/share/" + id
	if sh.Inbox {
		next = "/receive/" + id
	}
	if u, err := url.Parse(r.FormValue("next")); err == nil && u.Scheme == "" && u.Host == "" &&
		strings.HasPrefix(u.Path, "/") && !strings.HasPrefix(u.Path, "//") &&
		!strings.Contains(u.Path, "\\") {
		next = u.Path
	}
	matched, aborted := passwordMatchesForOwner(r.Context(), sh.Owner, sh.PasswordHash, r.FormValue("password"))
	if aborted {
		return // client gave up waiting for a compare slot
	}
	if !matched {
		h.limits.pw.fail(ip, now)
		if until, blocked := h.limits.pw.blockedUntil(ip, now); blocked {
			h.renderLockedOut(w, until, now)
			return
		}
		h.renderPasswordForm(w, r, id, next, "Incorrect password. Try again.", http.StatusUnauthorized)
		return
	}
	h.limits.pw.success(ip)
	h.setAccessCookie(w, r, id, sh.PasswordGen)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// rateLimits are the server's throttles, in one place.
//
// pw and login are SEPARATE instances on purpose: sharing one would let an
// attacker guessing a share password lock the owner out of signing in.
type rateLimits struct {
	// pw throttles share-password guessing.
	pw *pwLimiter
	// login throttles account logins.
	login *pwLimiter
	// create throttles share creation per account (non-admins; an admin owns
	// the box).
	create *createLimiter
}

// visibleShare answers the question every public route asks first: does
// this share exist for the outside world at all? Missing, expired, or owned
// by a suspended, expired or deleted account are all the same answer, and
// the caller renders it (404 page, JSON 404), which is the only part that
// differs.
//
// An inbox is refused here: its only public surface is /receive/{id} and the
// upload PUT, which resolve through visibleInbox. Refusing in one place
// is what makes a new consumer inherit the containment.
//
// An id the database does not hold falls back to the relay registry
// (server/internal/liveshare): a live share has no row and no expiry of its
// own, so it skips straight to the owner-active check. This is the ONE
// fallback point, so a live share answers every public route with no second
// implementation.
func (h *handler) visibleShare(r *http.Request) (shareView, bool) {
	return h.visibleShareVia(r, h.view)
}

// visibleShareVia is visibleShare over a caller-chosen read, so a route that
// needs no file list can gate on the windowed read.
func (h *handler) visibleShareVia(r *http.Request, read func(string) (shareView, error)) (shareView, bool) {
	v, ok := h.visibleShareAnyVia(r, read)
	if !ok || v.Inbox {
		return shareView{}, false
	}
	return v, true
}

// visibleShareAny is visibleShare without the kind rule: exists, not expired,
// owner active. The /receive handlers and /unlock build on it.
func (h *handler) visibleShareAny(r *http.Request) (shareView, bool) {
	return h.visibleShareAnyVia(r, h.view)
}

func (h *handler) visibleShareAnyVia(r *http.Request, read func(string) (shareView, error)) (shareView, bool) {
	v, err := read(r.PathValue("id"))
	if err != nil {
		rec, ok := h.liveShareReg.Get(r.PathValue("id"))
		if !ok {
			return shareView{}, false
		}
		v = liveShareView(rec)
	}
	if v.Expired() {
		return shareView{}, false
	}
	// A suspended, expired, or deleted owner takes their public links with
	// them; re-enabling restores everything.
	if u, err := h.db.User(v.Owner); err != nil || !u.Active(time.Now()) {
		return shareView{}, false
	}
	return v, true
}

// visibleInbox resolves an inbox for the /receive routes: anything that is
// not an inbox answers 404, so a share id pasted into a /receive URL reveals
// nothing.
func (h *handler) visibleInbox(r *http.Request) (shareView, bool) {
	v, ok := h.visibleShareAny(r)
	if !ok || !v.Inbox {
		return shareView{}, false
	}
	return v, true
}

// loadPublicShare fetches the share for a public route and enforces access:
// 404 if missing or expired; for a password-protected share, access requires
// a valid access cookie or a correct ?pw= query. Otherwise it renders the
// HTML password form (browser path) so the file bytes are never served.
func (h *handler) loadPublicShare(w http.ResponseWriter, r *http.Request) (shareView, bool) {
	return h.loadPublicShareVia(w, r, h.view)
}

// loadPublicShareVia is loadPublicShare over a caller-chosen read; see
// visibleShareVia for why a route would want the windowed one.
func (h *handler) loadPublicShareVia(w http.ResponseWriter, r *http.Request,
	read func(string) (shareView, error)) (shareView, bool) {
	v, ok := h.visibleShareVia(r, read)
	if !ok {
		http.NotFound(w, r)
		return shareView{}, false
	}
	v, ok = h.enforceAccess(w, r, v)
	if !ok {
		return shareView{}, false
	}
	if v.SourceMissing {
		h.renderUnavailable(w, v)
		return shareView{}, false
	}
	return v, true
}

// enforceAccess is loadPublicShare's second half, split out for callers
// that already hold the share: serveFile loads it to check the owner-bearer
// bypass before it knows whether the password gate applies.
func (h *handler) enforceAccess(w http.ResponseWriter, r *http.Request, v shareView) (shareView, bool) {
	if v.PasswordHash == "" {
		return v, true
	}
	if h.validAccess(r, v.ID, v.PasswordGen) {
		return v, true
	}
	// ?pw= burns the same per-IP guess budget as the form; otherwise the
	// lockout is trivially sidestepped by brute-forcing the query parameter.
	if pw := r.URL.Query().Get("pw"); pw != "" {
		ip, now := clientIP(r), time.Now()
		if until, blocked := h.limits.pw.blockedUntil(ip, now); blocked {
			h.renderLockedOut(w, until, now)
			return shareView{}, false
		}
		matched, aborted := passwordMatchesForOwner(r.Context(), v.Owner, v.PasswordHash, pw)
		if aborted {
			return shareView{}, false // client gave up waiting for a compare slot
		}
		if matched {
			h.limits.pw.success(ip)
			h.setAccessCookie(w, r, v.ID, v.PasswordGen)
			return v, true
		}
		h.limits.pw.fail(ip, now)
		if until, blocked := h.limits.pw.blockedUntil(ip, now); blocked {
			h.renderLockedOut(w, until, now)
			return shareView{}, false
		}
	}
	// Browser: show the password form, pre-filling the current path as `next`.
	h.renderPasswordForm(w, r, v.ID, r.URL.RequestURI(), "", http.StatusOK)
	return shareView{}, false
}

// ownedShare loads a share for an authenticated share route and enforces
// ownership: every role, an admin included, only ever sees their own shares,
// anything else is a plain 404 indistinguishable from a share that does not
// exist. ok=false means the response has been written.
func (h *handler) ownedShare(w http.ResponseWriter, r *http.Request) (shareView, metadb.User, bool) {
	return h.ownedShareVia(w, r, h.view)
}

// ownedShareMeta is ownedShare over the windowed read, for routes that never
// walk the file list (upload, batch, thumbs).
func (h *handler) ownedShareMeta(w http.ResponseWriter, r *http.Request) (shareView, metadb.User, bool) {
	return h.ownedShareVia(w, r, h.viewCapped)
}

func (h *handler) ownedShareVia(w http.ResponseWriter, r *http.Request,
	read func(string) (shareView, error)) (shareView, metadb.User, bool) {
	u := reqUser(r)
	v, err := read(r.PathValue("id"))
	switch {
	case errors.Is(err, metadb.ErrNotFound):
		writeErrorCode(w, http.StatusNotFound, "not-found", "share not found")
		return shareView{}, u, false
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
		return shareView{}, u, false
	case v.Owner != u.Username:
		writeErrorCode(w, http.StatusNotFound, "not-found", "share not found")
		return shareView{}, u, false
	}
	return v, u, true
}
