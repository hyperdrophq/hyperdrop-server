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

// dropBcryptSem adds per-owner fairness to the drop-password compares: one
// account's protected drops can hold at most one of the two slots, so a guest
// (or a stranger hammering that guest's links) can't stall everyone else's
// password checks. Login compares keep the plain global cap: their key would
// have to come from request input, and they already have the per-IP lockout.
var dropBcryptSem = newFairSem(cap(bcryptSem), 1)

// passwordMatchesForOwner runs a drop-password compare under the owner-fair
// cap. aborted = ctx ended while queueing for a slot (the client gave up), and
// is reported separately from a wrong password so a disconnect never counts
// against the guess budget of whoever's IP it was.
func passwordMatchesForOwner(ctx context.Context, owner, hash, password string) (matched, aborted bool) {
	if !dropBcryptSem.acquire(ctx, owner) {
		return false, true
	}
	defer dropBcryptSem.release(owner)
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil, false
}

// passwordSubmit verifies a submitted password, sets the access cookie, and
// redirects to `next` (default the listing). Wrong password re-renders the
// form with a 401 and an error message.
func (h *handler) passwordSubmit(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// Any kind: this is how a password-protected CATCH's form
	// submits too, so the kind rule cannot apply here. Every question the
	// form asks is a column of the row, so the row is all it reads.
	sh, ok := h.visibleDropAnyVia(r, h.viewMeta)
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
	// the drop's own listing.
	next := "/drop/" + id
	if sh.Catch {
		next = "/catch/" + id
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
// attacker guessing a drop password lock the owner out of signing in.
type rateLimits struct {
	// pw throttles drop-password guessing.
	pw *pwLimiter
	// login throttles account logins.
	login *pwLimiter
	// create throttles drop creation per account (non-admins; an admin owns
	// the box).
	create *createLimiter
}

// visibleDrop answers the question every public route asks first: does
// this drop exist for the outside world at all? Missing, expired, or owned
// by a suspended, expired or deleted account are all the same answer, and
// the caller renders it (404 page, JSON 404), which is the only part that
// differs.
//
// A catch is refused here: its only public surface is /catch/{id} and the
// upload PUT, which resolve through visibleCatch. Refusing in one place
// is what makes a new consumer inherit the containment.
//
// An id the database does not hold falls back to the relay registry
// (server/internal/livedrop): a live drop has no row and no expiry of its
// own, so it skips straight to the owner-active check. This is the ONE
// fallback point, so a live drop answers every public route with no second
// implementation.
func (h *handler) visibleDrop(r *http.Request) (dropView, bool) {
	return h.visibleDropVia(r, h.view)
}

// visibleDropVia is visibleDrop over a caller-chosen read, so a route that
// needs no file list can gate on the windowed read.
func (h *handler) visibleDropVia(r *http.Request, read func(string) (dropView, error)) (dropView, bool) {
	v, ok := h.visibleDropAnyVia(r, read)
	if !ok || v.Catch {
		return dropView{}, false
	}
	return v, true
}

// visibleDropAny is visibleDrop without the kind rule: exists, not expired,
// owner active. The /catch handlers and /unlock build on it.
func (h *handler) visibleDropAny(r *http.Request) (dropView, bool) {
	return h.visibleDropAnyVia(r, h.view)
}

func (h *handler) visibleDropAnyVia(r *http.Request, read func(string) (dropView, error)) (dropView, bool) {
	v, err := read(r.PathValue("id"))
	if err != nil {
		rec, ok := h.liveDropReg.Get(r.PathValue("id"))
		if !ok {
			return dropView{}, false
		}
		v = liveDropView(rec)
	}
	if v.Expired() {
		return dropView{}, false
	}
	// A suspended, expired, or deleted owner takes their public links with
	// them; re-enabling restores everything.
	if u, err := h.db.User(v.Owner); err != nil || !u.Active(time.Now()) {
		return dropView{}, false
	}
	return v, true
}

// visibleCatch resolves a catch for the /catch routes: anything that is
// not a catch answers 404, so a drop id pasted into a /catch URL reveals
// nothing.
func (h *handler) visibleCatch(r *http.Request) (dropView, bool) {
	v, ok := h.visibleDropAny(r)
	if !ok || !v.Catch {
		return dropView{}, false
	}
	return v, true
}

// loadPublicDrop fetches the drop for a public route and enforces access:
// 404 if missing or expired; for a password-protected drop, access requires
// a valid access cookie or a correct ?pw= query. Otherwise it renders the
// HTML password form (browser path) so the file bytes are never served.
func (h *handler) loadPublicDrop(w http.ResponseWriter, r *http.Request) (dropView, bool) {
	return h.loadPublicDropVia(w, r, h.view)
}

// loadPublicDropVia is loadPublicDrop over a caller-chosen read; see
// visibleDropVia for why a route would want the windowed one.
func (h *handler) loadPublicDropVia(w http.ResponseWriter, r *http.Request,
	read func(string) (dropView, error)) (dropView, bool) {
	v, ok := h.visibleDropVia(r, read)
	if !ok {
		http.NotFound(w, r)
		return dropView{}, false
	}
	v, ok = h.enforceAccess(w, r, v)
	if !ok {
		return dropView{}, false
	}
	if v.SourceMissing {
		h.renderUnavailable(w, v)
		return dropView{}, false
	}
	return v, true
}

// enforceAccess is loadPublicDrop's second half, split out for callers
// that already hold the drop: serveFile loads it to check the owner-bearer
// bypass before it knows whether the password gate applies.
func (h *handler) enforceAccess(w http.ResponseWriter, r *http.Request, v dropView) (dropView, bool) {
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
			return dropView{}, false
		}
		matched, aborted := passwordMatchesForOwner(r.Context(), v.Owner, v.PasswordHash, pw)
		if aborted {
			return dropView{}, false // client gave up waiting for a compare slot
		}
		if matched {
			h.limits.pw.success(ip)
			h.setAccessCookie(w, r, v.ID, v.PasswordGen)
			return v, true
		}
		h.limits.pw.fail(ip, now)
		if until, blocked := h.limits.pw.blockedUntil(ip, now); blocked {
			h.renderLockedOut(w, until, now)
			return dropView{}, false
		}
	}
	// Browser: show the password form, pre-filling the current path as `next`.
	h.renderPasswordForm(w, r, v.ID, r.URL.RequestURI(), "", http.StatusOK)
	return dropView{}, false
}

// ownedDrop loads a drop for an authenticated drop route and enforces
// ownership: every role, an admin included, only ever sees their own drops,
// anything else is a plain 404 indistinguishable from a drop that does not
// exist. ok=false means the response has been written.
func (h *handler) ownedDrop(w http.ResponseWriter, r *http.Request) (dropView, metadb.User, bool) {
	return h.ownedDropVia(w, r, h.view)
}

// ownedDropMeta is ownedDrop over the windowed read, for routes that never
// walk the file list (upload, batch, thumbs).
func (h *handler) ownedDropMeta(w http.ResponseWriter, r *http.Request) (dropView, metadb.User, bool) {
	return h.ownedDropVia(w, r, h.viewCapped)
}

func (h *handler) ownedDropVia(w http.ResponseWriter, r *http.Request,
	read func(string) (dropView, error)) (dropView, metadb.User, bool) {
	u := reqUser(r)
	v, err := read(r.PathValue("id"))
	switch {
	case errors.Is(err, metadb.ErrNotFound):
		writeErrorCode(w, http.StatusNotFound, "not-found", "drop not found")
		return dropView{}, u, false
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
		return dropView{}, u, false
	case v.Owner != u.Username:
		writeErrorCode(w, http.StatusNotFound, "not-found", "drop not found")
		return dropView{}, u, false
	}
	return v, u, true
}
