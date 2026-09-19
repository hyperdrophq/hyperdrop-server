package api

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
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
// password checks. Login compares keep the plain global cap — their key would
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
	// submits too, so the kind rule cannot apply here.
	sh, ok := h.visibleViewAny(r)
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
	// "/\evil.com" would become "//evil.com" too) — otherwise fall back to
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
		h.renderPasswordForm(w, r, id, next, "Incorrect password — try again.", http.StatusUnauthorized)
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
