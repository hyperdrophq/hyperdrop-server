package api

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"hyperdrop/server/internal/store"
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
// password checks. Login compares keep the plain global cap — their key would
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

// visibleShare answers the question every public route asks first: does this
// share exist for the outside world at all? Missing, expired, or owned by a
// suspended/expired/deleted account are all the same answer — the caller
// renders it (404 page, JSON 404), which is the only part that differs.
//
// One function because the three routes used to spell it out themselves and
// they did not agree: /share/{id}/status checked existence and expiry but NOT
// the owner, so a suspended account's file names and upload progress stayed
// readable while /share/{id} for the same share correctly 404'd.
//
// An id the store does not hold falls back to the stream registry
// (server/internal/stream): a stream share has no meta.json and no expiry of its
// own (it dies when its owner's client goes away, not on a clock), so it
// skips straight to the owner-active check every stored share also passes
// through. This is the ONE fallback point: every public route (/share, /view,
// /download, /zip, /unlock, the status poll) reaches it through visibleShare
// or loadPublicShare, so a stream share answers all of them with no second
// implementation.
func (h *handler) visibleShare(r *http.Request) (store.Share, bool) {
	return h.visibleShareVia(r, h.st.Get)
}

// visibleShareVia is visibleShare over a caller-chosen read, so a public
// route that needs no file list can gate on META alone.
//
// It exists for the same reason ownedShareMeta does, and the cost is the same
// one: h.st.Get replays the whole entries log, and a gallery fires one /thumb
// per file, so gating tiles through it made a 2,000-photo page 2,000 full
// replays (about 2.6 s of CPU on a laptop, four to six times that on a 1-vCPU
// box) for every fresh viewer.
func (h *handler) visibleShareVia(r *http.Request, read func(string) (store.Share, error)) (store.Share, bool) {
	sh, ok := h.visibleShareAnyVia(r, read)
	// A receive request's content is NEVER served publicly: its only public
	// surface is /req/{id} and the upload PUT, which resolve it through
	// visibleRequest instead. Refusing here covers every read route in one
	// place, so a new consumer of visibleShare inherits the containment.
	if !ok || sh.Receive {
		return store.Share{}, false
	}
	return sh, true
}

// visibleShareAny is visibleShare without the kind rule: exists, not
// expired, owner active. The /req handlers and /unlock (which must keep
// resolving password-protected requests) build on it.
func (h *handler) visibleShareAny(r *http.Request) (store.Share, bool) {
	return h.visibleShareAnyVia(r, h.st.Get)
}

func (h *handler) visibleShareAnyVia(r *http.Request, read func(string) (store.Share, error)) (store.Share, bool) {
	sh, err := read(r.PathValue("id"))
	if err != nil {
		rec, ok := h.streamReg.Get(r.PathValue("id"))
		if !ok {
			return store.Share{}, false
		}
		sh = streamShareOf(rec)
	}
	if sh.Expired() {
		return store.Share{}, false
	}
	// A suspended, expired, or deleted owner takes their public links with
	// them — same 404 as an expired share; re-enabling restores everything.
	if u, err := h.um.Get(sh.Owner); err != nil || !u.Active(time.Now()) {
		return store.Share{}, false
	}
	return sh, true
}

// visibleRequest resolves a receive request for the /req routes: same
// existence rules, and anything that is NOT a request answers 404, so a
// share id pasted into a /req URL reveals nothing.
func (h *handler) visibleRequest(r *http.Request) (store.Share, bool) {
	sh, ok := h.visibleShareAny(r)
	if !ok || !sh.Receive {
		return store.Share{}, false
	}
	return sh, true
}

// loadPublicShare fetches the share for a public route and enforces access:
// 404 if missing or expired; for a password-protected share, access requires
// a valid access cookie or a correct ?pw= query. Otherwise it renders the
// HTML password form (browser path) so the file bytes are never served.
func (h *handler) loadPublicShare(w http.ResponseWriter, r *http.Request) (store.Share, bool) {
	return h.loadPublicShareVia(w, r, h.st.Get)
}

// loadPublicShareVia is loadPublicShare over a caller-chosen read; see
// visibleShareVia for why a route would want the meta-only one.
func (h *handler) loadPublicShareVia(w http.ResponseWriter, r *http.Request,
	read func(string) (store.Share, error)) (store.Share, bool) {
	sh, ok := h.visibleShareVia(r, read)
	if !ok {
		http.NotFound(w, r)
		return store.Share{}, false
	}
	sh, ok = h.enforceAccess(w, r, sh)
	if !ok {
		return store.Share{}, false
	}
	if sh.SourceMissing {
		h.renderUnavailable(w, sh)
		return store.Share{}, false
	}
	return sh, true
}

// enforceAccess is loadPublicShare's second half, split out for callers that
// already hold the share: serveFile loads it to check the owner-bearer bypass
// before it knows whether the password gate applies, and re-loading here cost
// a second readMeta plus a FULL entries.jsonl replay on every /view and
// /download.
func (h *handler) enforceAccess(w http.ResponseWriter, r *http.Request, sh store.Share) (store.Share, bool) {
	if sh.PasswordHash == "" {
		return sh, true
	}
	if h.validAccess(r, sh.ID, sh.PasswordGen) {
		return sh, true
	}
	// ?pw= burns the same per-IP guess budget as the form — otherwise the
	// lockout is trivially sidestepped by brute-forcing the query parameter.
	if pw := r.URL.Query().Get("pw"); pw != "" {
		ip, now := clientIP(r), time.Now()
		if until, blocked := h.limits.pw.blockedUntil(ip, now); blocked {
			h.renderLockedOut(w, until, now)
			return store.Share{}, false
		}
		matched, aborted := passwordMatchesForOwner(r.Context(), sh.Owner, sh.PasswordHash, pw)
		if aborted {
			return store.Share{}, false // client gave up waiting for a compare slot
		}
		if matched {
			h.limits.pw.success(ip)
			h.setAccessCookie(w, r, sh.ID, sh.PasswordGen)
			return sh, true
		}
		h.limits.pw.fail(ip, now)
		if until, blocked := h.limits.pw.blockedUntil(ip, now); blocked {
			h.renderLockedOut(w, until, now)
			return store.Share{}, false
		}
	}
	// Browser: show the password form, pre-filling the current path as `next`.
	h.renderPasswordForm(w, r, sh.ID, r.URL.RequestURI(), "", http.StatusOK)
	return store.Share{}, false
}

// passwordSubmit verifies a submitted password, sets the access cookie, and
// redirects to `next` (default the listing). Wrong password re-renders the
// form with a 401 and an error message.
func (h *handler) passwordSubmit(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// Any kind: this is how a password-protected RECEIVE request's form
	// submits too, so the kind rule cannot apply here.
	sh, ok := h.visibleShareAny(r)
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
	// the share's own listing.
	next := "/share/" + id
	if sh.Receive {
		next = "/req/" + id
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
