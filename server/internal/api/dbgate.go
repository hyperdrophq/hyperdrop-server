package api

import (
	"errors"
	"net/http"
	"time"

	"hyperdrop/server/internal/metadb"
)

// visibleView answers the question every public route asks first: does
// this drop exist for the outside world at all? Missing, expired, or owned
// by a suspended, expired or deleted account are all the same answer, and
// the caller renders it (404 page, JSON 404), which is the only part that
// differs.
//
// A catch is refused here: its only public surface is /catch/{id} and the
// upload PUT, which resolve through visibleCatchView. Refusing in one place
// is what makes a new consumer inherit the containment.
//
// An id the database does not hold falls back to the relay registry
// (server/internal/livedrop): a live drop has no row and no expiry of its
// own, so it skips straight to the owner-active check. This is the ONE
// fallback point, so a live drop answers every public route with no second
// implementation.
func (h *handler) visibleView(r *http.Request) (dropView, bool) {
	return h.visibleViewVia(r, h.view)
}

// visibleViewVia is visibleView over a caller-chosen read, so a route that
// needs no file list can gate on the windowed read.
func (h *handler) visibleViewVia(r *http.Request, read func(string) (dropView, error)) (dropView, bool) {
	v, ok := h.visibleViewAnyVia(r, read)
	if !ok || v.Catch {
		return dropView{}, false
	}
	return v, true
}

// visibleViewAny is visibleView without the kind rule: exists, not expired,
// owner active. The /catch handlers and /unlock build on it.
func (h *handler) visibleViewAny(r *http.Request) (dropView, bool) {
	return h.visibleViewAnyVia(r, h.view)
}

func (h *handler) visibleViewAnyVia(r *http.Request, read func(string) (dropView, error)) (dropView, bool) {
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

// visibleCatchView resolves a catch for the /catch routes: anything that is
// not a catch answers 404, so a drop id pasted into a /catch URL reveals
// nothing.
func (h *handler) visibleCatchView(r *http.Request) (dropView, bool) {
	v, ok := h.visibleViewAny(r)
	if !ok || !v.Catch {
		return dropView{}, false
	}
	return v, true
}

// loadPublicView fetches the drop for a public route and enforces access:
// 404 if missing or expired; for a password-protected drop, access requires
// a valid access cookie or a correct ?pw= query. Otherwise it renders the
// HTML password form (browser path) so the file bytes are never served.
func (h *handler) loadPublicView(w http.ResponseWriter, r *http.Request) (dropView, bool) {
	return h.loadPublicViewVia(w, r, h.view)
}

// loadPublicViewVia is loadPublicView over a caller-chosen read; see
// visibleViewVia for why a route would want the windowed one.
func (h *handler) loadPublicViewVia(w http.ResponseWriter, r *http.Request,
	read func(string) (dropView, error)) (dropView, bool) {
	v, ok := h.visibleViewVia(r, read)
	if !ok {
		http.NotFound(w, r)
		return dropView{}, false
	}
	v, ok = h.enforceAccessView(w, r, v)
	if !ok {
		return dropView{}, false
	}
	if v.SourceMissing {
		h.renderUnavailableView(w, v)
		return dropView{}, false
	}
	return v, true
}

// enforceAccessView is loadPublicView's second half, split out for callers
// that already hold the drop: serveFile loads it to check the owner-bearer
// bypass before it knows whether the password gate applies.
func (h *handler) enforceAccessView(w http.ResponseWriter, r *http.Request, v dropView) (dropView, bool) {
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

// ownedView loads a drop for an authenticated drop route and enforces
// ownership: a non-admin only ever sees their own drops, anything else is a
// plain 404 indistinguishable from a drop that does not exist. ok=false
// means the response has been written.
func (h *handler) ownedView(w http.ResponseWriter, r *http.Request) (dropView, metadb.User, bool) {
	return h.ownedViewVia(w, r, h.view)
}

// ownedViewMeta is ownedView over the windowed read, for routes that never
// walk the file list (upload, batch, thumbs).
func (h *handler) ownedViewMeta(w http.ResponseWriter, r *http.Request) (dropView, metadb.User, bool) {
	return h.ownedViewVia(w, r, h.viewCapped)
}

func (h *handler) ownedViewVia(w http.ResponseWriter, r *http.Request,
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
	case v.Owner != u.Username && !u.IsAdmin():
		writeErrorCode(w, http.StatusNotFound, "not-found", "drop not found")
		return dropView{}, u, false
	}
	return v, u, true
}
