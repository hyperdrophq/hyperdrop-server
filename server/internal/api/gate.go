package api

import (
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"hyperdrop/server/internal/store"
)

// loadPublicShare fetches the share for a public route and enforces access:
// 404 if missing or expired; for a password-protected share, access requires
// a valid access cookie or a correct ?pw= query. Otherwise it renders the
// HTML password form (browser path) so the file bytes are never served.
func (h *handler) loadPublicShare(w http.ResponseWriter, r *http.Request) (store.Share, bool) {
	sh, err := h.st.Get(r.PathValue("id"))
	if err != nil || sh.Expired() {
		http.NotFound(w, r)
		return store.Share{}, false
	}
	if sh.PasswordHash == "" {
		return sh, true
	}
	if h.validAccess(r, sh.ID, sh.PasswordGen) {
		return sh, true
	}
	if pw := r.URL.Query().Get("pw"); pw != "" &&
		bcrypt.CompareHashAndPassword([]byte(sh.PasswordHash), []byte(pw)) == nil {
		h.setAccessCookie(w, r, sh.ID, sh.PasswordGen)
		return sh, true
	}
	// Browser: show the password form, pre-filling the current path as `next`.
	h.renderPasswordForm(w, sh.ID, r.URL.RequestURI(), "", http.StatusOK)
	return store.Share{}, false
}

// passwordSubmit verifies a submitted password, sets the access cookie, and
// redirects to `next` (default the listing). Wrong password re-renders the
// form with a 401 and an error message.
func (h *handler) passwordSubmit(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sh, err := h.st.Get(id)
	if err != nil || sh.Expired() || sh.PasswordHash == "" {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		writeError(w, http.StatusBadRequest, "bad form")
		return
	}
	// Only accept a genuinely-local path for `next`: no scheme, no host, not
	// a protocol-relative "//evil.com" (which browsers treat as absolute and
	// cross-origin), and no backslash (browsers normalize "\" to "/", so
	// "/\evil.com" would become "//evil.com" too) — otherwise fall back to
	// the share's own listing.
	next := "/s/" + id
	if u, err := url.Parse(r.FormValue("next")); err == nil && u.Scheme == "" && u.Host == "" &&
		strings.HasPrefix(u.Path, "/") && !strings.HasPrefix(u.Path, "//") &&
		!strings.Contains(u.Path, "\\") {
		next = u.Path
	}
	if bcrypt.CompareHashAndPassword([]byte(sh.PasswordHash), []byte(r.FormValue("password"))) != nil {
		h.renderPasswordForm(w, id, next, "Incorrect password — try again.", http.StatusUnauthorized)
		return
	}
	h.setAccessCookie(w, r, id, sh.PasswordGen)
	http.Redirect(w, r, next, http.StatusSeeOther)
}
