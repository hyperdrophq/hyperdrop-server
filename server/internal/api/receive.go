package api

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"

	"hyperdrop/server/internal/store"
)

// receiveNoteLimit caps the message a request's upload page shows. The
// byte/file caps themselves are OPTIONAL and default to unlimited: the
// owner's quota is the standing bound, and a per-request cap exists only
// when the owner asks for one at creation.
const receiveNoteLimit = 500

// visitorTTL is how long one sender's grouping token lives: long enough for a
// slow drop of many files, short enough that a shared browser does not group
// next week's sender with this one.
const visitorTTL = 12 * time.Hour

// visitorCookieName is the per-link grouping cookie. It carries NO authority:
// no gate consults it, and it is scoped to this link's upload path so it never
// reaches the file origin. "hdv_" cannot be read as the access cookie's
// "hd_" + id, share ids being 10-char base58, an alphabet with no underscore.
func visitorCookieName(id string) string { return "hdv_" + id }

// validVisitor accepts only what visitorSession mints: 22 base64url
// characters. Anything else is ignored and replaced, so nothing an uploader
// supplies is ever recorded on a file entry.
func validVisitor(v string) bool {
	if len(v) != 22 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

// readVisitor returns the grouping token this sender already carries, or ""
// when it carries none. The UPLOAD reads and never mints: minting there would
// hand a cookieless client (curl, a browser refusing cookies) a fresh token
// per file, turning one person's drop into one group per file, which is the
// opposite of what the token is for.
func readVisitor(r *http.Request, id string) string {
	if c, err := r.Cookie(visitorCookieName(id)); err == nil && validVisitor(c.Value) {
		return c.Value
	}
	return ""
}

// visitorSession returns this sender's grouping token, minting one when the
// browser carries none. It is what turns "these six files" into "these six
// files from ONE person". Only the upload PAGE mints, because that is the one
// request a browser makes before any file moves.
func (h *handler) visitorSession(w http.ResponseWriter, r *http.Request, id string) string {
	if v := readVisitor(r, id); v != "" {
		return v
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	v := base64.RawURLEncoding.EncodeToString(buf)
	http.SetCookie(w, &http.Cookie{
		Name: visitorCookieName(id), Value: v,
		Path: "/req/" + id, MaxAge: int(visitorTTL / time.Second),
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: r.TLS != nil,
	})
	return v
}

// receivePage serves GET /req/{id}: the public upload page. A protected
// request shows the shared password form first (same cookie, same lockout);
// a closed request renders the page in its closed state rather than 404,
// so a sender with the link learns the state instead of suspecting a typo.
func (h *handler) receivePage(w http.ResponseWriter, r *http.Request) {
	sh, ok := h.visibleRequest(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	sh, ok = h.enforceAccess(w, r, sh)
	if !ok {
		return
	}
	// A link unfurler gets an Open Graph card, so a pasted request link
	// shows a real preview in chat apps. Only the page copy the sender
	// would see anyway (name and note), never received content; a
	// protected request never reaches here for a bot (the password form
	// above carries the generic protected card).
	if isUnfurler(r.UserAgent()) {
		desc := sh.Note
		if desc == "" {
			desc = "Drop files here from your browser"
		}
		h.renderCard(w, h.newCard(r, sh.Name, desc+" · "+cardFooter, "/req/"+sh.ID))
		return
	}
	noIndex(w)
	// The sender's grouping token rides the uploads below automatically, so
	// the page's JS never handles an identity of its own.
	_ = h.visitorSession(w, r, sh.ID)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = receiveTmpl.Execute(w, receiveData{ID: sh.ID, Name: sh.Name,
		Note: sh.Note, Closed: sh.Closed})
}

// receiveUpload serves PUT /req/{id}/files/{name}: the anonymous upload.
// Gate order: request exists (404) -> password cookie (401 JSON, the page
// re-establishes it) -> open (403) -> name valid -> caps -> the store's
// owner-quota/reserve chain, which resolves the owner from the share meta,
// so the bytes are charged to the request's owner.
func (h *handler) receiveUpload(w http.ResponseWriter, r *http.Request) {
	sh, ok := h.visibleRequest(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if sh.PasswordHash != "" && !h.validAccess(r, sh.ID, sh.PasswordGen) {
		writeError(w, http.StatusUnauthorized, "password required")
		return
	}
	if sh.Closed {
		writeErrorCode(w, http.StatusForbidden, "closed", "this request is no longer accepting files")
		return
	}
	// One path segment, NFC like every relpath on the wire. The wildcard is
	// {name}, but ServeMux hands it the percent-DECODED value, so a %2F
	// arrives as a slash and must be refused here.
	name := norm.NFC.String(r.PathValue("name"))
	if name == "" || strings.Contains(name, "/") || !store.ValidRelPath(name) {
		writeError(w, http.StatusBadRequest, "bad file name")
		return
	}
	// The caps must be checkable before the first byte, so the length is
	// required and the body arrives uncompressed (browsers do both).
	if r.Header.Get("Content-Encoding") != "" {
		writeError(w, http.StatusBadRequest, "no transport compression on receive uploads")
		return
	}
	if r.ContentLength < 0 {
		writeError(w, http.StatusLengthRequired, "Content-Length required")
		return
	}
	count, bytes := sh.Totals()
	if sh.MaxFiles > 0 && count >= sh.MaxFiles {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "request-full",
			"this request is not accepting more files")
		return
	}
	if sh.MaxBytes > 0 && bytes+r.ContentLength > sh.MaxBytes {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "request-full",
			"this file does not fit what the request accepts")
		return
	}
	// The claim renames a colliding basename (blind drop: a second sender
	// must never overwrite the first) and keeps concurrent same-name
	// uploads off one staging .part.
	by := readVisitor(r, sh.ID)
	chosen, release, err := h.st.ClaimReceiveName(sh.ID, name, r.ContentLength, by)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer release()
	entry, err := h.st.AddFile(sh.ID, chosen, r.Body, r.ContentLength,
		store.CommitMeta{UploadSession: by})
	if err != nil {
		h.writeUploadError(w, err)
		return
	}
	// Two admitted uploads can race past the byte-cap check together; the
	// re-read decides after commit, and the loser's file is removed before
	// it is ever reported accepted.
	if sh.MaxBytes > 0 {
		if cur, err := h.st.Get(sh.ID); err == nil {
			if _, total := cur.Totals(); total > sh.MaxBytes {
				_, _ = h.st.RemoveFiles(sh.ID, []string{chosen})
				writeErrorCode(w, http.StatusRequestEntityTooLarge, "request-full",
					"this file does not fit what the request accepts")
				return
			}
		}
	}
	// No slug, no links: an uploader gets nothing it could fetch back.
	writeJSON(w, http.StatusCreated, map[string]any{"name": entry.Path, "size": entry.Size})
}
