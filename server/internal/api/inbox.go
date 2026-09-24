package api

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"

	"hyperdrop/server/internal/sharefs"
	"hyperdrop/server/internal/shareid"
)

// inboxNoteLimit caps the message an inbox's upload page shows. The
// byte/file caps themselves are OPTIONAL and default to unlimited: the
// owner's quota is the standing bound, and a per-inbox cap exists only
// when the owner asks for one at creation.
const inboxNoteLimit = 500

// visitorTTL is how long one sender's grouping token lives: long enough for a
// slow share of many files, short enough that a shared browser does not group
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
// per file, turning one person's share into one group per file, which is the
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
		Path: "/receive/" + id, MaxAge: int(visitorTTL / time.Second),
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: r.TLS != nil,
	})
	return v
}

// inboxPage serves GET /receive/{id}: the public upload page. A protected
// inbox shows the shared password form first (same cookie, same lockout);
// a closed inbox renders the page in its closed state rather than 404,
// so a sender with the link learns the state instead of suspecting a typo.
func (h *handler) inboxPage(w http.ResponseWriter, r *http.Request) {
	v, ok := h.visibleInbox(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	v, ok = h.enforceAccess(w, r, v)
	if !ok {
		return
	}
	// A link unfurler gets an Open Graph card, so a pasted inbox link
	// shows a real preview in chat apps. Only the page copy the sender
	// would see anyway (name and note), never received content; a
	// protected inbox never reaches here for a bot (the password form
	// above carries the generic protected card).
	if isUnfurler(r.UserAgent()) {
		desc := v.Note
		if desc == "" {
			desc = "Upload files to this Receive Inbox from your browser"
		}
		h.renderCard(w, h.newCard(r, v.Name, desc+" · "+cardFooter, "/receive/"+v.ID))
		return
	}
	noIndex(w)
	// The sender's grouping token rides the uploads below automatically, so
	// the page's JS never handles an identity of its own.
	_ = h.visitorSession(w, r, v.ID)
	h.recordVisit(v, h.mintVisitor(w, r))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = inboxTmpl.Execute(w, inboxData{ID: v.ID, Name: v.Name,
		Note: v.Note, Closed: v.Closed, MaxBytes: v.MaxBytes, MaxFiles: v.MaxFiles,
		Limits: inboxLimits(v.MaxFiles, v.MaxBytes)})
}

// inboxUpload serves PUT /receive/{id}/files/{name}: the anonymous upload.
// Gate order: inbox exists (404) -> password cookie (401 JSON, the page
// re-establishes it) -> open (403) -> name valid -> caps -> the name claim
// -> disk room -> the row, which charges the bytes to the inbox's OWNER
// and enforces the link's own caps inside its transaction.
func (h *handler) inboxUpload(w http.ResponseWriter, r *http.Request) {
	v, ok := h.visibleInbox(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if v.PasswordHash != "" && !h.validAccess(r, v.ID, v.PasswordGen) {
		writeError(w, http.StatusUnauthorized, "password required")
		return
	}
	if v.Closed {
		writeErrorCode(w, http.StatusForbidden, "closed", "this inbox is no longer accepting files")
		return
	}
	// One path segment, NFC like every relpath on the wire. The wildcard is
	// {name}, but ServeMux hands it the percent-DECODED value, so a %2F
	// arrives as a slash and must be refused here.
	name := norm.NFC.String(r.PathValue("name"))
	if name == "" || strings.Contains(name, "/") || !shareid.ValidRelPath(name) {
		writeError(w, http.StatusBadRequest, "bad file name")
		return
	}
	// The caps must be checkable before the first byte, so the length is
	// required and the body arrives uncompressed (browsers do both).
	if r.Header.Get("Content-Encoding") != "" {
		writeError(w, http.StatusBadRequest, "no transport compression on inbox uploads")
		return
	}
	if r.ContentLength < 0 {
		writeError(w, http.StatusLengthRequired, "Content-Length required")
		return
	}
	count, bytes := v.Totals()
	if v.MaxFiles > 0 && count >= v.MaxFiles {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "receive-full",
			"this inbox is not accepting more files")
		return
	}
	if v.MaxBytes > 0 && bytes+r.ContentLength > v.MaxBytes {
		writeErrorCode(w, http.StatusRequestEntityTooLarge, "receive-full",
			"this file does not fit what the inbox accepts")
		return
	}
	// The claim renames a colliding basename (blind share: a second sender
	// must never overwrite the first) and keeps concurrent same-name
	// uploads off one staging .part.
	by := readVisitor(r, v.ID)
	// The taken set is every path, not a window: the view the gate read
	// already holds them all unless it was truncated, and only then is the
	// whole list worth a second read.
	taken := make(map[string]bool, len(v.Files))
	for _, f := range v.Files {
		taken[f.Path] = true
	}
	if v.Truncated {
		full, err := h.db.Share(v.ID)
		if err != nil {
			writeDBError(w, err)
			return
		}
		for _, f := range full.Files {
			taken[f.Path] = true
		}
	}
	chosen, release := h.claims.claim(v.ID, name, taken, r.ContentLength, by)
	defer release()
	if err := h.fs.CheckSpace(v.ID, r.ContentLength); err != nil {
		writeDBError(w, err)
		return
	}
	if _, err := h.db.DeclareFile(v.ID, chosen, r.ContentLength); err != nil {
		writeDBError(w, err)
		return
	}
	n, err := h.fs.Write(v.ID, chosen, http.MaxBytesReader(w, r.Body, r.ContentLength))
	if err == nil && n != r.ContentLength {
		err = fmt.Errorf("%w: body shorter than Content-Length", sharefs.ErrBadRequest)
	}
	if err != nil {
		h.fs.Discard(v.ID, chosen)
		_ = h.db.RemovePending(v.ID, chosen)
		writeDBError(w, err)
		return
	}
	// The caps above are advisory: two admitted uploads can race past them
	// together. CommitFile is where the link's byte and file caps, and the
	// owner's quota, are decided, inside the writing transaction.
	f, err := h.commitUpload(v.ID, chosen, r.ContentLength, by, true)
	if err != nil {
		_ = h.db.RemovePending(v.ID, chosen)
		writeDBError(w, err)
		return
	}
	// No slug, no links: an uploader gets nothing it could fetch back.
	writeJSON(w, http.StatusCreated, map[string]any{"name": f.Path, "size": f.Size})
}
