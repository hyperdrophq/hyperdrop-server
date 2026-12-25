package api

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/mimetype"
	"hyperdrop/server/internal/shareid"
)

const (
	// previewIdle is how long a file's preview ticket lives after its last
	// read, long enough for a paused film to go on; previewMax is how long it
	// lives however often it is read.
	previewIdle = 30 * time.Minute
	previewMax  = 12 * time.Hour
	// previewPageFor is how long a page's ticket lives, however often it is
	// read: the uploaded page's own script can read its address.
	previewPageFor = 10 * time.Minute
	// previewsPerUser and previewsTotal bound the live preview tickets of one
	// account and of the whole server. A walk through a long file list asks
	// for a ticket a file, so an account at its bound loses the ticket it
	// read longest ago; a full server refuses.
	previewsPerUser = 32
	previewsTotal   = 4096
)

// errTooManyPreviews is issue's refusal past previewsTotal.
var errTooManyPreviews = errors.New("too many previews open")

// previewBook keeps the preview tickets the web client asks for, in memory
// only. The session cookie never reaches the file origin, and a player reads
// one file in many ranged requests, so a preview ticket is read many times
// where a download ticket (ticketBook) is spent once. What bounds it instead:
// it is short-lived, it names one file (or, for a page, one share), and every
// read asks again whether the session that got it is live and whether its
// account may still view the share (previewReads).
type previewBook struct {
	mu      sync.Mutex
	m       map[string]*previewTicket
	perUser map[string]int
}

// previewTicket is one ticket's right: file, a path of the share shareID,
// while the file there has the slug slug, or every path of the share when
// page is set.
type previewTicket struct {
	user, tokenID, shareID, file, slug string
	page                               bool
	read                               time.Time // the last admitted read, or the issue
	until                              time.Time // the end whatever is read
}

// ended reports whether t is over at now.
func (t *previewTicket) ended(now time.Time) bool {
	return !now.Before(t.until) || !t.page && !now.Before(t.read.Add(previewIdle))
}

// issue mints a ticket at now.
func (b *previewBook) issue(t previewTicket, now time.Time) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		panic("preview ticket: " + err.Error())
	}
	key := base64.RawURLEncoding.EncodeToString(raw)
	t.read, t.until = now, now.Add(previewMax)
	if t.page {
		t.until = now.Add(previewPageFor)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m, b.perUser = map[string]*previewTicket{}, map[string]int{}
	}
	if b.perUser[t.user] >= previewsPerUser || len(b.m) >= previewsTotal {
		b.makeRoom(t.user, now)
	}
	if len(b.m) >= previewsTotal {
		return "", errTooManyPreviews
	}
	b.m[key] = &t
	b.perUser[t.user]++
	return key, nil
}

// makeRoom drops every ended ticket, then user's least recently read one
// while user is at previewsPerUser; b.mu is held.
func (b *previewBook) makeRoom(user string, now time.Time) {
	oldest := ""
	for key, t := range b.m {
		switch {
		case t.ended(now):
			b.drop(key, t)
		case t.user == user && (oldest == "" || t.read.Before(b.m[oldest].read)):
			oldest = key
		}
	}
	if b.perUser[user] >= previewsPerUser {
		b.drop(oldest, b.m[oldest])
	}
}

// drop deletes ticket t, key; b.mu is held.
func (b *previewBook) drop(key string, t *previewTicket) {
	delete(b.m, key)
	if b.perUser[t.user]--; b.perUser[t.user] <= 0 {
		delete(b.perUser, t.user)
	}
}

// find answers the live ticket key when it opens file rel. It moves no
// clock: a read that is refused later must not keep its ticket alive.
func (b *previewBook) find(key, rel string, now time.Time) (previewTicket, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	t, ok := b.m[key]
	if !ok {
		return previewTicket{}, false
	}
	if t.ended(now) {
		b.drop(key, t)
		return previewTicket{}, false
	}
	if !t.page && t.file != rel {
		return previewTicket{}, false
	}
	return *t, true
}

// touch records an admitted read of the ticket key at now.
func (b *previewBook) touch(key string, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if t, ok := b.m[key]; ok && t.read.Before(now) {
		t.read = now
	}
}

// previewPath is the path the preview ticket key reads under, with its
// trailing slash.
func previewPath(key string) string { return "/preview/" + key + "/" }

// previewBase is previewPath as an absolute address, for a policy to name.
// With one origin it is the address the request came to: the page that holds
// the preview has that origin, whatever the server's public one is.
func (h *handler) previewBase(r *http.Request, key string) string {
	base := h.payloadBase()
	if base == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		base = scheme + "://" + r.Host
	}
	return base + previewPath(key)
}

// previewTicket answers POST /api/shares/{id}/preview-ticket: an address on
// the file origin (a path when there is one origin) that shows one file of a
// share the caller views, for the web client's viewer. With page set the file is an HTML page to be run as
// one, and the address opens the page's share so its styles and pictures
// load; that is refused for a Receive Inbox, whose files strangers sent.
func (h *handler) previewTicket(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	v, a, ok := h.shareForReq(w, r, rightView, h.viewCapped)
	if !ok {
		return
	}
	var body struct {
		Slug string `json:"slug"`
		Page bool   `json:"page"`
	}
	if !decodeJSONBody(w, r, 64<<10, &body) {
		return
	}
	caller := h.callerToken(r)
	if caller.ID == "" {
		writeNoCallerToken(w)
		return
	}
	notFound := func() {
		writeErrorCode(w, http.StatusNotFound, "not-found", "no such file in this share")
	}
	if v.LiveShare || v.Expired() || !shareid.ValidSlug(body.Slug) {
		notFound()
		return
	}
	files, err := h.lookupFor(v)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	f, ok := files.bySlug(body.Slug)
	if !ok {
		notFound()
		return
	}
	if f.Pending {
		writeErrorCode(w, http.StatusConflict, "file-pending", "the file is still uploading")
		return
	}
	if body.Page && (v.Inbox || !isHTML(f.MimeOrGuess())) {
		writeErrorCode(w, http.StatusBadRequest, "not-a-page", "this file is not shown as a page")
		return
	}
	key, err := h.previews.issue(previewTicket{
		user: a.Caller.Username, tokenID: caller.ID, shareID: v.ID, file: f.Path, slug: f.Slug, page: body.Page,
	}, time.Now())
	if err != nil {
		writeRetry(w, http.StatusTooManyRequests, "too-many-tickets", "too many previews are open, try again in a moment", 5)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": h.payloadBase() + previewPath(key) + escapePath(f.Path)})
}

// previewReads answers the ticket and the share a preview request reads,
// when its ticket is live, opens rel, and the session it was given to still
// views the share (grantHolderViews). A sign-out, a revoke, a password
// change, the switch, a second factor the account owes, the share's expiry
// and lost access each end every open preview at its next request.
func (h *handler) previewReads(key, rel string) (previewTicket, shareView, bool) {
	t, ok := h.previews.find(key, rel, time.Now())
	if !ok {
		return previewTicket{}, shareView{}, false
	}
	v, o := h.visibleShareAnyID(t.shareID, h.viewMeta)
	if o == gateMissing || v.LiveShare || t.page && v.Inbox {
		return previewTicket{}, shareView{}, false
	}
	if name, reads := h.grantHolderViews(t.tokenID, v); !reads || name != t.user {
		return previewTicket{}, shareView{}, false
	}
	return t, v, true
}

// previewFile answers GET /preview/{ticket}/{path...} on the file origin:
// the bytes of a file the ticket opens. The ticket alone admits the request;
// every refusal is one 404. No answer names the address to another site
// (Referrer-Policy) or stays in a cache, only the app may frame one, and what
// each type may do in the browser is dressPreview's.
func (h *handler) previewFile(w http.ResponseWriter, r *http.Request) {
	noIndex(w)
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	key, rel := r.PathValue("ticket"), r.PathValue("path")
	t, v, ok := h.previewReads(key, rel)
	if !ok || !t.page && !shareid.ValidRelPath(rel) {
		http.NotFound(w, r)
		return
	}
	files, err := h.lookupFor(v)
	if err != nil || files.v.SourceMissing {
		http.NotFound(w, r)
		return
	}
	v = files.v
	f, ok := files.byPath(rel)
	if t.page {
		// A page's author spells its assets either way (siteSpellings).
		for _, s := range siteSpellings(rel) {
			if f, ok = files.byPath(s); ok && shareid.ValidRelPath(s) {
				break
			}
			ok = false
		}
	}
	// The path of a deleted file may hold another file by now, under a slug
	// of its own.
	if !ok || f.Pending || !t.page && f.Slug != t.slug {
		http.NotFound(w, r)
		return
	}
	opened := func(fileView) bool {
		h.previews.touch(key, time.Now())
		return true
	}
	w, clearDeadline := withStallDeadlines(w)
	defer clearDeadline()
	if v.Owner != t.user {
		defer h.dl.begin(v.ID, v.Owner)()
		if r.Method != http.MethodHead && !isUnfurler(r.UserAgent()) {
			w = &transferAnswer{ResponseWriter: w, record: func(status int) {
				if status == http.StatusOK || status == http.StatusPartialContent {
					h.recordVisit(v, h.visitorToken(r))
				}
			}}
		}
	}
	dress := func(mimeType string) string {
		return h.dressPreview(w.Header(), mimeType, t.page, h.previewBase(r, key))
	}
	h.serveStoredFileAs(w, r, v, f, true, nil, opened,
		access{action: auditlog.ActFileViewed, who: namedReader(v, t.user, auditlog.ViaTicket)}, dress)
}

// dressPreview sets what a preview answer may do in the browser and answers
// the Content-Type to send it with.
//
// Under a page's ticket every answer is sandboxed with scripts allowed: the
// page runs in an opaque origin, loads only what its own ticket serves
// (base), and reaches no network. Its assets carry no credential but their
// address, so any origin may read one, which the fonts and module scripts of
// an opaque origin need.
//
// Under a file's ticket a picture, sound, film or PDF keeps its type and
// anything else is plain text, so markup is never run; only the app's script
// may read the bytes. The sandbox is left off a PDF, which a browser's viewer
// refuses to open inside one.
func (h *handler) dressPreview(head http.Header, mimeType string, page bool, base string) string {
	app := "'self'"
	o := h.origins()
	if o.Split() {
		app = "https://" + o.App
	}
	if page {
		head.Set("Access-Control-Allow-Origin", "*")
		head.Set("Content-Security-Policy", "sandbox allow-scripts; default-src "+base+" 'unsafe-inline' 'unsafe-eval' data: blob:; "+
			"connect-src 'none'; frame-src 'none'; object-src 'none'; worker-src 'none'; form-action 'none'; "+
			"base-uri "+base+"; webrtc 'block'; frame-ancestors "+app)
		return mimeType
	}
	if o.Split() {
		head.Set("Access-Control-Allow-Origin", app)
		head.Add("Vary", "Origin")
	}
	bt := mimetype.BaseType(mimeType)
	if bt == "application/pdf" {
		head.Set("Content-Security-Policy", "frame-ancestors "+app)
		return bt
	}
	head.Set("Content-Security-Policy", "sandbox; default-src 'none'; style-src 'unsafe-inline'; frame-ancestors "+app)
	for _, kind := range []string{"image/", "video/", "audio/"} {
		if strings.HasPrefix(bt, kind) {
			return bt
		}
	}
	return "text/plain; charset=utf-8"
}

// escapePath is a relpath as a URL path, each segment escaped.
func escapePath(rel string) string {
	parts := strings.Split(rel, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}
