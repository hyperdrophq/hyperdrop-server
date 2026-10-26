package api

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The hd_<id> access cookie is host-only: each origin that reads it holds its
// own copy, and no other host under the domain ever receives one. An admin's
// domain can be a bare apex whose www, blog or CNAMEd SaaS hosts belong to
// somebody else, so a cookie scoped to the domain would hand them a 12-hour
// key to every share the visitor unlocked.
//
// A password is always checked on the APP origin (/unlock, or ?pw= on a page),
// and the file origin cannot read a cookie set there. So an app-origin unlock
// sends the browser through GET /access/{id} on files.<domain> with a hop
// token: a short-lived HMAC over the share id and its password generation,
// signed under its own scope (accessHopScope). That route sets the file
// origin's own host-only cookie and forwards to where the visitor was going.
//
// The hop is browser-only (no client calls it), resolves its share through
// visibleShareVia, so an inbox answers 404 there, and forwards only to one of
// the share's own public routes (unlockNext) on this server's two origins.

// accessHopTTL is how long a hop token verifies: the one redirect it rides.
const accessHopTTL = time.Minute

// accessHopPrefix is the route's path prefix, which isAccessPath pins to the
// file origin.
const accessHopPrefix = "/access/"

// unlockedRedirect answers a correct password with a 303 to next. On the app
// origin of a split server, for a share whose files the file origin serves,
// the 303 goes through that origin's access hop first, so the visitor holds
// a cookie on both. An inbox's page and upload live on the app origin alone,
// so it takes no hop; neither does a server with one origin.
func (h *handler) unlockedRedirect(w http.ResponseWriter, r *http.Request, v shareView, next string) {
	o := h.origins()
	if !o.Split() || v.Inbox || hostOnly(r.Host) != o.App {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	q := url.Values{
		"token": {h.signAccessHop(v.ID, v.PasswordGen, time.Now().Add(accessHopTTL))},
		"next":  {next},
	}
	http.Redirect(w, r, "https://"+o.File+accessHopPrefix+url.PathEscape(v.ID)+"?"+q.Encode(), http.StatusSeeOther)
}

// accessHop is GET /access/{id} on the file origin. A token that verifies for
// this share sets the access cookie here; any other token sets nothing. Either
// way the answer is a 303 onward, so a stale or refused hop lands on the
// password form of the address the visitor asked for.
func (h *handler) accessHop(w http.ResponseWriter, r *http.Request) {
	v, ok := h.visibleShareVia(r, h.viewMeta)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if v.Linked() {
		// Only a composed linked share says whether its source can be
		// read; a revoked one answers the unavailable page every other
		// route of it answers.
		full, err := h.lookupFor(v)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if full.v.SourceMissing {
			h.renderUnavailable(w, full.v)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	q := r.URL.Query()
	if v.PasswordHash != "" && h.accessHopValid(q.Get("token"), v.ID, v.PasswordGen) {
		h.setAccessCookie(w, r, v.ID, v.PasswordGen)
	}
	next := unlockNext(q.Get("next"), v.ID, "/share/"+v.ID)
	http.Redirect(w, r, h.onward(r, next), http.StatusSeeOther)
}

// onward is next on the origin that serves it: relative when that is the
// origin the request arrived on, absolute on the configured app origin
// otherwise. next is already one of the share's own public routes.
func (h *handler) onward(r *http.Request, next string) string {
	path, _, _ := strings.Cut(next, "?")
	if want, misrouted := h.origins().Misrouted(path, r.Host); misrouted {
		return "https://" + want + next
	}
	return next
}

// clearPixel is a 1x1 transparent GIF, so the web client's <img> that asks
// for the clear loads without an error event.
var clearPixel, _ = base64.StdEncoding.DecodeString("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")

// accessClear is GET /access/clear on the file origin: the half of a web
// sign-out the app origin cannot do. The access cookie is host-only, so the
// file origin's copies never reach DELETE /api/web/session; the web client
// asks for this address as a picture after that sign-out, and the answer
// clears every hd_<id> the request carries here (clearAccessCookies). It
// reads no body and sets nothing else.
//
// A GET with that side effect is safe: the cookies are SameSite=Lax, so a
// cross-site page cannot make the browser send them here, and a same-site
// host under the domain that asks for it can at worst sign a visitor out of
// the shares they unlocked, which the visitor undoes with the password.
func (h *handler) accessClear(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	h.clearAccessCookies(w, r)
	w.Header().Set("Content-Type", "image/gif")
	w.Header().Set("Content-Length", strconv.Itoa(len(clearPixel)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(clearPixel)
}

// isAccessPath reports whether a path is the access hop or its clear, which
// belong on the file origin: the cookies they set and clear are that
// origin's own.
func isAccessPath(path string) bool {
	return strings.HasPrefix(path, accessHopPrefix)
}
