package api

import (
	"net/http"
	"net/url"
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

// isAccessPath reports whether a path is the access hop, which belongs on the
// file origin: the cookie it sets is that origin's own.
func isAccessPath(path string) bool {
	return strings.HasPrefix(path, accessHopPrefix)
}
