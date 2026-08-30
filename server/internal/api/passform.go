package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const accessTTL = 12 * time.Hour

func (h *handler) cookieName(id string) string { return "hd_" + id }

// signAccess returns "<expUnix>.<hexMAC>" binding the share id to an expiry
// and the share's password generation — changing or removing the password
// bumps the generation, so cookies issued under the old password stop
// verifying.
func (h *handler) signAccess(id string, gen int, exp time.Time) string {
	// "|" is a safe delimiter here because share IDs are 10-char base58
	// (crypto/rand) and never contain it.
	msg := id + "|" + strconv.FormatInt(exp.Unix(), 10) + "|" + strconv.Itoa(gen)
	mac := hmac.New(sha256.New, h.st.Secret())
	mac.Write([]byte(msg))
	return strconv.FormatInt(exp.Unix(), 10) + "." + hex.EncodeToString(mac.Sum(nil))
}

// validAccess reports whether the request carries a valid, unexpired access
// cookie for the share at its current password generation.
func (h *handler) validAccess(r *http.Request, id string, gen int) bool {
	if !h.cookieHonoured(r) {
		return false
	}
	// EVERY cookie of this name is tried, not the first. A share's own name
	// sits beside other people's servers under one parent, and a browser
	// sends a cookie set with Domain=<parent> to all of them, so a request
	// can carry a same-named cookie this server never issued. Such a cookie
	// grants nothing, being signed with a secret only this volume holds, but
	// reading only the first match would let it hide the real one and put a
	// visitor back at the password form.
	for _, c := range r.CookiesNamed(h.cookieName(id)) {
		if h.accessValueValid(c.Value, id, gen) {
			return true
		}
	}
	return false
}

// accessValueValid reports whether one cookie value is a signature this
// server issued for this share at this password generation, and is unexpired.
func (h *handler) accessValueValid(value, id string, gen int) bool {
	dot := strings.IndexByte(value, '.')
	if dot < 0 {
		return false
	}
	expUnix, err := strconv.ParseInt(value[:dot], 10, 64)
	if err != nil || time.Now().Unix() > expUnix {
		return false
	}
	want := h.signAccess(id, gen, time.Unix(expUnix, 0))
	return hmac.Equal([]byte(value), []byte(want))
}

// openDests are the Sec-Fetch-Dest values a browser sends when a PERSON is
// opening the file — a plugin or a media element re-requesting what the tab
// already navigated to. They are honoured on the file origin; the ones left
// out (iframe, frame, fencedframe, script, style, font, the worker family,
// manifest, xslt) only ever come from a page pulling the response INTO itself
// somewhere it can read it.
var openDests = map[string]bool{
	"image": true, "video": true, "audio": true, "track": true,
	"embed": true, "object": true,
}

// cookieHonoured reports whether an access cookie may be honoured for this
// request's shape. Uploaded bytes all share one origin, so script in an
// uploaded .html is same-origin with every other share's payload, and the
// viewer's cookie rides along on anything that page fetches. The sandbox in
// serve.go takes that origin away; this is the second lock on the same door.
//
// The headers are a hint, not an authorisation: a client sending none (curl,
// the app itself, an old browser) is not the attacker's script in a browser.
func (h *handler) cookieHonoured(r *http.Request) bool {
	dest := r.Header.Get("Sec-Fetch-Dest")
	if dest == "" || dest == "document" {
		return true
	}
	// The app origin serves our own pages and nothing else — no upload ever
	// lands there — so script asking from it IS ours: the listing and waiting
	// pages poll /share/{id}/status with fetch(), and the note page reads its
	// own envelope. Without the split (a development server with no domain) an
	// uploaded page WOULD be same-origin with these, so the rule stays tight.
	if o := h.origins(); o.Split() && hostOnly(r.Host) == o.App {
		return true
	}
	if dest == "empty" {
		// "Save Link As…" and any <a download> is a navigation that carries an
		// empty destination (measured in Chrome 141: dest=empty,
		// mode=navigate). A fetch()/XHR is never mode=navigate, so the pair
		// separates a download from a script read — `empty` alone refused
		// both.
		if r.Header.Get("Sec-Fetch-Mode") == "navigate" {
			return true
		}
		// The one scripted fetch the FILE origin honours: its own waiting
		// page polling /share/{id}/status. That page is OURS (a pending payload
		// link renders it right there), the response is progress metadata,
		// never payload bytes — and an uploaded page cannot forge the shape:
		// the sandbox (serve.go) puts it in an opaque origin, whose fetches
		// arrive Sec-Fetch-Site: cross-site, not same-origin.
		return isStatusPath(r.URL.Path) &&
			r.Header.Get("Sec-Fetch-Site") == "same-origin"
	}
	return openDests[dest]
}

func (h *handler) setAccessCookie(w http.ResponseWriter, r *http.Request, id string, gen int) {
	exp := time.Now().Add(accessTTL)
	http.SetCookie(w, &http.Cookie{
		Name: h.cookieName(id), Value: h.signAccess(id, gen, exp),
		Path: "/", Expires: exp, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: r.TLS != nil,
		// The password is entered on the app origin but the files download
		// from files.<domain>, so the cookie is scoped to the registrable
		// domain and reaches both. Empty (host-only) when there is no split.
		Domain: h.origins().CookieDomain(),
	})
}

var passwordFormTmpl = template.Must(template.New("pw").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Password required — HyperDrop</title>
{{.OG}}
<style>
 body{font-family:-apple-system,system-ui,"Segoe UI",sans-serif;max-width:420px;margin:12vh auto;padding:0 1.2rem;color:#1D1D1F;background:#fff}
 @media(prefers-color-scheme:dark){body{color:#F2F2F7;background:#161618}}
 h1{font-size:1.2rem} .err{color:#d33;font-size:.9rem}
 input{width:100%;padding:.6rem;font-size:1rem;margin:.5rem 0;border:1px solid #ccc;border-radius:8px}
 button{padding:.55rem 1.1rem;font-weight:600;color:#fff;border:0;border-radius:8px;cursor:pointer;
        background:linear-gradient(135deg,#6B52F2,#1CADF8)}
 .note{color:#86868B;font-size:.8rem;margin-top:1.1rem}
</style></head><body>
<h1>This share is password-protected</h1>
{{if .Error}}<p class="err">{{.Error}}</p>{{end}}
<form method="post" action="{{.Action}}">
 <input type="password" name="password" placeholder="Password" autofocus required>
 <input type="hidden" name="next" value="{{.Next}}">
 <button type="submit">Unlock</button>
</form>
<p class="note">Wrong guesses are limited: 10 within an hour blocks your address for 12 hours.</p>
</body></html>`))

// renderPasswordForm is also what a link unfurler sees for a protected
// share, so it carries the deliberately blank "Password-protected" card —
// the share's name stays behind the password.
// passwordFormAction is where the password form POSTs.
//
// It must be ABSOLUTE whenever this form is rendered on the FILE origin,
// which is the common case: a single-file share's links are /view and
// /download, both served from files.<domain>, and the gate renders the form in
// place there. A relative action resolved against that origin, where /unlock
// is pinned away, and Misrouted 404s anything that is not a GET, so entering
// the correct password answered
// 404. Regression case: POST to the file origin 404,
// POST to the app origin 303.
//
// A server with no domain has no split and no absolute host to name, so the
// relative form is both correct and the only option there.
func (h *handler) passwordFormAction(r *http.Request, id string) string {
	rel := "/unlock/" + url.PathEscape(id)
	o := OriginsFor(h.dom.Current())
	if o.App == "" || o.File == "" || !strings.EqualFold(hostOnly(r.Host), o.File) {
		return rel
	}
	return "https://" + o.App + rel
}

func (h *handler) renderPasswordForm(w http.ResponseWriter, r *http.Request, id, next, errMsg string, code int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	noIndex(w)
	w.WriteHeader(code)
	if err := passwordFormTmpl.Execute(w, map[string]any{
		"ID": id, "Next": next, "Error": errMsg, "OG": h.protectedCard(r, id).tags(),
		"Action": h.passwordFormAction(r, id),
	}); err != nil {
		log.Printf("password form: %v", err)
	}
}

var lockedOutTmpl = template.Must(template.New("locked").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Too many attempts — HyperDrop</title>
<meta name="robots" content="noindex">
<style>
 body{font-family:-apple-system,system-ui,"Segoe UI",sans-serif;max-width:420px;margin:12vh auto;padding:0 1.2rem;color:#1D1D1F;background:#fff}
 @media(prefers-color-scheme:dark){body{color:#F2F2F7;background:#161618}}
 h1{font-size:1.2rem} p{color:#86868B}
</style></head><body>
<h1>Too many wrong attempts</h1>
<p>Password entry from your address is paused. Try again in about {{.Wait}}.</p>
</body></html>`))

// renderLockedOut is the 429 page a blocked IP gets on every password
// attempt, right or wrong.
func (h *handler) renderLockedOut(w http.ResponseWriter, until, now time.Time) {
	wait := "12 hours"
	if left := until.Sub(now).Round(time.Hour); left > 0 {
		if hrs := int(left / time.Hour); hrs <= 1 {
			wait = "an hour"
		} else {
			wait = strconv.Itoa(hrs) + " hours"
		}
	} else {
		wait = "a minute"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusTooManyRequests)
	if err := lockedOutTmpl.Execute(w, map[string]string{"Wait": wait}); err != nil {
		log.Printf("lockout page: %v", err)
	}
}
