package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/webapp"
)

// A person a share is shared with opens its public pages signed in, with no
// password and whether or not its links are on, by a grant cookie: an
// hd_<id> value of its own shape, a sibling of the password-unlock cookie
// (passform.go), host-only on each origin like it and cleared with it
// (clearAccessCookies).
//
// The web session cookie cannot open a share page itself: it is SameSite
// Strict and accepted on JSON routes only (websession.go), so a link opened
// from a chat carries no usable session. The grant cookie is minted on the
// app origin, from a live web session that views the share, in two places:
// POST /api/shares/{id}/open, the web client's own call, and a document
// navigation the person made on the app origin (navigationUser) that the
// gate would otherwise refuse. The file origin gets its own copy through the
// access hop, with a grant hop token (accesshop.go).
//
// The cookie is signed under grantAccessScope at the share's grant
// generation over the share id, its expiry, the password generation and the
// id of the web session that minted it, so it opens that one share only,
// stops verifying when the share's password changes, a grant on it is
// removed or lowered, its owner changes or sharing with people is paused
// (grant_gen), and names the session it dies with. It is never renewed: it lives the shorter of grantAccessTTL and
// the minting session's own end. Every request that relies on it is also
// checked against the present (grantAccessValid): the session is still live
// and its account still views the share by the rule every share route
// applies (views). It opens neither an inbox nor a file link.

// grantAccessTTL is the longest a grant cookie lives.
const grantAccessTTL = 12 * time.Hour

// grantAccessScope and grantHopScope prefix the messages a grant cookie and
// a grant hop token are signed over, each followed by the share's grant
// generation and "|". Every other scope's message starts with a share id
// (base58, never "-" or "|") or with a prefix of its own that neither of
// these is, and neither is the other, so no value verifies as another kind.
const (
	grantAccessScope = "access-grant|"
	grantHopScope    = "access-hop-grant|"
)

// grantProof is what a verified grant cookie or grant hop token says: the
// web session it is bound to and the cookie's expiry, and, on a proof
// grantAccessValid answered, the account that session belongs to (name). The
// zero value proves nothing.
type grantProof struct {
	session string
	exp     time.Time
	name    string
}

func (p grantProof) ok() bool { return p.session != "" }

// validSessionID reports whether s has the shape of a token row's id
// (lowercase hex), so it holds neither "." nor "|".
func validSessionID(s string) bool {
	return s != "" && len(s) <= 64 && lowerHex(s)
}

// lowerHex reports whether every character of s is a lowercase hex digit.
func lowerHex(s string) bool {
	return !strings.ContainsFunc(s, func(c rune) bool { return !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') })
}

// grantMAC is the hex HMAC of scope+grantGen+"|"+parts joined by "|".
func (h *handler) grantMAC(scope string, grantGen int, parts ...string) string {
	mac := hmac.New(sha256.New, h.fs.Secret())
	mac.Write([]byte(scope + strconv.Itoa(grantGen) + "|" + strings.Join(parts, "|")))
	return hex.EncodeToString(mac.Sum(nil))
}

// grantMACMatches reports, comparing in constant time, whether mac is the
// grantMAC of scope over v at its current generations, its id, exp, its
// password generation and then rest: what each grant token's signature
// covers.
func (h *handler) grantMACMatches(mac, scope string, v shareView, exp string, rest ...string) bool {
	parts := append([]string{v.ID, exp, strconv.Itoa(v.PasswordGen)}, rest...)
	return hmac.Equal([]byte(mac), []byte(h.grantMAC(scope, v.GrantGen, parts...)))
}

// signGrantAccess returns a grant cookie's value,
// "<sessionID>.<expUnix>.<hexMAC>", the MAC over
// "access-grant|<grantGen>|<id>|<expUnix>|<passwordGen>|<sessionID>". exp
// is never later than the session's own end (grantExpiry).
func (h *handler) signGrantAccess(id, sessionID string, passwordGen, grantGen int, exp time.Time) string {
	e := strconv.FormatInt(exp.Unix(), 10)
	return sessionID + "." + e + "." + h.grantMAC(grantAccessScope, grantGen, id, e, strconv.Itoa(passwordGen), sessionID)
}

// grantAccessValue verifies one cookie value as a grant cookie for v at its
// current generations, unexpired, by its signature alone, and answers its
// proof. It reads nothing.
func (h *handler) grantAccessValue(value string, v shareView) (grantProof, bool) {
	parts := strings.Split(value, ".")
	if len(parts) != 3 || !validSessionID(parts[0]) {
		return grantProof{}, false
	}
	exp, ok := unexpiredUnix(parts[1])
	if !ok {
		return grantProof{}, false
	}
	if !h.grantMACMatches(parts[2], grantAccessScope, v, parts[1], parts[0]) {
		return grantProof{}, false
	}
	return grantProof{session: parts[0], exp: exp}, true
}

// unexpiredUnix parses a decimal Unix time that has not passed.
func unexpiredUnix(s string) (time.Time, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || time.Now().Unix() > n {
		return time.Time{}, false
	}
	return time.Unix(n, 0), true
}

// grantAccessValid reports whether the request carries a grant cookie for v
// that holds now, and answers its proof, named for the session's account: a
// value verifying for v at its current generations (grantAccessValue) whose
// session is a live web session, while the web client's switch is on, of an
// account that views v (grantHolderViews). It is asked only of a share that
// needs it (a password or its links off), from a request shape an access
// cookie is honoured for (cookieHonoured), and never of an inbox or a live
// share. A request with no such cookie, or one whose signature does not
// verify, costs no query; one
// whose cookie verifies costs the session's lookup, the web switch, the
// account's read and its second-factor rule, and the access rule's two reads
// (granteeAccess), which the owner's cookie skips; a grantee's adds the
// pause's read.
func (h *handler) grantAccessValid(r *http.Request, v shareView) (grantProof, bool) {
	if v.Inbox || v.LiveShare || !h.cookieHonoured(r) {
		return grantProof{}, false
	}
	for _, c := range r.CookiesNamed(h.cookieName(v.ID)) {
		if p, ok := h.grantAccessValue(c.Value, v); ok {
			if p.name, ok = h.grantHolderViews(p.session, v); ok {
				return p, true
			}
		}
	}
	return grantProof{}, false
}

// grantHolderViews reports whether the web session sessionID is live now
// (metadb.TokenHolder), while the web client's switch is on, of an account
// that owes no second factor (twoFactorRestricted) and views v
// (grantViews), and answers that account's name.
func (h *handler) grantHolderViews(sessionID string, v shareView) (string, bool) {
	name, kind, live, err := h.db.TokenHolder(sessionID, time.Now())
	if err != nil {
		log.Printf("share %s: reading a grant cookie's session: %v", v.ID, err)
		return "", false
	}
	if !live || kind != metadb.TokenKindWeb || !h.webOn() {
		return "", false
	}
	u, err := h.db.User(name)
	if err != nil {
		if !errors.Is(err, metadb.ErrUserNotFound) {
			log.Printf("share %s: reading a grant cookie's account: %v", v.ID, err)
		}
		return "", false
	}
	sess := tokenByID(u, sessionID)
	if sess.ID == "" || h.twoFactorRestricted(u, sess) || !h.grantViews(v, name) {
		return "", false
	}
	return name, true
}

// grantViews is views for the signed-in doors of the public routes (the
// grant cookie, its minting): the owner, and anyone a grant gives View,
// which granteeAccess answers only while sharing with people is not paused.
func (h *handler) grantViews(v shareView, name string) bool {
	_, ok := h.views(v, name)
	return ok
}

// namedSiteScope prefixes the message a named site grant is signed over, so
// it verifies as no grant cookie, hop token, access cookie or /site grant.
const namedSiteScope = "site-named-grant|"

// namedSiteMark separates the expiry from the session id in a named site
// grant: a letter no decimal number and no lowercase hex string holds.
const namedSiteMark = "s"

// signNamedSiteGrant returns a named site grant,
// "<expUnix>s<sessionID>.<hexMAC>", the MAC over
// "site-named-grant|<grantGen>|<id>|<expUnix>|<passwordGen>|<sessionID>",
// for a share whose links are off. It is the proof a sandboxed page's
// subresources carry in their address when the page was opened by the grant
// cookie of web session sessionID, since they bring no cookie themselves.
// It is bound to the share's grant generation and to that session, so it
// ends when the cookie would (namedSiteGrantValid), and it opens non-page
// files only (siteNamedAsset).
func (h *handler) signNamedSiteGrant(v shareView, sessionID string, exp time.Time) string {
	e := strconv.FormatInt(exp.Unix(), 10)
	return e + namedSiteMark + sessionID + "." +
		h.grantMAC(namedSiteScope, v.GrantGen, v.ID, e, strconv.Itoa(v.PasswordGen), sessionID)
}

// namedSiteGrantSigned verifies a /site path segment as a named site grant
// for v at its current generations, unexpired, by its signature alone, and
// answers the session it names. It reads nothing.
func (h *handler) namedSiteGrantSigned(value string, v shareView) (sessionID string, ok bool) {
	head, mac, found := strings.Cut(value, ".")
	if !found {
		return "", false
	}
	e, session, found := strings.Cut(head, namedSiteMark)
	if !found || !validSessionID(session) {
		return "", false
	}
	if _, ok := unexpiredUnix(e); !ok {
		return "", false
	}
	if !h.grantMACMatches(mac, namedSiteScope, v, e, session) {
		return "", false
	}
	return session, true
}

// namedSiteGrantValid reports whether a /site path segment is a named site
// grant that holds now: one that verifies for v (namedSiteGrantSigned) and
// whose session would still open v with its grant cookie (grantHolderViews:
// the session live, the web client's switch on, its account viewing v), and
// answers that account. A segment that does not verify costs no query.
func (h *handler) namedSiteGrantValid(value string, v shareView) (holder string, ok bool) {
	session, ok := h.namedSiteGrantSigned(value, v)
	if !ok {
		return "", false
	}
	return h.grantHolderViews(session, v)
}

// namedSiteGrantHolds is namedSiteGrantValid's verdict alone.
func (h *handler) namedSiteGrantHolds(value string, v shareView) bool {
	_, ok := h.namedSiteGrantValid(value, v)
	return ok
}

// namedSiteGrantFor mints a named site grant for the request whose grant
// cookie proved p: for p's session, grantTTL long, and never longer than
// the cookie.
func (h *handler) namedSiteGrantFor(v shareView, p grantProof) string {
	exp := time.Now().Add(grantTTL)
	if p.exp.Before(exp) {
		exp = p.exp
	}
	return h.signNamedSiteGrant(v, p.session, exp)
}

// grantExpiry is when a grant cookie minted at now from session sess ends:
// grantAccessTTL on, or the session's own end when that comes first (a
// public session's idle limit included), to the second.
func grantExpiry(sess metadb.Token, now time.Time) time.Time {
	exp := now.Add(grantAccessTTL)
	for _, end := range []time.Time{sess.IdleUntil, sess.ExpiresAt} {
		if !end.IsZero() && end.Before(exp) {
			exp = end
		}
	}
	return time.Unix(exp.Unix(), 0)
}

// setGrantAccessCookie sets v's grant cookie for session sessionID, ending
// at exp, on the origin answering, with the attributes of every hd_<id>
// (accessCookie), so a sign-out's clear removes it.
func (h *handler) setGrantAccessCookie(w http.ResponseWriter, r *http.Request, v shareView, sessionID string, exp time.Time) {
	c := h.accessCookie(r, v.ID, h.signGrantAccess(v.ID, sessionID, v.PasswordGen, v.GrantGen, exp))
	c.Expires = exp
	http.SetCookie(w, c)
}

// grantNeeded reports whether the request needs a grant cookie to open v:
// its links are off, or it has a password and no access cookie of the
// request's opens it. Minting replaces any hd_<id> cookie of the share in
// that browser, a still-valid password cookie included (one for a share
// whose links are off, which opens nothing while they are); it is skipped
// only where a password cookie opens the share now.
func (h *handler) grantNeeded(r *http.Request, v shareView) bool {
	return v.LinksOff() || v.PasswordHash != "" && !h.validAccess(r, v.ID, v.PasswordGen)
}

// signGrantHop returns a grant hop token, "<sessionID>.<cookieExpUnix>.
// <hopExpUnix>.<hexMAC>", the MAC over "access-hop-grant|<grantGen>|<id>|
// <hopExpUnix>|<passwordGen>|<sessionID>|<cookieExpUnix>": the session and
// expiry of the cookie the hop sets on the file origin, valid accessHopTTL.
func (h *handler) signGrantHop(v shareView, p grantProof, hopExp time.Time) string {
	ce, he := strconv.FormatInt(p.exp.Unix(), 10), strconv.FormatInt(hopExp.Unix(), 10)
	return p.session + "." + ce + "." + he + "." +
		h.grantMAC(grantHopScope, v.GrantGen, v.ID, he, strconv.Itoa(v.PasswordGen), p.session, ce)
}

// grantHopValid verifies a grant hop token for v at its current
// generations, the hop and the cookie it carries both unexpired, and
// answers the cookie's proof.
func (h *handler) grantHopValid(value string, v shareView) (grantProof, bool) {
	parts := strings.Split(value, ".")
	if len(parts) != 4 || !validSessionID(parts[0]) {
		return grantProof{}, false
	}
	exp, ok := unexpiredUnix(parts[1])
	if !ok {
		return grantProof{}, false
	}
	if _, ok := unexpiredUnix(parts[2]); !ok {
		return grantProof{}, false
	}
	if !h.grantMACMatches(parts[3], grantHopScope, v, parts[2], parts[0], parts[1]) {
		return grantProof{}, false
	}
	return grantProof{session: parts[0], exp: exp}, true
}

// grantHopURL is the file-origin access hop that sets p's cookie there and
// forwards to next, or "" when the request needs none: no split, not on the
// app origin, or an inbox.
func (h *handler) grantHopURL(r *http.Request, v shareView, p grantProof, next string) string {
	o := h.origins()
	if !o.Split() || v.Inbox || hostOnly(r.Host) != o.App {
		return ""
	}
	q := url.Values{
		"token": {h.signGrantHop(v, p, time.Now().Add(accessHopTTL))},
		"next":  {next},
	}
	return "https://" + o.File + accessHopPrefix + url.PathEscape(v.ID) + "?" + q.Encode()
}

// grantRedirect answers a request a grant cookie opens with a 303 to next,
// through the file origin's access hop when grantHopURL names one, as
// unlockedRedirect does for a password.
func (h *handler) grantRedirect(w http.ResponseWriter, r *http.Request, v shareView, p grantProof, next string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if hop := h.grantHopURL(r, v, p, next); hop != "" {
		next = hop
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// grantUnlock sets v's grant cookie on the app origin for the web session
// sess and redirects to next (grantRedirect).
func (h *handler) grantUnlock(w http.ResponseWriter, r *http.Request, v shareView, sess metadb.Token, next string) {
	p := grantProof{session: sess.ID, exp: grantExpiry(sess, time.Now())}
	h.setGrantAccessCookie(w, r, v, p.session, p.exp)
	h.grantRedirect(w, r, v, p, next)
}

// navigationUser answers the account of a live web session a document
// navigation carries on the app origin, and the session: a GET top-level
// navigation (documentNavigation) whose Sec-Fetch-Site is none (typed,
// pasted, a bookmark) or same-origin (the web client's own page), never
// same-site, since another server may live under the same registrable
// domain, and never missing; carrying the session cookie, while the web
// client's switch is on, of an account that owes no second factor. The
// lookup does not move the session's idle limit. It authorises nothing but
// minting a grant cookie for that same account (grantNavigation).
func (h *handler) navigationUser(r *http.Request) (metadb.User, metadb.Token, bool) {
	if !documentNavigation(r) {
		return metadb.User{}, metadb.Token{}, false
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "none", "same-origin":
	default:
		return metadb.User{}, metadb.Token{}, false
	}
	if o := h.origins(); o.Split() && hostOnly(r.Host) != o.App {
		return metadb.User{}, metadb.Token{}, false
	}
	c, err := r.Cookie(webCookie)
	if err != nil || c.Value == "" || !h.webOn() {
		return metadb.User{}, metadb.Token{}, false
	}
	u, tok, err := h.db.UserByWebSession(c.Value, metadb.ClientInfo{}, time.Now(), false)
	if err != nil || tok.Kind != metadb.TokenKindWeb || tok.ID == "" || h.twoFactorRestricted(u, tok) {
		return metadb.User{}, metadb.Token{}, false
	}
	return u, tok, true
}

// grantNavigation answers a document navigation the gate would refuse (its
// links are off, or it would ask for the password) when navigationUser's
// account views v: the grant cookie, and a 303 to next (grantUnlock). It
// reports whether it answered. An inbox and a live share are never opened
// this way.
func (h *handler) grantNavigation(w http.ResponseWriter, r *http.Request, v shareView, next string) bool {
	sess, ok := h.navigationGrantee(r, v)
	if ok {
		h.grantUnlock(w, r, v, sess, next)
	}
	return ok
}

// navigationGrantee answers navigationUser's session when its account views
// v (grantViews). An inbox and a live share answer nothing.
func (h *handler) navigationGrantee(r *http.Request, v shareView) (metadb.Token, bool) {
	if v.Inbox || v.LiveShare {
		return metadb.Token{}, false
	}
	u, sess, ok := h.navigationUser(r)
	if !ok || !h.grantViews(v, u.Username) {
		return metadb.Token{}, false
	}
	return sess, true
}

// openShare is POST /api/shares/{id}/open, the web client's way into a
// share it views: 200 {"url"}, the address the browser goes to. A share
// with a password the request holds no cookie for, or with its links off,
// gets the app origin's grant cookie on the answer, for the calling web
// session, and the url is the file origin's access hop with a grant hop
// token forwarding to /share/{id} on a split server, /share/{id} itself
// otherwise; any other share's url is /share/{id}. The owner is answered as
// anyone who views the share is. An inbox has no share page, and an expired
// or live share no cookie that could verify: 404.
func (h *handler) openShare(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	v, _, ok := h.shareForReq(w, r, rightView, h.viewMeta)
	if !ok {
		return
	}
	if v.Inbox || v.LiveShare || v.Expired() {
		writeRefusal(w, metadb.ErrNotFound)
		return
	}
	page := "/share/" + v.ID
	if !h.grantNeeded(r, v) {
		writeJSON(w, http.StatusOK, map[string]string{"url": page})
		return
	}
	sess := h.callerToken(r)
	if sess.ID == "" {
		writeNoCallerToken(w)
		return
	}
	p := grantProof{session: sess.ID, exp: grantExpiry(sess, time.Now())}
	h.setGrantAccessCookie(w, r, v, p.session, p.exp)
	if hop := h.grantHopURL(r, v, p, page); hop != "" {
		page = hop
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": page})
}

// sharedWithYouURL is the address the "Shared with you in your team?" line of the
// password form and the links-off page links to, /app/shared/<id> on the
// app origin, or "" when the line is not shown: the web client is not
// served, or the page answers for no share id of its own (a file link, whose
// pages never name their share).
func (h *handler) sharedWithYouURL(id string) string {
	if id == "" || h.webState() != webapp.StateOn {
		return ""
	}
	rel := "/app/shared/" + url.PathEscape(id)
	if o := h.origins(); o.Split() {
		return "https://" + o.App + rel
	}
	return rel
}
