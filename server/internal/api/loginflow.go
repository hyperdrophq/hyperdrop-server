package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/oauth2"

	companylogin "hyperdrop/server/internal/login"
	"hyperdrop/server/internal/metadb"
)

// Signing in to the web client with a company login. The browser leaves
// from GET /login/{id}/start for the provider's page and comes back to
// GET /login/{id}/callback; a sign-in that needs one more answer (whether
// to create an account, or an admin's authenticator code) is parked under
// the same state and finished by POST /api/web/login/choose or
// POST /api/web/login/code. A signed-in account connecting its identity
// (loginconnect.go) starts from its own route and comes back to the same
// callback. A start of purpose device signs an app in rather than the
// browser (browserdevice.go): it runs the same steps, and wherever a sign-in
// would mint a web session it parks at "device" for the account instead,
// for the confirm page to approve the app's request; no web session or
// known-browser cookie is ever set for it. A start of purpose test proves
// the credentials waiting in a login's pending slot (logintest.go) and signs
// nobody in. The raw state lives only in the
// browser's loginCookie; the database keeps its hash
// (metadb/loginstarts.go). Every address the server sends the browser to
// inside the web client is built by webPath from fixed paths: nothing a
// request carries is ever a redirect target. No state, code or token is
// ever logged.

const (
	// loginCookie carries the raw state of the browser's sign-in in flight:
	// host-only on the app origin, Secure, HttpOnly, and SameSite=Lax so the
	// provider's top-level GET back to the callback carries it.
	loginCookie = "__Host-hd_login"
	// purposeSignIn is a start that signs a browser in; purposeConnect one
	// that binds the account the start names to the person (loginconnect.go);
	// purposeDevice one that signs in the app whose request the start names
	// (browserdevice.go); purposeTest (logintest.go) one that proves a
	// login's pending credentials for the administrator the start names.
	purposeSignIn  = "sign-in"
	purposeConnect = "connect"
	purposeDevice  = "device"
	// loginFinishTimeout bounds the callback's calls to the provider: the
	// code exchange and the signing keys at Finish, and the directory at
	// Check, each held to its own 5 s by the provider package.
	loginFinishTimeout = 20 * time.Second
	// loginRefusalTarget is what a refused callback counts as a wrong guess
	// at on its address's callback lockout (loginGuessPrefix).
	loginRefusalTarget = "company-login"
	// loginGuessPrefix starts the key a callback's guesses count under, the
	// callback lockout: the address key, apart from the address's password
	// sign-ins, with the same limit and block. Only a callback that guessed
	// (a sign-in state that is missing, unknown, expired or not this
	// browser's, or a proof that does not hold) counts, and a post to an ACS
	// whose proof does not hold, on the address that made its start
	// (loginACS), so an office's
	// colleagues refused for who they are, or a provider outage, lock
	// nobody out of anything, and a burst of forged callbacks locks an
	// address out of company sign-in, never out of signing in with a
	// password.
	loginGuessPrefix = "login:"
)

// The live sign-ins in flight one address may hold, as the phone sign-in
// bounds its requests: an address key (an IPv6 address by its /64), an IPv6
// /48 across its /64s and an IPv6 /32 across its /48s; and the most the
// book holds at all.
const (
	loginStartsPerAddress     = 10
	loginStartsPerNetwork     = 32
	loginStartsPerWideNetwork = 128
	loginStartsHeldMax        = 4096
)

var loginStartsCaps = signInCaps{loginStartsPerAddress, loginStartsPerNetwork, loginStartsPerWideNetwork}

// errLoginStartsHeld is a start while the book holds loginStartsHeldMax.
var errLoginStartsHeld = errors.New("the server holds too many sign-ins in flight")

// loginStartBook holds, in memory, which address made each live sign-in in
// flight, by a hash of its state, until the start's callback or its expiry
// frees it, so one address cannot fill the stored starts. A restart forgets
// it; the store's own cap (metadb.LoginStartsMax) bounds the rows whatever
// the book remembers.
type loginStartBook struct {
	mu sync.Mutex
	m  map[string]loginStartHold
}

type loginStartHold struct {
	signInAddr
	until time.Time
}

// loginStartKey is what the book keys a start by: a hash of its raw state.
func loginStartKey(raw string) string { return metadb.TokenHash("login-start\n" + raw) }

// hold records a start of state raw from ip, living until now plus
// metadb.LoginStartTTL. Past a cap of its address, network or wide network
// it answers ok false and when the oldest of those runs out; with the book
// full, errLoginStartsHeld.
func (b *loginStartBook) hold(raw, ip string, now time.Time) (until time.Time, ok bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, s := range b.m {
		if !now.Before(s.until) {
			delete(b.m, k)
		}
	}
	req := loginStartHold{signInAddr: signInAddrOf(ip), until: now.Add(metadb.LoginStartTTL)}
	live := func(yield func(signInAddr, time.Time) bool) {
		for _, s := range b.m {
			if !yield(s.signInAddr, s.until) {
				return
			}
		}
	}
	if free, capped := addressCapped(req.signInAddr, live, loginStartsCaps); capped {
		return free, false, nil
	}
	if len(b.m) >= loginStartsHeldMax {
		return time.Time{}, false, errLoginStartsHeld
	}
	if b.m == nil {
		b.m = map[string]loginStartHold{}
	}
	b.m[loginStartKey(raw)] = req
	return req.until, true, nil
}

// addrOf answers where the start of state raw was made from, ok false when
// the book holds no live hold of it at now.
func (b *loginStartBook) addrOf(raw string, now time.Time) (a signInAddr, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.m[loginStartKey(raw)]
	if !ok || !now.Before(s.until) {
		return signInAddr{}, false
	}
	return s.signInAddr, true
}

// release frees the hold of the start of state raw; one the book does not
// hold changes nothing.
func (b *loginStartBook) release(raw string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.m, loginStartKey(raw))
}

// The reasons a no-access refusal names once the provider has confirmed
// who the person is.
const (
	reasonNotPicked = "not-picked"
	reasonSuspended = "suspended"
	reasonSignedOff = "signed-off"
	// reasonNotAMember is a person the login's directory no longer calls a
	// member when they say yes to an app's sign-in (browserdevice.go).
	reasonNotAMember = "not-a-member"
	// reasonAdminNeedsPassword is an administrator saying yes to an app's
	// sign-in by typed code, which never signs an administrator in.
	reasonAdminNeedsPassword = "admin-needs-password"
)

var (
	errLoginMismatch = refuse(http.StatusBadRequest, "login-mismatch",
		"This sign-in does not match the one this browser started. Start again.")
	errNotAMember = refuse(http.StatusForbidden, "not-a-member",
		"This account is not a member of the company this server admits.")
	errProviderUnavailable = refuse(http.StatusServiceUnavailable, "provider-unavailable",
		"The company login could not be reached. Try again in a moment.")
	errTooManySignIns = refuse(http.StatusTooManyRequests, "locked-out",
		"too many sign-ins for this account, try again later")
)

// noAccess is the refusal of a person the provider vouched for who has no
// way in here, naming reason ("" for none) beside the code.
func noAccess(reason string) error {
	msg := "This sign-in no longer reaches an account on this server."
	switch reason {
	case reasonNotPicked:
		msg = "Your HyperDrop admin hasn't given you access yet."
	case reasonSuspended:
		msg = "This account is suspended."
	case reasonSignedOff:
		msg = "Sign-in is turned off for this account."
	case reasonNotAMember:
		msg = "This account is not a member of the company this server admits."
	case reasonAdminNeedsPassword:
		msg = "Admins sign in a device without a browser with their username and password."
	}
	r := &refusal{status: http.StatusForbidden, code: "no-access", msg: msg}
	if reason != "" {
		r.extra = map[string]any{"reason": reason}
	}
	return r
}

// providerNotReady refuses a sign-in through a login that cannot take one
// now, naming it by its label.
func providerNotReady(label string) error {
	if label == "" {
		return metadb.ErrProviderNotReady
	}
	return refuse(http.StatusConflict, "provider-not-ready", "Sign-in with "+label+" is not available on this server right now.")
}

// signInRefusal is the refusal of a sign-in to u at now: the account
// suspended or expired, or its sign-in turned off; nil when it can sign in.
func signInRefusal(u metadb.User, now time.Time) error {
	switch {
	case !u.Active(now):
		return noAccess(reasonSuspended)
	case u.SignInOffAt != nil:
		return noAccess(reasonSignedOff)
	}
	return nil
}

// mintRefusal is the refusal of a mint that found the account no longer
// reachable through the identity: a person the login's active pushed
// directory does not assign (metadb.ErrNotAssigned) is refused as one no
// admin picked.
func mintRefusal(err error) error {
	switch {
	case errors.Is(err, metadb.ErrNotAssigned):
		return noAccess(reasonNotPicked)
	case errors.Is(err, metadb.ErrNoAccess):
		return noAccess("")
	case errors.Is(err, metadb.ErrInactive):
		return noAccess(reasonSuspended)
	case errors.Is(err, metadb.ErrSignInOff):
		return noAccess(reasonSignedOff)
	}
	return err
}

// webPath is the address of the web client's page p, a fixed path with its
// query: the client is served under /app.
func webPath(p string) string { return "/app" + p }

// toWebClient sends the browser to the web client's page p with a 303.
func toWebClient(w http.ResponseWriter, r *http.Request, p string) {
	http.Redirect(w, r, webPath(p), http.StatusSeeOther)
}

// setLoginCookie and clearLoginCookie set and drop the sign-in cookie, with
// the attributes every Set-Cookie of it carries.
func setLoginCookie(w http.ResponseWriter, raw string) {
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Value: raw, Path: "/", MaxAge: int(metadb.LoginStartTTL / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}

func clearLoginCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode})
}

// loginCookieValue is the raw state r's sign-in cookie carries, "" for none.
func loginCookieValue(r *http.Request) string {
	if c, err := r.Cookie(loginCookie); err == nil {
		return c.Value
	}
	return ""
}

// The web client's pages a company login lands the browser on: a sign-in
// on the sign-in page, a connect on the account page, and a test on the
// administrator's logins page (adminLoginsPage).
const (
	signInPage  = "/sign-in"
	accountPage = "/account"
)

// landingPage is the web client's page a start of purpose lands on.
func landingPage(purpose string) string {
	switch purpose {
	case purposeConnect:
		return accountPage
	case purposeTest:
		return adminLoginsPage
	}
	return signInPage
}

// toSignIn ends a sign-in the browser is navigating through on the sign-in
// page (toLoginPage).
func toSignIn(w http.ResponseWriter, r *http.Request, err error) {
	toLoginPage(w, r, signInPage, err)
}

// toLoginPage ends a company login the browser is navigating through: it
// drops the sign-in cookie and sends the browser to the web client's page
// with err's code, and with the reason a no-access refusal names. An error
// without a code (a fault of this server, logged by refusalOf) lands as
// "error".
func toLoginPage(w http.ResponseWriter, r *http.Request, page string, err error) {
	clearLoginCookie(w)
	toWebClient(w, r, loginPageAddress(page, err))
}

// loginPageAddress is the web client's page with err's code, and with the
// reason a no-access refusal names; an error without a code (a fault of this
// server, logged by refusalOf) is "error".
func loginPageAddress(page string, err error) string {
	rf := refusalOf(err)
	q := url.Values{"login": {rf.code}}
	if rf.code == "" {
		q.Set("login", "error")
	}
	if reason, ok := rf.extra["reason"].(string); ok {
		q.Set("reason", reason)
	}
	return page + "?" + q.Encode()
}

// loginOn reports whether p is on, with verified credentials, and of a kind
// this server runs (loginKinds).
func loginOn(p metadb.LoginProvider) bool {
	_, ok := kindOf(p.Kind)
	return ok && needOn.ready(p)
}

// loginReady reports whether p takes a sign-in from the browser: on
// (loginOn), owing its provider no new redirect address (newRedirect).
func (h *handler) loginReady(p metadb.LoginProvider) bool {
	return loginOn(p) && h.newRedirect(p) == ""
}

// loginOption is one company login the sign-in page offers.
type loginOption struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	Label string `json:"label"`
}

// loginOptions is GET /api/web/login-options: the company logins a browser
// can sign in with now, {"providers": [...]}, empty when there are none.
func (h *handler) loginOptions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	out, err := h.readyProviders()
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"providers": out})
}

// readyProviders answers the company logins that take a sign-in now, an
// empty list when none does: each one ready (loginReady) that the provider
// can send the browser back for (redirectURL). The web's sign-in page, the
// apps' browser sign-in and GET /api/health all read this one list.
func (h *handler) readyProviders() ([]loginOption, error) {
	providers, err := h.db.LoginProviders()
	if err != nil {
		return nil, err
	}
	out := []loginOption{}
	for _, p := range providers {
		if !h.loginReady(p) {
			continue
		}
		if _, err := h.redirectURL(p.ID); err != nil {
			continue
		}
		out = append(out, loginOption{ID: p.ID, Kind: p.Kind, Name: kindName(p), Label: p.Label})
	}
	return out, nil
}

// loginStart is GET /login/{id}/start?keep=0|1&purpose=sign-in, a
// top-level navigation from the sign-in page: it stores a sign-in in
// flight (beginLogin), sets the sign-in cookie to its state and sends the
// browser to the provider's page. keep=1 asks for a kept session. With
// device=<request> it is the address an app opened the browser at: the
// start is of purpose device for that request, which must be an app's
// request waiting for this login (login-expired otherwise), and keep is
// ignored. In order: a login that cannot take a sign-in now (readyRecord)
// lands on the sign-in page with provider-not-ready; the start takes its
// place on the caps (holdLoginStart), a browser past its address's cap
// landing with locked-out and one past the server's answered 503
// (writeLoginStartHeld), before anything is fetched; then the provider is
// built (readyProvider), provider-unavailable when it cannot be.
func (h *handler) loginStart(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !aNavigation(w, r) {
		return
	}
	q := r.URL.Query()
	if p := q.Get("purpose"); p != "" && p != purposeSignIn {
		toSignIn(w, r, errLoginMismatch)
		return
	}
	st := metadb.LoginStart{Purpose: purposeSignIn, Keep: q.Get("keep") == "1"}
	if q.Has("device") {
		rid := q.Get("device")
		if _, ok := h.browserSignIns.waiting(rid, r.PathValue("id"), h.browserSignIns.now()); !ok {
			toSignIn(w, r, metadb.ErrLoginExpired)
			return
		}
		st = metadb.LoginStart{Purpose: purposeDevice, DeviceRequest: rid}
	}
	p, err := h.readyRecord(r.PathValue("id"), false)
	if errors.Is(err, metadb.ErrNoSuchProvider) {
		err = providerNotReady("")
	}
	if err != nil {
		toSignIn(w, r, err)
		return
	}
	now := time.Now()
	state, err := h.holdLoginStart(r, p, now)
	var authURL string
	if err == nil {
		var prov companylogin.Provider
		if prov, _, err = h.readyProvider(r.Context(), p); err != nil {
			h.loginStarts.release(state)
		} else {
			authURL, err = h.beginLogin(r, prov, p, st, state, now)
		}
	}
	var held *loginStartHeld
	switch {
	case errors.As(err, &held) && held.full:
		writeLoginStartHeld(w, held, now)
		return
	case errors.As(err, &held):
		toWebClient(w, r, signInPage+"?login=locked-out")
		return
	case err != nil:
		toSignIn(w, r, err)
		return
	}
	setLoginCookie(w, state)
	http.Redirect(w, r, authURL, http.StatusFound)
}

// readyLogin answers the company login id when it takes a sign-in now. An
// unknown id is metadb.ErrNoSuchProvider; a login that is off, holds no
// verified credentials, owes its provider a redirect address or is of a
// kind this server does not name is the provider-not-ready refusal naming
// its label; a provider that cannot be reached is provider-unavailable.
func (h *handler) readyLogin(ctx context.Context, id string) (companylogin.Provider, companylogin.Roster, metadb.LoginProvider, error) {
	return h.readyLoginOwing(ctx, id, false)
}

// readyLoginOwing is readyLogin, except that with owing it also answers a
// login that owes its provider a new redirect address: an administrator's
// own connect, the round trip that proves the provider's app takes the new
// address.
func (h *handler) readyLoginOwing(ctx context.Context, id string, owing bool) (companylogin.Provider, companylogin.Roster, metadb.LoginProvider, error) {
	p, err := h.readyRecord(id, owing)
	if err != nil {
		return nil, nil, p, err
	}
	prov, roster, err := h.readyProvider(ctx, p)
	return prov, roster, p, err
}

// readyRecord answers the record of the company login id when it takes a
// sign-in now, by readyLoginOwing's rules, without building its provider:
// an unknown id is metadb.ErrNoSuchProvider, a login that does not take one
// the provider-not-ready refusal naming its label.
func (h *handler) readyRecord(id string, owing bool) (metadb.LoginProvider, error) {
	p, err := h.db.LoginProvider(id)
	if err != nil {
		return p, err
	}
	if !loginOn(p) || (!owing && h.newRedirect(p) != "") {
		return p, providerNotReady(p.Label)
	}
	return p, nil
}

// readyProvider builds the login p, which readyRecord has just answered
// (loginRegistry.assemble with needOn): a provider whose build fails, for
// whatever cause, or whose last build failed less than loginBuildRetry ago,
// is provider-unavailable.
func (h *handler) readyProvider(ctx context.Context, p metadb.LoginProvider) (companylogin.Provider, companylogin.Roster, error) {
	prov, roster, err := h.logins.assemble(ctx, p, needOn)
	if errors.Is(err, metadb.ErrProviderNotReady) {
		return nil, nil, providerNotReady(p.Label)
	}
	return prov, roster, unavailableIfUnreachable(err)
}

// adminConnect reports whether the start st is a connect of an
// administrator's account: the one start the callback takes while its login
// owes the provider a new redirect address.
func (h *handler) adminConnect(st metadb.LoginStart) bool {
	if st.Purpose != purposeConnect {
		return false
	}
	u, err := h.db.User(st.Username)
	return err == nil && u.IsAdmin()
}

// loginStartHeld is a start the caps refused: full when the server holds as
// many sign-ins in flight as it takes, and otherwise until, when the oldest
// of the caller's address or network runs out.
type loginStartHeld struct {
	full  bool
	until time.Time
}

func (e *loginStartHeld) Error() string { return "too many sign-ins in flight" }

// loginStateLen is the length of a start's state (newLoginState).
const loginStateLen = 26

// newLoginState mints a start's raw state: rand.Text, loginStateLen
// characters of the RFC 4648 base32 alphabet, about 130 random bits.
func newLoginState() string {
	return rand.Text()
}

// loginStateShaped reports whether s has the shape of a state newLoginState
// mints: loginStateLen characters, each an upper-case letter or a digit 2
// to 7. A post naming a state of any other shape names no start this server
// made.
func loginStateShaped(s string) bool {
	if len(s) != loginStateLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'A' || c > 'Z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

// holdLoginStart takes the place of a new start at the login p on the caps
// for the caller's address and on the server (loginStartBook) and answers
// the start's raw state, which the caller takes before the start's provider
// is built, so a start past a cap fetches nothing. A server that cannot take
// the browser back (redirectURL) is the provider-not-ready refusal, before
// the caps; past a cap it is a *loginStartHeld. A start that goes no further
// than the hold gives its place back (loginStartBook.release).
func (h *handler) holdLoginStart(r *http.Request, p metadb.LoginProvider, now time.Time) (string, error) {
	if _, err := h.redirectURL(p.ID); err != nil {
		return "", providerNotReady(p.Label)
	}
	state := newLoginState()
	until, ok, err := h.loginStarts.hold(state, clientIP(r), now)
	if err != nil {
		return "", &loginStartHeld{full: true}
	}
	if !ok {
		return "", &loginStartHeld{until: until}
	}
	return state, nil
}

// beginLogin stores st, a start at the ready login p (readyLogin), under
// the raw state its hold took (holdLoginStart) with a new nonce, and
// answers the provider's address the browser is sent to, and the state,
// which the caller sets in the sign-in cookie. The stored starts are capped
// on the server (metadb.LoginStartsMax), a refusal as a *loginStartHeld. A
// server that cannot take the browser back (redirectURL), and a provider
// that answers no address for the start, are the provider-not-ready
// refusal, the stored start deleted. Any refusal gives the hold back.
func (h *handler) beginLogin(r *http.Request, prov companylogin.Provider, p metadb.LoginProvider, st metadb.LoginStart,
	state string, now time.Time) (authURL string, err error) {
	return h.beginLoginFor(r, prov, p, tenantIDs(p), st, state, now)
}

// beginLoginFor is beginLogin with the provider's page holding the person to
// tenants, which are p's own for every start but a test's (logintest.go),
// whose tenants wait in the pending slot with its credentials.
func (h *handler) beginLoginFor(r *http.Request, prov companylogin.Provider, p metadb.LoginProvider, tenants []string,
	st metadb.LoginStart, state string, now time.Time) (authURL string, err error) {
	redirect, err := h.redirectURL(p.ID)
	if err != nil {
		h.loginStarts.release(state)
		return "", providerNotReady(p.Label)
	}
	st.ProviderID, st.Nonce = p.ID, rand.Text()
	// A start carries a PKCE verifier when its kind's pkce is set; a kind
	// whose provider's PKCE would make the app a public client leaves it
	// off and the server stays a confidential client with its secret.
	if k, ok := kindOf(p.Kind); ok && k.pkce {
		st.PKCEVerifier = oauth2.GenerateVerifier()
	}
	stored, err := h.db.CreateLoginStart(st, state, now)
	if err != nil {
		h.loginStarts.release(state)
		if errors.Is(err, metadb.ErrLoginStartsFull) {
			return "", &loginStartHeld{full: true}
		}
		return "", err
	}
	authURL = prov.Begin(companylogin.Start{State: state, Nonce: st.Nonce, PKCEVerifier: st.PKCEVerifier, RedirectURL: redirect,
		Tenants: tenants})
	if authURL == "" {
		// A provider that cannot compose its request answers no address:
		// the start goes, and the login takes no sign-in now.
		h.loginStarts.release(state)
		if derr := h.db.DeleteLoginStart(stored.ID); derr != nil && !errors.Is(derr, metadb.ErrLoginExpired) {
			log.Printf("company login %s: dropping a start with no address: %v", p.ID, derr)
		}
		return "", providerNotReady(p.Label)
	}
	return authURL, nil
}

// writeLoginStartHeld answers a start the caps refused, as the phone
// sign-in answers its own: 503 with Retry-After while the server holds as
// many sign-ins in flight as it takes, and 429 locked-out with Retry-After
// naming when the oldest of the caller's runs out otherwise.
func writeLoginStartHeld(w http.ResponseWriter, held *loginStartHeld, now time.Time) {
	writeLoginStartHeldWith(w, held, now, nil)
}

// writeStartRefusal answers a start that failed with err: one the caps
// refused as writeLoginStartHeld answers it, any other as writeRefusal does.
func writeStartRefusal(w http.ResponseWriter, err error, now time.Time) {
	if held := (*loginStartHeld)(nil); errors.As(err, &held) {
		writeLoginStartHeld(w, held, now)
		return
	}
	writeRefusal(w, err)
}

// writeLoginStartHeldWith is writeLoginStartHeld with extra's fields beside
// the answer's own (writeRefusalWith).
func writeLoginStartHeldWith(w http.ResponseWriter, held *loginStartHeld, now time.Time, extra map[string]any) {
	if held.full {
		w.Header().Set("Retry-After", "10")
		writeRefusalWith(w, &refusal{status: http.StatusServiceUnavailable,
			msg: "the server is holding too many sign-ins in flight, try again shortly"}, extra)
		return
	}
	secs := int(held.until.Sub(now).Round(time.Second) / time.Second)
	w.Header().Set("Retry-After", strconv.Itoa(max(secs, 1)))
	writeRefusalWith(w, refuse(http.StatusTooManyRequests, "locked-out",
		"too many sign-ins in flight from your address, try again later"), extra)
}

// fromTheProvider reports whether a request to the callback can be the
// navigation the provider sends the browser back with: its Sec-Fetch-Site is
// absent, cross-site, same-site, or none (a start the browser itself opened,
// from a bookmark, a typed address or a URL an app handed it, keeps none
// across the provider's redirects). same-origin, a request this server's own
// pages make, is refused. The header only sorts out that request: what holds
// a forced or injected callback off is its state, which must be the start
// the host-only sign-in cookie names.
func fromTheProvider(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "cross-site", "same-site", "none":
		return true
	}
	return false
}

// aNavigation reports whether the request is a page being opened, and
// answers 400 itself otherwise. A browser that says what a request is for
// (Sec-Fetch-Dest) says "document" for one; an image or a frame on any page
// that names a sign-in address is not one, and holds or counts nothing.
func aNavigation(w http.ResponseWriter, r *http.Request) bool {
	if dest := r.Header.Get("Sec-Fetch-Dest"); dest != "" && dest != "document" {
		writeErrorCode(w, http.StatusBadRequest, "bad-request", "this address is opened as a page")
		return false
	}
	return true
}

// loginCallback is GET /login/{id}/callback, where the provider sends the
// browser back. In order: the caller's address must not be held back on its
// callback lockout (loginGuessPrefix; else login-expired, the provider never
// asked); the request must not be one this server's own pages make
// (fromTheProvider; login-mismatch); the start the sign-in cookie names is consumed (none,
// unknown or expired: login-expired) and must carry the query's state, name
// this route's provider and be a sign-in, a connect, an app's sign-in or a
// test (login-mismatch). The start's login is read as it is now
// (finishingLogin): a test reads the login's pending slot once
// (logintest.go), counting no guess when it no longer holds the save the
// test started from, and owes no redirect address and asks no directory;
// once the provider finishes, finishTest decides it, and it lands on the
// administrator's logins page with tested=<id>. For every other start the
// login must take a sign-in now (provider-not-ready). A login whose kind
// answers by HTTP-POST takes the result the ACS checked and kept for the
// start (answerBook.take), none kept, or one checked against details the
// login no longer uses (checkedAnswer.checkedUnder), being login-expired, and is never
// handed the query; whatever the callback answers, nothing stays kept for
// the cookie's start. Any other login's provider is handed the query
// without the answer field of a kind that answers by HTTP-POST
// (callbackQuery). While the login owes its provider a new redirect
// address (newRedirect) only an administrator's connect goes on, which,
// once it binds, records the address as proved (proveRedirect) for PATCH
// {"redirectDone"}; the provider finishes the sign-in (a cancel lands as
// "cancelled", a bad proof is login-mismatch, no answer
// provider-unavailable), or the result the ACS kept is the finish, and the
// directory must call the person a member (memberNow). finishSignIn then
// decides for a sign-in and an app's sign-in, and finishConnect for a
// connect. Every
// answer lands on the web client: on the sign-in page until the start is
// consumed, and then on its purpose's page (landingPage). Only a start
// that does not carry the callback's state or the provider's proof counts
// on the callback lockout (login-mismatch): those are guesses at a sign-in.
// A callback with no start to name (login-expired), a workspace the login
// does not admit, and every other refusal are about the browser, the
// person, the provider or this server, and count nothing.
func (h *handler) loginCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !aNavigation(w, r) {
		return
	}
	now := time.Now()
	att, _, ok := h.limits.login.admit(now, loginGuessPrefix+addrKey(clientIP(r)))
	if !ok {
		toSignIn(w, r, metadb.ErrLoginExpired)
		return
	}
	defer att.abandon()
	page := signInPage
	land := func(err error) { toLoginPage(w, r, page, err) }
	guessed := func(err error) {
		att.failed(loginRefusalTarget)
		land(err)
	}
	if !fromTheProvider(r) {
		guessed(errLoginMismatch)
		return
	}
	// A callback with no cookie, or with one that names no start, is no
	// guess at a sign-in: the state is rand.Text, about 130 random bits,
	// nothing here asks the provider, and any page can send a browser to
	// this address.
	raw := loginCookieValue(r)
	if raw == "" {
		land(metadb.ErrLoginExpired)
		return
	}
	st, err := h.db.ConsumeLoginStart(raw, now)
	// The consumed start's posted result, if the ACS kept one, leaves the
	// answer book here, and nothing is put there: a start nobody posted to
	// has no entry. The start's place on its address's caps is freed,
	// except for a start whose posted answer the ACS refused, or is
	// checking now: that one keeps its place until it expires, so its check
	// cannot be bought again by making a new start at once
	// (answerBook.take).
	var checked checkedAnswer
	kept, release := false, true
	if err == nil {
		checked, kept, release = h.postedAnswers.take(raw, now)
	}
	if release {
		h.loginStarts.release(raw)
	}
	if errors.Is(err, metadb.ErrLoginExpired) {
		// A sign-in waiting in this browser at its next page keeps its
		// cookie: a navigation someone forced here does not end it.
		if parked, perr := h.db.LoginStartParked(raw, now); perr == nil && parked {
			toWebClient(w, r, signInPage+"?login="+refusalOf(err).code)
			return
		}
		land(err)
		return
	}
	if err != nil {
		land(err)
		return
	}
	page = landingPage(st.Purpose)
	if subtle.ConstantTimeCompare([]byte(raw), []byte(r.URL.Query().Get("state"))) != 1 ||
		st.ProviderID != r.PathValue("id") ||
		(st.Purpose != purposeSignIn && st.Purpose != purposeConnect && st.Purpose != purposeDevice &&
			st.Purpose != purposeTest) {
		guessed(errLoginMismatch)
		return
	}
	test := st.Purpose == purposeTest
	fl, err := h.finishingLogin(r.Context(), st)
	p := fl.p
	if err != nil {
		land(err)
		return
	}
	k, _ := kindOf(p.Kind)
	if k.postBinding != nil && (!kept || !checked.checkedUnder(p)) {
		land(metadb.ErrLoginExpired)
		return
	}
	redirect, err := h.redirectURL(st.ProviderID)
	if err != nil {
		land(providerNotReady(p.Label))
		return
	}
	owed := !test && h.newRedirect(p) != ""
	if owed && !h.adminConnect(st) {
		land(providerNotReady(p.Label))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), loginFinishTimeout)
	defer cancel()
	idn, result := checked.idn, checked.result
	if k.postBinding == nil {
		idn, result = fl.prov.Finish(ctx, finishStart(raw, st, redirect, fl.tenants), callbackQuery(r))
	}
	idn = displayed(idn)
	switch result {
	case companylogin.ResultOK:
	case companylogin.ResultDenied:
		clearLoginCookie(w)
		toWebClient(w, r, page+"?login=cancelled")
		return
	case companylogin.ResultBadProof:
		guessed(errLoginMismatch)
		return
	case companylogin.ResultOtherTenant:
		// Proved by the provider, in a workspace this login does not admit:
		// refused for who they are, which is no guess.
		if signingIn(st) {
			h.auditLoginRefusedFor(r, p.ID, idn.Subject, noAccess(reasonNotAMember))
		}
		land(noAccess(reasonNotAMember))
		return
	default:
		land(errProviderUnavailable)
		return
	}
	if test {
		if err := h.finishTest(r, st, p, fl.proven, redirect, idn, now); err != nil {
			land(err)
			return
		}
		clearLoginCookie(w)
		toWebClient(w, r, adminLoginsPage+"?"+url.Values{"tested": {p.ID}}.Encode())
		return
	}
	if err := h.memberNow(ctx, fl.roster, p, idn, st.Purpose, now); err != nil {
		if signingIn(st) {
			h.auditLoginRefusedFor(r, p.ID, idn.Subject, err)
		}
		land(err)
		return
	}
	if st.Purpose == purposeConnect {
		if err := h.finishConnect(r, st, p, idn, now); err != nil {
			land(err)
			return
		}
		if owed {
			h.logins.proveRedirect(p.ID, redirect)
		}
		clearLoginCookie(w)
		toWebClient(w, r, accountPage+"?"+url.Values{"connected": {p.ID}}.Encode())
		return
	}
	if err := h.finishSignIn(w, r, st, p, idn, now); err != nil {
		land(err)
	}
}

// finishStart is the start st of state raw as its provider finishes it:
// its nonce and verifier, the redirect address and the tenants the person
// must be in.
func finishStart(raw string, st metadb.LoginStart, redirect string, tenants []string) companylogin.Start {
	return companylogin.Start{State: raw, Nonce: st.Nonce, PKCEVerifier: st.PKCEVerifier, RedirectURL: redirect, Tenants: tenants}
}

// finishingLogin is what a start finishes with: the provider and directory
// of its login, the login's record, for a test the waiting details it
// proves, and the tenants the person must be in.
type finishingLogin struct {
	prov    companylogin.Provider
	roster  companylogin.Roster
	p       metadb.LoginProvider
	proven  metadb.PendingCredentials
	tenants []string
}

// finishingLogin answers what the start st finishes with, as its login is
// now. A test (logintest.go) reads the login's pending slot once
// (pendingSlot: provider-not-ready when nothing waits there); a slot holding
// another save than the one the test started from, even of the same values,
// is login-expired before its provider is built (sameSave); otherwise the
// slot gives the test its provider (buildPending) and tenants, whether the
// login is on or not. Any other start's login must take a sign-in now
// (loginRegistry.provider): an unknown or unready one is provider-not-ready,
// one that cannot be reached provider-unavailable. The record is answered
// with every refusal it was read for.
func (h *handler) finishingLogin(ctx context.Context, st metadb.LoginStart) (finishingLogin, error) {
	var (
		fl  finishingLogin
		err error
	)
	if st.Purpose == purposeTest {
		// The pending slot is read once: it must still hold the save the
		// test started from (sameSave, before the provider is built or
		// asked), and then it builds the provider, holds the person to its
		// tenants and is what a success adopts.
		var digest string
		if fl.p, err = h.db.LoginProvider(st.ProviderID); err == nil {
			fl.proven, digest, err = h.pendingSlot(fl.p)
		}
		if err == nil && !sameSave(st, digest) {
			err = metadb.ErrLoginExpired
		}
		if err == nil {
			fl.prov, err = h.buildPending(ctx, fl.p, fl.proven)
		}
		fl.tenants = pendingTenantIDs(fl.proven)
	} else {
		fl.prov, fl.roster, fl.p, err = h.logins.provider(ctx, st.ProviderID)
		fl.tenants = tenantIDs(fl.p)
	}
	if err != nil {
		if errors.Is(err, metadb.ErrNoSuchProvider) || errors.Is(err, metadb.ErrProviderNotReady) {
			err = providerNotReady(fl.p.Label)
		}
		return fl, unavailableIfUnreachable(err)
	}
	return fl, nil
}

// displayValueMax bounds the email and the display name a provider names a
// person by, in bytes.
const displayValueMax = 256

// displayed answers idn with its email and its display name each emptied
// when it is longer than displayValueMax bytes, not UTF-8 or holds a
// control character (hasControl): they are only shown to people and stored
// for that, so a value no one can read is no value, and a missing name falls
// back as each kind's sign-in already makes it. The subject and the tenant
// are the kind's to judge. Every kind's proved person passes through here
// before a sign-in, a connect or a test reads it.
func displayed(idn companylogin.Identity) companylogin.Identity {
	readable := func(v string) string {
		if len(v) > displayValueMax || !utf8.ValidString(v) || hasControl(v) {
			return ""
		}
		return v
	}
	idn.Email, idn.DisplayName = readable(idn.Email), readable(idn.DisplayName)
	return idn
}

// memberNow asks the directory of the login p about idn now, for what (a
// start's purpose, or another word for the log): nil for a member,
// provider-unavailable when the directory does not answer (logged),
// no-access with the reason not-picked for a person the directory never
// assigned to the login (companylogin.ErrNotAssigned), and not-a-member for
// anyone else. A login with no directory to ask
// (askDirectory) takes the provider having proved idn as the answer: idn is
// a member. A member's answer is recorded at now when
// idn is bound at p (recordMember), so a daily sync reading the directory
// meanwhile leaves the person alone (metadb.RecordChecks) and the confirm of
// an app's sign-in does not ask again (memberAtYes); a person bound later
// in the sign-in gets the answer with the binding (memberAnswer). Nothing
// is recorded for any other answer: the sign-in is refused and nothing
// ends.
func (h *handler) memberNow(ctx context.Context, roster companylogin.Roster, p metadb.LoginProvider, idn companylogin.Identity,
	what string, now time.Time) error {
	if !h.askDirectory(roster) {
		h.recordMember(p.ID, idn.Subject, now)
		return nil
	}
	status, err := roster.Check(ctx, idn)
	switch {
	case status == companylogin.StatusUnknown:
		log.Printf("company login %s: the directory did not answer at %s: %s", p.ID, what, logCause(err))
		return errProviderUnavailable
	case errors.Is(err, companylogin.ErrNotAssigned):
		return noAccess(reasonNotPicked)
	case status != companylogin.StatusMember:
		return errNotAMember
	}
	h.recordMember(p.ID, idn.Subject, now)
	return nil
}

// recordMember records a member's answer about subject at the login id,
// stamped now, when the subject is bound there; a failure is logged, since
// the sign-in it belongs to stands either way.
func (h *handler) recordMember(id, subject string, now time.Time) {
	err := h.db.RecordCheck(id, subject, string(companylogin.StatusMember), false, now)
	if err != nil && !errors.Is(err, metadb.ErrNoSuchIdentity) {
		log.Printf("company login %s: recording the membership checked at a sign-in: %v", id, err)
	}
}

// memberAnswer is id carrying a member's answer given at answered, for a
// binding made after the directory called the person a member. A binding at
// the callback passes its own time; one at a later step (choose, the parked
// connect) passes the start's StartedAt, which is no later than the
// callback that asked the directory, so the answer is never read as fresher
// than it is.
func memberAnswer(id metadb.Identity, answered time.Time) metadb.Identity {
	id.LastCheck, id.LastCheckAt = string(companylogin.StatusMember), &answered
	return id
}

// finishSignIn signs in the member idn the provider p vouched for, on the
// consumed start st, and answers the refusal it ends with, if any:
//
//   - an identity bound to an account signs in to that account
//     (signInBound);
//   - a person an admin picked gets an account made from the pick, signed
//     in;
//   - with auto-create on, the start is parked at "choose" and the browser
//     asked whether to create an account;
//   - anyone else is refused no-access, not-picked.
//
// For an app's sign-in (purpose device) the start keeps who the provider
// vouched for, and where a browser would be signed in, it is parked at
// "device" for the account instead (parkDevice), with no web session.
func (h *handler) finishSignIn(w http.ResponseWriter, r *http.Request, st metadb.LoginStart, p metadb.LoginProvider,
	idn companylogin.Identity, now time.Time) error {
	device := st.Purpose == purposeDevice
	if device {
		st.VerifiedSubject, st.VerifiedEmail, st.VerifiedName = idn.Subject, idn.Email, idn.DisplayName
	}
	bound, err := h.db.IdentityBySubject(p.ID, idn.Subject)
	if err == nil {
		return h.signInBound(w, r, st, p, bound, now)
	}
	if !errors.Is(err, metadb.ErrNoSuchIdentity) {
		return err
	}
	pick, err := h.db.PickOf(p.ID, idn.Subject)
	if err != nil && !errors.Is(err, metadb.ErrNoSuchPick) {
		return err
	}
	if err == nil {
		var session *metadb.NewWebSession
		if !device {
			session = &metadb.NewWebSession{Label: webSignInLabelPrefix + uaSummary(r.UserAgent()), Keep: st.Keep,
				Limited: h.limited}
		}
		u, raw, groups, err := h.db.CreateBoundAccountGroups(metadb.NewBoundAccount{ProviderID: p.ID,
			Identity:   memberAnswer(metadb.Identity{Subject: idn.Subject, Email: idn.Email, DisplayName: idn.DisplayName}, now),
			QuotaBytes: pick.QuotaBytes, PickKey: idn.Subject, Session: session}, now)
		if err == nil {
			h.auditProvisioned(u.Username, groups)
		}
		switch {
		case errors.Is(err, metadb.ErrIdentityTaken):
			// Another finish of this person bound them first: sign in to
			// that account.
			if bound, err = h.db.IdentityBySubject(p.ID, idn.Subject); err != nil {
				return err
			}
			return h.signInBound(w, r, st, p, bound, now)
		case errors.Is(err, metadb.ErrNotAssigned):
			h.auditLoginRefused(r, "", mintRefusal(err))
			return mintRefusal(err)
		case errors.Is(err, metadb.ErrNoAccess):
			// The pick was taken back meanwhile; the person is judged
			// without it.
		case err != nil:
			return err
		case device:
			return h.parkDevice(w, r, st, u.Username, now)
		default:
			h.signInMeter.spend(u.Username)
			h.auditSignIn(r, u.Username, metadb.SignInMethodProvider, session.Label)
			clearLoginCookie(w)
			h.setWebSession(w, u, raw, now)
			toWebClient(w, r, "/")
			return nil
		}
	}
	if !p.AutoCreate {
		h.auditLoginRefused(r, "", noAccess(reasonNotPicked))
		return noAccess(reasonNotPicked)
	}
	st.VerifiedSubject, st.VerifiedEmail, st.VerifiedName = idn.Subject, idn.Email, idn.DisplayName
	if err := h.db.ParkLoginStart(st, "choose", now); err != nil {
		return err
	}
	toWebClient(w, r, "/sign-in?step=choose")
	return nil
}

// signInBound signs in to the account the identity id binds: refused when
// the account cannot sign in (no-access, suspended or signed-off), or when it
// is an administrator's and the start is an app's sign-in by typed code
// (adminOnTypedCode, before any code is asked), parked at
// "code" when it has a second factor, refused locked-out past the account's
// sign-in meter, and otherwise signed in as POST /api/web/session signs in,
// counted on the meter. An app's sign-in is parked at "device" for the
// account instead (parkDevice); its yes counts on the meter.
func (h *handler) signInBound(w http.ResponseWriter, r *http.Request, st metadb.LoginStart, p metadb.LoginProvider,
	id metadb.Identity, now time.Time) error {
	u, err := h.db.User(id.Username)
	if errors.Is(err, metadb.ErrUserNotFound) {
		h.auditLoginRefused(r, "", noAccess(""))
		return noAccess("")
	}
	if err != nil {
		return err
	}
	if rf := signInRefusal(u, now); rf != nil {
		h.auditLoginRefused(r, u.Username, rf)
		return rf
	}
	if rf := h.adminOnTypedCode(st, u); rf != nil {
		h.auditLoginRefused(r, u.Username, rf)
		return rf
	}
	name := u.Username
	park := func() error {
		st.Username, st.VerifiedSubject = name, id.Subject
		if err := h.db.ParkLoginStart(st, "code", now); err != nil {
			return err
		}
		toWebClient(w, r, "/sign-in?step=code")
		return nil
	}
	if u.TwoFactorEnabled() {
		return park()
	}
	if _, over := h.signInMeter.over(name); over {
		return errTooManySignIns
	}
	if st.Purpose == purposeDevice {
		st.VerifiedSubject = id.Subject
		return h.parkDevice(w, r, st, name, now)
	}
	// A second factor turned on since the account was read parks the
	// sign-in at the code step after all.
	label := webSignInLabelPrefix + uaSummary(r.UserAgent())
	u, raw, err := h.db.MintWebSessionForIdentity(metadb.IdentitySignIn{ProviderID: p.ID, Subject: id.Subject,
		Username: name, Label: label, Keep: st.Keep, Limited: h.limited}, now)
	if errors.Is(err, metadb.ErrTOTPRequired) {
		return park()
	}
	if err != nil {
		h.auditLoginRefused(r, name, mintRefusal(err))
		return mintRefusal(err)
	}
	h.signInMeter.spend(name)
	h.auditSignIn(r, name, metadb.SignInMethodProvider, label)
	clearLoginCookie(w)
	h.setWebSession(w, u, raw, now)
	toWebClient(w, r, "/")
	return nil
}

// loginStepAccepted reports whether a sign-in request (the password
// sign-in's, or a step after a company login's callback) is the web app's
// own: inside the version window and from the app's host and origin
// (webCookieAccepted). It answers the refusal itself otherwise.
func (h *handler) loginStepAccepted(w http.ResponseWriter, r *http.Request) bool {
	client := metadb.ParseClientHeader(r.Header.Get("X-HyperDrop-Client"))
	if h.refuseClientOutsideWindow(w, r, client.Version) {
		return false
	}
	if !h.webCookieAccepted(r) {
		writeErrorCode(w, http.StatusForbidden, "web-session-refused", "sign in from the web client on this server's own address")
		return false
	}
	return true
}

// endLogin answers err for a sign-in that cannot go on: the start id
// (when set) is deleted and the sign-in cookie dropped.
func (h *handler) endLogin(w http.ResponseWriter, id string, err error) {
	if id != "" {
		if derr := h.db.DeleteLoginStart(id); derr != nil && !errors.Is(derr, metadb.ErrLoginExpired) {
			log.Printf("company login: dropping a sign-in in flight: %v", derr)
		}
	}
	clearLoginCookie(w)
	writeRefusal(w, err)
}

// loginChoose is POST /api/web/login/choose {"create": bool}, the answer to
// the question a sign-in parked at "choose" asks. create: true makes the
// account (a user, with the login's default quota) bound to the person,
// carrying the directory's answer of the callback stamped at the start's
// StartedAt, and signs it in, answering as POST /api/web/session does; it is refused
// no-access when the login no longer creates accounts. For an app's sign-in
// it mints no web session: the start is parked at "device" for the new
// account, under the same state and expiry, and the answer is
// {"next": "device"}, the confirm page. create: false parks
// the sign-in again at "connect", under the same state and expiry, and
// answers {"continue": "password"}: the password sign-in that follows binds
// it. For an app's sign-in that answer also carries "next": "device", so the
// page knows from this step on that the sign-in ends on the confirm page and
// not in the web client. A sign-in that is unknown, expired or already
// answered is 410 login-expired.
func (h *handler) loginChoose(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !h.loginStepAccepted(w, r) {
		return
	}
	var req struct {
		Create *bool `json:"create"`
	}
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	if req.Create == nil {
		writeErrorCode(w, http.StatusBadRequest, "invalid", `expected {"create": true or false}`)
		return
	}
	raw := loginCookieValue(r)
	if raw == "" {
		h.endLogin(w, "", metadb.ErrLoginExpired)
		return
	}
	now := time.Now()
	st, err := h.db.TakeParkedStart(raw, "choose", now)
	if err != nil {
		h.endLogin(w, "", err)
		return
	}
	_, _, p, err := h.logins.provider(r.Context(), st.ProviderID)
	if err != nil {
		if errors.Is(err, metadb.ErrNoSuchProvider) || errors.Is(err, metadb.ErrProviderNotReady) {
			err = providerNotReady(p.Label)
		}
		h.endLogin(w, "", err)
		return
	}
	if !*req.Create {
		if err := h.db.ParkLoginStart(st, "connect", now); err != nil {
			h.endLogin(w, "", err)
			return
		}
		out := map[string]string{"continue": "password"}
		if st.Purpose == purposeDevice {
			out["next"] = "device"
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	if !p.AutoCreate {
		h.auditLoginRefused(r, "", noAccess(reasonNotPicked))
		h.endLogin(w, "", noAccess(reasonNotPicked))
		return
	}
	device := st.Purpose == purposeDevice
	var newSession *metadb.NewWebSession
	if !device {
		newSession = &metadb.NewWebSession{Label: webSignInLabelPrefix + uaSummary(r.UserAgent()), Keep: st.Keep,
			Limited: h.limited}
	}
	u, session, groups, err := h.db.CreateBoundAccountGroups(metadb.NewBoundAccount{ProviderID: p.ID,
		Identity: memberAnswer(metadb.Identity{Subject: st.VerifiedSubject, Email: st.VerifiedEmail, DisplayName: st.VerifiedName},
			st.StartedAt()),
		QuotaBytes: p.DefaultQuotaBytes, Session: newSession}, now)
	switch {
	case errors.Is(err, metadb.ErrIdentityTaken):
		// The person's account exists already; the next sign-in reaches it.
		err = metadb.ErrLoginExpired
	case errors.Is(err, metadb.ErrNotAssigned):
		err = mintRefusal(err)
		h.auditLoginRefused(r, "", err)
	}
	if err != nil {
		h.endLogin(w, "", err)
		return
	}
	h.auditProvisioned(u.Username, groups)
	if device {
		st.Username = u.Username
		if err := h.db.ParkLoginStart(st, "device", now); err != nil {
			h.endLogin(w, "", err)
			return
		}
		writeNextDevice(w)
		return
	}
	h.signInMeter.spend(u.Username)
	h.auditSignIn(r, u.Username, metadb.SignInMethodProvider, newSession.Label)
	clearLoginCookie(w)
	h.writeWebSession(w, u, session, now)
}

// loginCode is POST /api/web/login/code {"totp"}, the second factor of a
// sign-in parked at "code". The account must still be bound to the person
// and able to sign in (403 no-access, with the reason, otherwise, which
// ends the sign-in). The code, or a recovery code, is checked as the
// password sign-in checks it: the caller's address and the account's codes
// (totpLoginKey) on the login lockout, with the same answers (totp-required
// uncounted, totp-invalid, locked-out). The right code spends the parked
// start before the session is minted, so two right codes mint one session
// (the other is 410 login-expired), and the answer is POST /api/web/session's.
// For an app's sign-in the right code mints nothing: it moves the start on
// to "device" in the same transaction (metadb.PassDeviceCode), records on
// the app's request that the account passed its second factor, and answers
// {"next": "device"}, the confirm page.
func (h *handler) loginCode(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !h.loginStepAccepted(w, r) {
		return
	}
	now := time.Now()
	att, ok := h.admitLogin(w, r, now)
	if !ok {
		return
	}
	defer att.abandon()
	var req struct {
		TOTP string `json:"totp"`
	}
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	raw := loginCookieValue(r)
	if raw == "" {
		h.endLogin(w, "", metadb.ErrLoginExpired)
		return
	}
	st, err := h.db.TakeParkedStart(raw, "code", now)
	if err != nil {
		h.endLogin(w, "", err)
		return
	}
	_, _, p, err := h.logins.provider(r.Context(), st.ProviderID)
	if err != nil {
		if errors.Is(err, metadb.ErrNoSuchProvider) || errors.Is(err, metadb.ErrProviderNotReady) {
			err = providerNotReady(p.Label)
		}
		h.endLogin(w, st.ID, err)
		return
	}
	u, err := h.db.User(st.Username)
	if errors.Is(err, metadb.ErrUserNotFound) {
		h.auditLoginRefused(r, "", noAccess(""))
		h.endLogin(w, st.ID, noAccess(""))
		return
	}
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if rf := signInRefusal(u, now); rf != nil {
		h.auditLoginRefused(r, u.Username, rf)
		h.endLogin(w, st.ID, rf)
		return
	}
	if id, err := h.db.IdentityBySubject(p.ID, st.VerifiedSubject); errors.Is(err, metadb.ErrNoSuchIdentity) ||
		(err == nil && id.Username != u.Username) {
		h.auditLoginRefused(r, u.Username, noAccess(""))
		h.endLogin(w, st.ID, noAccess(""))
		return
	} else if err != nil {
		writeRefusal(w, err)
		return
	}
	if req.TOTP == "" {
		writeRefusal(w, metadb.ErrTOTPRequired)
		return
	}
	name := u.Username
	lockedOut := h.signInLockout(r, name, "account", h.codeLockout(r, totpLoginKey(name)))
	if until, ok := att.extend(totpLoginKey(name)); !ok {
		lockedOut(w, until, now)
		return
	}
	if until, over := h.signInMeter.over(name); over {
		writeLockedOut(w, until, now, errTooManySignIns.Error())
		h.auditSignInLockedOut(r, name, "meter", until, now)
		return
	}
	if st.Purpose == purposeDevice {
		if rf := h.adminOnTypedCode(st, u); rf != nil {
			h.auditLoginRefused(r, name, rf)
			h.endLogin(w, st.ID, rf)
			return
		}
		h.passDeviceCode(w, r, att, st, p, name, req.TOTP, lockedOut, now)
		return
	}
	label := webSignInLabelPrefix + uaSummary(r.UserAgent())
	u, session, err := h.db.MintWebSessionForIdentity(metadb.IdentitySignIn{ProviderID: p.ID, Subject: st.VerifiedSubject,
		Username: name, StartID: st.ID, Code: req.TOTP, Label: label, Keep: st.Keep, Limited: h.limited}, now)
	if h.codeStepRefused(w, r, att, st, name, lockedOut, err) {
		return
	}
	att.succeeded(name)
	h.signInMeter.spend(name)
	h.auditCodeUsed(r, name, true, req.TOTP)
	h.auditSignIn(r, name, metadb.SignInMethodProvider, label)
	clearLoginCookie(w)
	h.writeWebSession(w, u, session, now)
}

// codeStepRefused answers the code step of the start st for the account
// name when err, the store's answer to its code, is a refusal, and reports
// whether it did: a wrong code counts against att and is refused or locked
// out, an expired start ends the sign-in, an account that may not sign in
// ends it with the refusal recorded, and any other error is answered as it
// is.
func (h *handler) codeStepRefused(w http.ResponseWriter, r *http.Request, att *pwAttempt, st metadb.LoginStart, name string,
	lockedOut func(http.ResponseWriter, time.Time, time.Time), err error) bool {
	switch {
	case errors.Is(err, metadb.ErrTOTPInvalid):
		if !lockedOutBy(w, att, name, lockedOut) {
			writeRefusal(w, err)
			h.auditSignInRefused(r, name, "totp-invalid", "")
		}
	case errors.Is(err, metadb.ErrLoginExpired):
		h.endLogin(w, "", err)
	case errors.Is(err, metadb.ErrNoAccess), errors.Is(err, metadb.ErrInactive), errors.Is(err, metadb.ErrSignInOff):
		h.auditLoginRefused(r, name, mintRefusal(err))
		h.endLogin(w, st.ID, mintRefusal(err))
	case err != nil:
		writeRefusal(w, err)
	default:
		return false
	}
	return true
}
