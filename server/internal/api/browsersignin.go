package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"hyperdrop/core/signinannounce"
	"hyperdrop/server/internal/metadb"
)

// Signing an app in with a company login. An installed app (a desktop app,
// the command line, a phone) asks for a request (POST
// /api/auth/browser-sign-in), opens the system browser at the request's
// url, the server's own start of the company login, and the person signs in
// at the provider and says yes on the server's confirm page (approve). The
// app proves it is on the device where the browser said yes before it
// collects an ordinary device token by polling (POST
// /api/auth/browser-sign-in/poll, metadb.MintProviderSignInAs).
//
// The proof depends on the request's return kind, chosen at create:
//   - loopback (a desktop app, the command line): the yes mints a proof
//     and the browser is sent to http://127.0.0.1:<port>/hyperdrop/signed-in
//     with the request's id and the proof, where only a program on that
//     device listens;
//   - app (a phone): the same, to hyperdrop://signed-in, which the phone's
//     sign-in sheet hands back to the app alone;
//   - code (a device with no browser): the app shows a code and the person
//     types it on the confirm page. An administrator allows it with the
//     code_sign_in setting; it is off until then.
//
// The poll mints only for an approved request with the right proof (kind
// code: none); a wrong proof burns the request, and the poll that mints
// spends it first. Every address the browser is sent to is built here from
// the two fixed templates: nothing a caller sends is a redirect target.
//
// Requests live in memory only (browserSignIns), never in the database, so
// a restart forgets every one and the app starts again. The routes answer
// installed apps alone: they refuse anything a browser sends (an Origin, a
// Sec-Fetch-Site, the web client's header). The id, the poll secret and the proof are 32 random bytes each;
// the poll secret, the proof and the code are kept as their hashes and
// compared in constant time, and none of them is ever logged.

const (
	// browserSignInFor is how long a request lives from its create.
	browserSignInFor = 10 * time.Minute
	// browserSignInCollectFor is how long an approved request stays
	// collectable at least, counted from the approval.
	browserSignInCollectFor = 2 * time.Minute
	// browserSignInCodeTries is the wrong codes that burn a kind-code
	// request.
	browserSignInCodeTries = 3
)

// The return kinds a request names.
const (
	returnLoopback = "loopback"
	returnApp      = "app"
	returnCode     = "code"
)

// browserSignInCodeAlphabet is what a kind-code request's code is drawn
// from: capital letters and digits without the ones read as another (I, L,
// O, 0, 1).
const browserSignInCodeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

// browserSignInCodeLen is the characters a code holds; an app shows it as
// two groups of four.
const browserSignInCodeLen = 8

// browserSignIn is one app's request. The secrets are kept as their hashes.
type browserSignIn struct {
	// spent is, on the copy a poll answers as approved, the request it took
	// out of the table, for putBack.
	spent    *browserSignIn
	pollHash string
	// addrKey is the requester's lockout address key, netKey its IPv6 /48
	// and wideKey its IPv6 /32 ("" for an IPv4 address); addr is the
	// address itself and addrMark its keyed mark, for the confirm page.
	addrKey, netKey, wideKey, addr, addrMark string
	// provider is the company login's id; label and platform are what the
	// app calls itself and its system.
	provider, label, platform string
	// kind is the return kind (returnLoopback, returnApp, returnCode), and
	// port the loopback port the app listens on (loopback only).
	kind string
	port int
	// codeHash is the hash of a kind-code request's code ("" otherwise),
	// codeTries the wrong codes typed so far.
	codeHash  string
	codeTries int
	// proofHash is the hash of the proof the approval minted (loopback and
	// app).
	proofHash string
	// approved is set by approve, with the account and the person's subject
	// at the login.
	approved      bool
	user, subject string
	// factorUser is the account that passed its second factor in the
	// browser flow signing this request in (passSecondFactor), "" for none.
	factorUser string
	// refused is the no-access reason that ended the request in the
	// browser (refuse), "" while it has not; a refused request waits only
	// for the app's next poll, which answers the refusal and spends it.
	refused string
	until   time.Time
}

// browserSignIns holds the live requests by id. Every call first drops the
// requests that ran out; a burned, denied, cancelled or spent request is
// dropped at once, so a request yields at most one token.
type browserSignIns struct {
	mu sync.Mutex
	m  map[string]*browserSignIn
	// clock is the book's time, time.Now when nil.
	clock func() time.Time
}

func (b *browserSignIns) now() time.Time {
	if b.clock != nil {
		return b.clock()
	}
	return time.Now()
}

// sweep drops every request that ran out; b.mu is held.
func (b *browserSignIns) sweep(now time.Time) {
	for id, s := range b.m {
		if !now.Before(s.until) {
			delete(b.m, id)
		}
	}
}

// errWrongCode is a kind-code approval whose typed code is not the request's.
var errWrongCode = errors.New("that is not the code the app shows")

// hexSecret is 32 random bytes, hex.
func hexSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("browser sign-in: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// newBrowserSignInCode draws a code of browserSignInCodeLen characters of
// browserSignInCodeAlphabet, each uniformly.
func newBrowserSignInCode() string {
	const n = len(browserSignInCodeAlphabet)
	// limit is the largest multiple of n a byte holds; a byte at or past it
	// is drawn again, so every character is equally likely.
	const limit = 256 - 256%n
	out := make([]byte, 0, browserSignInCodeLen)
	var buf [16]byte
	for len(out) < browserSignInCodeLen {
		if _, err := rand.Read(buf[:]); err != nil {
			panic("browser sign-in: " + err.Error())
		}
		for _, c := range buf {
			if int(c) < limit && len(out) < browserSignInCodeLen {
				out = append(out, browserSignInCodeAlphabet[int(c)%n])
			}
		}
	}
	return string(out)
}

// codeKey is the hash a typed or drawn code is compared by: its letters
// upper-cased, every dash and space removed.
func codeKey(code string) string {
	code = strings.Map(func(r rune) rune {
		switch {
		case r == '-' || r == ' ':
			return -1
		case 'a' <= r && r <= 'z':
			return r - 'a' + 'A'
		}
		return r
	}, code)
	return metadb.TokenHash("browser-sign-in-code\n" + code)
}

// sameHash reports in constant time whether two hashes are one.
func sameHash(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// create starts request req, whose address, provider, label, platform,
// kind and port the caller filled, for browserSignInFor. It answers the
// request's id, its poll secret, the code a kind-code request shows ("" for
// the other kinds) and when it runs out. Past the address caps
// (addressCapped) it answers ok false and when the oldest of the caller's
// runs out; past webSignInMax live requests, errWebSignInsFull.
func (b *browserSignIns) create(req browserSignIn, now time.Time) (id, pollSecret, code string, until time.Time, ok bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweep(now)
	live := func(yield func(signInAddr, time.Time) bool) {
		for _, s := range b.m {
			if s.refused != "" {
				continue
			}
			if !yield(signInAddr{s.addrKey, s.netKey, s.wideKey}, s.until) {
				return
			}
		}
	}
	if free, capped := addressCapped(signInAddr{req.addrKey, req.netKey, req.wideKey}, live, webSignInCaps); capped {
		return "", "", "", free, false, nil
	}
	if len(b.m) >= webSignInMax {
		return "", "", "", time.Time{}, false, errWebSignInsFull
	}
	if b.m == nil {
		b.m = map[string]*browserSignIn{}
	}
	id, pollSecret = webSecret(), hexSecret()
	until = now.Add(browserSignInFor)
	s := req
	s.pollHash, s.codeHash, s.codeTries, s.proofHash = metadb.TokenHash(pollSecret), "", 0, ""
	s.approved, s.user, s.subject, s.factorUser, s.refused, s.until = false, "", "", "", "", until
	if s.kind == returnCode {
		code = newBrowserSignInCode()
		s.codeHash = codeKey(code)
	}
	b.m[id] = &s
	return id, pollSecret, code, until, true, nil
}

// waiting answers request id while it is live, not yet approved, and for
// the company login provider: what the confirm page shows. Its secrets'
// hashes are left out of the copy.
func (b *browserSignIns) waiting(id, provider string, now time.Time) (browserSignIn, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.waitingLocked(id, provider, now)
	if s == nil {
		return browserSignIn{}, false
	}
	return s.redacted(), true
}

// waitingLocked answers request id while it is live, not yet approved or
// refused, and for the company login provider, nil otherwise. b.mu is held.
func (b *browserSignIns) waitingLocked(id, provider string, now time.Time) *browserSignIn {
	b.sweep(now)
	s, ok := b.m[id]
	if !ok || s.approved || s.refused != "" || s.provider != provider {
		return nil
	}
	return s
}

// redacted is a copy of s without its secrets' hashes.
func (s browserSignIn) redacted() browserSignIn {
	s.pollHash, s.codeHash, s.proofHash = "", "", ""
	return s
}

// approve is the person's yes to request id, waiting for the login
// provider, as account user, the person subject at the login. A loopback
// or app request mints its proof and answers the address the browser is
// sent to (browserReturnTo); a code request answers "" once typedCode is
// its code. ok is false when there is no such waiting request. A wrong code
// answers errWrongCode: ok stays true while the request is kept, and the
// browserSignInCodeTries-th burns it, answering ok false. An approved
// request lives at least browserSignInCollectFor longer, so the app can
// collect it.
func (b *browserSignIns) approve(id, provider, user, subject, typedCode string, now time.Time) (returnTo string, ok bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.waitingLocked(id, provider, now)
	if s == nil {
		return "", false, nil
	}
	if s.kind == returnCode {
		if !sameHash(codeKey(typedCode), s.codeHash) {
			s.codeTries++
			if s.codeTries >= browserSignInCodeTries {
				delete(b.m, id)
				return "", false, errWrongCode
			}
			return "", true, errWrongCode
		}
	} else {
		proof := hexSecret()
		s.proofHash = metadb.TokenHash(proof)
		returnTo = browserReturnTo(s.kind, s.port, id, proof)
	}
	s.approved, s.user, s.subject = true, user, subject
	if collect := now.Add(browserSignInCollectFor); collect.After(s.until) {
		s.until = collect
	}
	return returnTo, true, nil
}

// passSecondFactor records that the account user passed its second factor
// in the browser flow that signs request id, waiting for the login provider,
// in, and reports whether there was such a request. The poll mints for an
// account with a confirmed second factor only when the request's approval
// is for the account recorded here (factorPassed).
func (b *browserSignIns) passSecondFactor(id, provider, user string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.waitingLocked(id, provider, now)
	if s == nil {
		return false
	}
	s.factorUser = user
	return true
}

// refuse ends request id, waiting for the login provider, with the
// no-access reason the browser flow refused the person with, and reports
// whether there was such a request. Only the flow that holds the request's
// start refuses it, as only it can approve it. The request no longer counts
// under the address caps and is no longer waiting: the app's next poll
// answers the refusal (pollRefused) and spends it.
func (b *browserSignIns) refuse(id, provider, reason string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.waitingLocked(id, provider, now)
	if s == nil || reason == "" {
		return false
	}
	s.refused = reason
	return true
}

// factorPassed reports whether the account a request was approved for
// passed its second factor in the browser flow that approved it.
func (s browserSignIn) factorPassed() bool { return s.factorUser != "" && s.factorUser == s.user }

// browserReturnTo is where the browser is sent after a yes to request id of
// kind (loopback on port, or app), carrying proof: one of the two fixed
// templates, nothing else.
func browserReturnTo(kind string, port int, id, proof string) string {
	q := "id=" + url.QueryEscape(id) + "&proof=" + url.QueryEscape(proof)
	if kind == returnApp {
		return "hyperdrop://signed-in?" + q
	}
	return "http://127.0.0.1:" + strconv.Itoa(port) + "/hyperdrop/signed-in?" + q
}

// deny is the person's no to request id for the company login provider:
// it is burned, approved or not. It reports whether there was such a
// request; one of another login is left as it is.
func (b *browserSignIns) deny(id, provider string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweep(now)
	if s, ok := b.m[id]; !ok || s.provider != provider {
		return false
	}
	delete(b.m, id)
	return true
}

// cancel drops request id for the app holding its poll secret, freeing its
// place under the caps, and reports whether it did. A wrong poll secret
// changes nothing.
func (b *browserSignIns) cancel(id, pollSecret string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweep(b.now())
	s, ok := b.m[id]
	if !ok || !sameHash(s.pollHash, metadb.TokenHash(pollSecret)) {
		return false
	}
	delete(b.m, id)
	return true
}

// pollState is what a poll finds.
type pollState int

const (
	// pollWaiting: not approved yet, or approved and polled without the
	// proof.
	pollWaiting pollState = iota
	// pollApproved: approved and proved; the poll spent the request.
	pollApproved
	// pollGone: unknown, lapsed, denied, burned, spent, or a wrong poll
	// secret.
	pollGone
	// pollRefused: ended in the browser with a no-access reason (refuse);
	// the poll spent it.
	pollRefused
)

// poll reads request id with its poll secret and, for a loopback or app
// request, the proof its approval sent the browser to the device with. A
// wrong poll secret is answered as an unknown request and changes nothing.
// A request the browser refused is answered with its reason and spent,
// whatever proof is sent. A proof that is not the approval's burns the
// request (a proof sent before
// any approval is never right); an approved request polled without one
// stays waiting. A code request needs no proof and ignores one. The poll
// that finds the request approved and proved spends it when its login is
// checked, the login checked (checkedLogin) found before the poll; an
// approved request of another login stays waiting, for the next poll to
// check its login first. A request waiting or spent is answered with what
// it carries, its secrets' hashes left out.
func (b *browserSignIns) poll(id, pollSecret, proof, checked string, now time.Time) (browserSignIn, pollState) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweep(now)
	s, ok := b.m[id]
	if !ok || !sameHash(s.pollHash, metadb.TokenHash(pollSecret)) {
		return browserSignIn{}, pollGone
	}
	if s.refused != "" {
		delete(b.m, id)
		return browserSignIn{refused: s.refused}, pollRefused
	}
	if s.kind != returnCode && proof != "" {
		if !s.approved || !sameHash(s.proofHash, metadb.TokenHash(proof)) {
			delete(b.m, id)
			return browserSignIn{}, pollGone
		}
	}
	c := s.redacted()
	if !s.approved || (s.kind != returnCode && proof == "") || s.provider != checked {
		return c, pollWaiting
	}
	delete(b.m, id)
	c.spent = s
	return c, pollApproved
}

// putBack gives a request its place back after a poll spent it and the mint
// was refused for a reason the person can lift (the account's device limit):
// the same poll then answers again until the request runs out.
func (b *browserSignIns) putBack(id string, s browserSignIn) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s.spent == nil {
		return
	}
	if _, taken := b.m[id]; !taken {
		b.m[id] = s.spent
	}
}

// checkedLogin answers the login of request id when its poll secret is
// right and it is approved, and changes nothing: the poll reads whether
// that login still signs people in before a poll may spend the request.
func (b *browserSignIns) checkedLogin(id, pollSecret string, now time.Time) (provider string, approved bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweep(now)
	s, ok := b.m[id]
	if !ok || !sameHash(s.pollHash, metadb.TokenHash(pollSecret)) || !s.approved || s.refused != "" {
		return "", false
	}
	return s.provider, true
}

// writeBrowserSignInExpired answers an app's request that is unknown, ran
// out, was denied, cancelled, burned or spent, or whose company login can no
// longer sign anyone in: one answer for all, and the cue for the app to say
// the sign-in ended.
func writeBrowserSignInExpired(w http.ResponseWriter) {
	writeRefusal(w, errBrowserSignInExpired)
}

var (
	errBrowserSignInExpired = refuse(http.StatusGone, "browser-sign-in-expired",
		"This sign-in ran out of time, or was cancelled in the browser. Start it again.")
	errCodeSignInOff = refuse(http.StatusForbidden, "code-sign-in-off",
		"This server doesn't allow signing in by typed code. Ask your admin to turn it on in Teams, or sign in on a machine with a browser.")
)

// codeSignInOn reports whether the administrator allows sign-in by typed
// code. A setting that cannot be read reads as off, and is logged as
// readSwitch logs it.
func (h *handler) codeSignInOn() bool {
	on, err := h.db.CodeSignInOn()
	if noteSwitchRead(err, &h.codeSignInUnread, "browser sign-in", "the typed-code switch",
		"sign-in by typed code reads as off") != nil {
		return false
	}
	return on
}

// browserSignInRequestRefused answers an app's request its conditions
// refuse, in this order, and reports whether it did: no client header
// (400 client-required), a browser's request (403 client-required), the
// version window, the sign-in lockout. Otherwise it answers the client the
// header names and the admitted attempt, which the caller settles.
func (h *handler) browserSignInRequestRefused(w http.ResponseWriter, r *http.Request, now time.Time) (*pwAttempt, metadb.ClientInfo, bool) {
	w.Header().Set("Cache-Control", "no-store")
	client, ok := requireClientHeader(w, r)
	if !ok {
		return nil, client, true
	}
	if len(r.Header.Values("Origin")) > 0 || len(r.Header.Values("Sec-Fetch-Site")) > 0 || client.Platform == "web" {
		writeErrorCode(w, http.StatusForbidden, "client-required", "this sign-in is for the HyperDrop apps, never a web page")
		return nil, client, true
	}
	if h.refuseClientOutsideWindow(w, r, client.Version) {
		return nil, client, true
	}
	att, ok := h.admitLogin(w, r, now)
	return att, client, !ok
}

// browserReturn is the return a create names.
type browserReturn struct {
	Kind string `json:"kind"`
	Port *int   `json:"port"`
}

// returnRefusal is the 400 bad-request for a return that is missing, of an
// unknown kind, a loopback without a port from 1024 to 65535, a port on
// another kind, or an app return from a system other than a phone; nil for
// a good one.
func returnRefusal(ret *browserReturn, platform string) error {
	bad := func(msg string) error { return refuse(http.StatusBadRequest, "bad-request", msg) }
	if ret == nil {
		return bad(`return: expected {"kind": "loopback", "port": 1024 to 65535}, {"kind": "app"} or {"kind": "code"}`)
	}
	switch ret.Kind {
	case returnLoopback:
		if ret.Port == nil || *ret.Port < 1024 || *ret.Port > 65535 {
			return bad("return.port: a loopback return names the port it listens on, 1024 to 65535")
		}
		return nil
	case returnApp, returnCode:
		if ret.Port != nil {
			return bad("return.port: only a loopback return names a port")
		}
		if ret.Kind == returnApp && platform != "ios" && platform != "android" {
			return bad("return.kind: an app return is for the phone apps")
		}
		return nil
	}
	return bad(`return.kind: expected "loopback", "app" or "code"`)
}

// browserSignInOut answers a created request: its id and poll secret, the
// address the app opens in the browser, when it runs out, and a kind-code
// request's code.
type browserSignInOut struct {
	ID         string    `json:"id"`
	PollSecret string    `json:"pollSecret"`
	URL        string    `json:"url"`
	ExpiresAt  time.Time `json:"expiresAt"`
	Code       string    `json:"code,omitempty"`
}

// createBrowserSignIn is POST /api/auth/browser-sign-in, an app asking for
// a request through the company login provider, naming itself (label) and
// its return. After the request's conditions
// (browserSignInRequestRefused), in this order: a body that does not
// decode strictly (400), a bad return (400 bad-request), a login that
// cannot sign anyone in now (409 provider-not-ready), a code return while
// the administrator's switch is off (403 code-sign-in-off), and the caps
// (refuseSignInCreate).
func (h *handler) createBrowserSignIn(w http.ResponseWriter, r *http.Request) {
	now := h.browserSignIns.now()
	att, client, refused := h.browserSignInRequestRefused(w, r, now)
	if refused {
		return
	}
	defer att.abandon()
	var req struct {
		Provider string         `json:"provider"`
		Label    string         `json:"label"`
		Return   *browserReturn `json:"return"`
	}
	if !decodeJSONBody(w, r, 4<<10, &req) {
		return
	}
	if err := returnRefusal(req.Return, client.Platform); err != nil {
		writeRefusal(w, err)
		return
	}
	ready, login, err := h.providerReady(req.Provider)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if !ready {
		writeRefusal(w, providerNotReady(login.Label))
		return
	}
	if req.Return.Kind == returnCode && !h.codeSignInOn() {
		writeRefusal(w, errCodeSignInOff)
		return
	}
	origin, err := h.loginOrigin()
	if err != nil {
		writeRefusal(w, providerNotReady(""))
		return
	}
	ip := clientIP(r)
	s := browserSignIn{addrKey: addrKey(ip), netKey: webSignInNetKey(ip, 48), wideKey: webSignInNetKey(ip, 32),
		addr: ip, addrMark: h.linkAddrMark(r), provider: req.Provider, label: sanitizeSignInLabel(req.Label),
		platform: client.Platform, kind: req.Return.Kind}
	if req.Return.Port != nil {
		s.port = *req.Return.Port
	}
	id, pollSecret, code, until, ok, err := h.browserSignIns.create(s, now)
	if refuseSignInCreate(w, ok, err, until, now) {
		return
	}
	start := origin + "/login/" + url.PathEscape(req.Provider) + "/start?device=" + url.QueryEscape(id)
	writeJSON(w, http.StatusCreated, browserSignInOut{ID: id, PollSecret: pollSecret, URL: start, ExpiresAt: until, Code: code})
}

// providerReady reports whether the company login id takes a sign-in now
// (readyProviders' test of one login), and answers the login as stored, a
// zero one for an unknown id: its label names it when it is not ready.
func (h *handler) providerReady(id string) (ready bool, p metadb.LoginProvider, err error) {
	p, err = h.db.LoginProvider(id)
	if errors.Is(err, metadb.ErrNoSuchProvider) {
		return false, metadb.LoginProvider{}, nil
	}
	if err != nil {
		return false, metadb.LoginProvider{}, err
	}
	if h.loginReady(p) {
		if _, err := h.redirectURL(p.ID); err == nil {
			return true, p, nil
		}
	}
	return false, p, nil
}

// cancelBrowserSignIn is POST /api/auth/browser-sign-in/cancel, the app
// giving up its request: 204 whether or not the id and poll secret named
// one, and a wrong poll secret changes nothing.
func (h *handler) cancelBrowserSignIn(w http.ResponseWriter, r *http.Request) {
	att, _, refused := h.browserSignInRequestRefused(w, r, h.browserSignIns.now())
	if refused {
		return
	}
	defer att.abandon()
	var req struct {
		ID         string `json:"id"`
		PollSecret string `json:"pollSecret"`
	}
	if !decodeJSONBody(w, r, 4<<10, &req) {
		return
	}
	h.browserSignIns.cancel(req.ID, req.PollSecret)
	w.WriteHeader(http.StatusNoContent)
}

// pollBrowserSignIn is POST /api/auth/browser-sign-in/poll, the app waiting
// for its request: 202 {"state":"waiting"} until it is approved and proved,
// then 200 {"token","user"} as a login answers them. A request the browser
// flow ended with a refusal (refuse) answers that refusal once, 403
// no-access with its reason, as the browser was answered, and is spent. A
// kind-code request while the administrator's typed-code switch is off is
// burned (410 browser-sign-in-expired). A poll of an approved request
// first reads whether its login still takes a sign-in (providerReady, which
// also sees a new redirect address the store cannot): a read that fails
// answers its error and keeps the request for the next poll. The poll that
// finds it approved then spends it before the mint; a login that no longer
// takes a sign-in is 410 browser-sign-in-expired, and the mint asks the store
// again of the login, the person's binding, the account, its second factor
// and its device limit (metadb.MintProviderSignInAs): an account with a
// confirmed second factor is minted for only when the browser flow passed
// it (factorPassed), and otherwise refused as the web lane refuses a
// missing code (401 totp-required). A device signed in by a typed code
// names its approver on its token (typedCodeApprover, listed as approvedBy)
// and is announced to the account's other devices (announceDeviceSignedIn):
// the person said yes in one place for a device elsewhere. A loopback or
// app return comes back to the device the browser said yes on, names no
// approver and announces nothing.
func (h *handler) pollBrowserSignIn(w http.ResponseWriter, r *http.Request) {
	now := h.browserSignIns.now()
	att, _, refused := h.browserSignInRequestRefused(w, r, now)
	if refused {
		return
	}
	defer att.abandon()
	var req struct {
		ID         string `json:"id"`
		PollSecret string `json:"pollSecret"`
		Proof      string `json:"proof"`
	}
	if !decodeJSONBody(w, r, 4<<10, &req) {
		return
	}
	checked, ready := "", false
	var login metadb.LoginProvider
	if provider, approved := h.browserSignIns.checkedLogin(req.ID, req.PollSecret, now); approved {
		var err error
		if ready, login, err = h.providerReady(provider); err != nil {
			writeRefusal(w, err)
			return
		}
		checked = provider
	}
	s, state := h.browserSignIns.poll(req.ID, req.PollSecret, req.Proof, checked, now)
	if state == pollGone {
		writeBrowserSignInExpired(w)
		return
	}
	if state == pollRefused {
		writeRefusal(w, noAccess(s.refused))
		return
	}
	if s.kind == returnCode && !h.codeSignInOn() {
		h.browserSignIns.deny(req.ID, s.provider, now)
		writeBrowserSignInExpired(w)
		return
	}
	if state == pollWaiting {
		writeJSON(w, http.StatusAccepted, map[string]any{"state": "waiting"})
		return
	}
	if !ready {
		writeBrowserSignInExpired(w)
		return
	}
	in := metadb.ProviderSignIn{Username: s.user, ProviderID: s.provider, Subject: s.subject, Label: s.label,
		Platform: s.platform, FactorPassed: s.factorPassed(), Limited: h.limited(login)}
	if s.kind == returnCode {
		in.ApprovedBy = typedCodeApprover
	}
	u, raw, err := h.db.MintProviderSignInAs(in, time.Now())
	switch {
	case errors.Is(err, metadb.ErrNoSuchIdentity), errors.Is(err, metadb.ErrProviderNotReady):
		writeBrowserSignInExpired(w)
		return
	case errors.Is(err, metadb.ErrTooManyDevices):
		// Signing a device out lifts this: the approval is kept for it.
		h.browserSignIns.putBack(req.ID, s)
		writeErrorCode(w, http.StatusConflict, "too-many-devices",
			"this account is signed in on as many devices as it may be; sign one out, then try again")
		return
	case err != nil:
		// metadb.ErrTOTPRequired passes through as the web lane answers it.
		writeRefusal(w, mintRefusal(err))
		h.auditLoginRefused(r, s.user, mintRefusal(err))
		return
	}
	method := metadb.SignInMethodProvider
	if s.kind == returnCode {
		method = signInByCode
	}
	h.auditSignIn(r, u.Username, method, s.label)
	if s.kind == returnCode {
		tok := tokenNamed(u, metadb.TokenHash(raw))
		h.announceDeviceSignedIn(u, tok.ID, signinannounce.SignIn{Label: s.label, Platform: tok.ClientPlatform,
			ApprovedBy: tok.ApprovedByLabel, At: tok.CreatedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": raw, "user": h.toUserOut(u)})
}
