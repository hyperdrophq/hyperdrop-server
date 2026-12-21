package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"hyperdrop/server/internal/metadb"
)

// Opening the web client from an app (a hand-off): a signed-in app asks
// POST /api/web/handoff for a one-time code bound to its account, to its own
// device token and to the /app path to open, and opens the system browser at
// <app origin>/app/handoff#<code>. The code rides the URL's fragment, so it
// never reaches a server log or a Referer. The page names the account
// (POST /api/web/session/handoff without confirm) and, on the person's
// click, redeems the code (with confirm) for a public web session the
// device token opened (metadb.MintWebHandoffSession): it ends with that
// token, is never elevated, and raises no sign-in alarm.

const (
	// handoffFor is how long a hand-off code lives unspent.
	handoffFor = 60 * time.Second
	// handoffsPerUser and handoffsTotal bound the live codes of one account
	// and of the whole server; a mint refuses past either.
	handoffsPerUser = 8
	handoffsTotal   = 1024
	// handoffPathMax bounds the path a code carries.
	handoffPathMax = 1024
)

// errTooManyHandoffs is a mint's refusal past handoffsPerUser or
// handoffsTotal.
var errTooManyHandoffs = errors.New("too many web hand-offs outstanding")

// handoffBook keeps the hand-off codes, in memory only, keyed by the
// SHA-256 of the code so the book never holds a redeemable value. A restart
// forgets every code.
type handoffBook struct {
	mu      sync.Mutex
	m       map[[32]byte]handoff
	perUser map[string]int
}

// handoff is one live code: the account, the device token that asked for
// it, the /app path to open and when it runs out.
type handoff struct {
	user, tokenID, path string
	until               time.Time
}

// mint stores a fresh code at now for user, asked for by the device token
// tokenID, opening p, answering errTooManyHandoffs past either cap.
func (b *handoffBook) mint(user, tokenID, p string, now time.Time) (string, time.Time, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		panic("web hand-off: " + err.Error())
	}
	code := base64.RawURLEncoding.EncodeToString(raw)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m, b.perUser = map[[32]byte]handoff{}, map[string]int{}
	}
	b.sweep(now)
	if len(b.m) >= handoffsTotal || b.perUser[user] >= handoffsPerUser {
		return "", time.Time{}, errTooManyHandoffs
	}
	until := now.Add(handoffFor)
	b.m[sha256.Sum256([]byte(code))] = handoff{user, tokenID, p, until}
	b.perUser[user]++
	return code, until, nil
}

// look answers the live code's hand-off without spending it.
func (b *handoffBook) look(code string, now time.Time) (handoff, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	o, ok := b.m[sha256.Sum256([]byte(code))]
	return o, ok && now.Before(o.until)
}

// spend consumes code and answers its hand-off when it is live. A code is
// gone after any spend.
func (b *handoffBook) spend(code string, now time.Time) (handoff, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := sha256.Sum256([]byte(code))
	o, ok := b.m[key]
	if !ok {
		return handoff{}, false
	}
	b.drop(key, o)
	return o, now.Before(o.until)
}

// sweep drops every code that has run out; b.mu is held.
func (b *handoffBook) sweep(now time.Time) {
	for k, o := range b.m {
		if !now.Before(o.until) {
			b.drop(k, o)
		}
	}
}

// drop forgets the code keyed k; b.mu is held.
func (b *handoffBook) drop(k [32]byte, o handoff) {
	delete(b.m, k)
	if b.perUser[o.user]--; b.perUser[o.user] <= 0 {
		delete(b.perUser, o.user)
	}
}

// clear forgets every code, as the web switch turned off does.
func (b *handoffBook) clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.m, b.perUser = nil, nil
}

// handoffPath is p as the path a hand-off opens, "/app/" for "", and false
// when p is anything but a path inside /app on this server: no scheme, host
// or fragment, no backslash, control character or encoded slash, no dot
// segment and no empty one.
func handoffPath(p string) (string, bool) {
	if p == "" {
		return "/app/", true
	}
	if len(p) > handoffPathMax || strings.ContainsAny(p, "#\\") {
		return "", false
	}
	for _, c := range p {
		if c < 0x20 || c == 0x7f {
			return "", false
		}
	}
	u, err := url.Parse(p)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" {
		return "", false
	}
	if raw := strings.ToLower(u.EscapedPath()); strings.Contains(raw, "%2f") || strings.Contains(raw, "%5c") {
		return "", false
	}
	if u.Path != "/app" && !strings.HasPrefix(u.Path, "/app/") {
		return "", false
	}
	clean := path.Clean(u.Path)
	if clean != u.Path && clean+"/" != u.Path {
		return "", false
	}
	return p, true
}

// mintWebHandoff is POST /api/web/handoff {"path"}: a signed-in app's device
// token asking for a code that opens path (default /app/) in a browser
// signed in to the same account. Only a device token may ask (403
// device-only for a web session or an AI app's connection), path must be
// inside /app (400 invalid), and an account holds at most handoffsPerUser
// live codes (429 too-many-handoffs, Retry-After 5). → 200 {"code",
// "expiresAt"}; the app composes <its server's address>/app/handoff#<code>.
// The code is good once, for handoffFor.
func (h *handler) mintWebHandoff(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	tok := h.callerToken(r)
	if tok.ID == "" {
		writeNoCallerToken(w)
		return
	}
	if tok.Kind != "" {
		writeErrorCode(w, http.StatusForbidden, "device-only", "a web hand-off is asked for by a signed-in HyperDrop app")
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if !decodeOptionalJSONBody(w, r, 4<<10, &req) {
		return
	}
	p, ok := handoffPath(req.Path)
	if !ok {
		writeErrorCode(w, http.StatusBadRequest, "invalid", "path must be a page of the web client, starting /app")
		return
	}
	code, until, err := h.handoffs.mint(reqUser(r).Username, tok.ID, p, time.Now())
	if err != nil {
		writeRetry(w, http.StatusTooManyRequests, "too-many-handoffs", err.Error(), 5)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": code, "expiresAt": until})
}

// redeemWebHandoff is POST /api/web/session/handoff {"code","confirm"}, from
// the web client's hand-off page, under the web sign-in's conditions (403
// web-session-refused otherwise). Without confirm it answers whose code it
// is, {"user": {"username","displayName"}}, spending nothing, so the page
// can ask "Continue as <name>" before it signs the browser in: a code a
// stranger sent would otherwise sign the browser in to the stranger's
// account. With confirm it spends the code and mints the public web session
// the code's device token opened (metadb.MintWebHandoffSession), answered as
// a web sign-in is plus "path", the page to open. An unknown, spent or
// expired code, or one whose device token is gone, is 401
// handoff-invalid; an account bound to a company login gets a session only
// while the login's directory calls the person a member (boundMemberNow).
func (h *handler) redeemWebHandoff(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	att, refused := h.webSignInRequestRefused(w, r, now)
	if refused {
		return
	}
	defer att.abandon()
	var req struct {
		Code    string `json:"code"`
		Confirm bool   `json:"confirm"`
	}
	if !decodeJSONBody(w, r, 4<<10, &req) {
		return
	}
	if !req.Confirm {
		o, ok := h.handoffs.look(req.Code, now)
		if !ok {
			writeHandoffInvalid(w)
			return
		}
		u, err := h.db.User(o.user)
		if err != nil {
			writeHandoffInvalid(w)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"user": map[string]string{"username": u.Username, "displayName": u.DisplayName}})
		return
	}
	o, ok := h.handoffs.spend(req.Code, now)
	if !ok {
		writeHandoffInvalid(w)
		return
	}
	if err := h.boundMemberNow(r.Context(), o.user); err != nil {
		writeRefusal(w, err)
		return
	}
	u, raw, err := h.db.MintWebHandoffSession(o.user, o.tokenID, webSignInLabelPrefix+uaSummary(r.UserAgent()), now)
	switch {
	case errors.Is(err, metadb.ErrNoSuchToken):
		writeHandoffInvalid(w)
		return
	case err != nil:
		writeRefusal(w, err)
		return
	}
	tok := tokenNamed(u, metadb.WebSessionHash(raw))
	h.auditSignIn(r, u.Username, metadb.SignInMethodHandoff, tok.Label)
	setSessionCookie(w, raw, tok, now)
	writeJSON(w, http.StatusOK, map[string]any{"user": h.toUserOut(u), "session": sessionOut(tok), "path": o.path})
}

// writeHandoffInvalid is the one refusal of a hand-off code that opens
// nothing: unknown, spent, expired, or its device signed out since.
func writeHandoffInvalid(w http.ResponseWriter) {
	writeErrorCode(w, http.StatusUnauthorized, "handoff-invalid",
		"this link to HyperDrop has expired: open it again from the app")
}
