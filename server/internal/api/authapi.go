package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// userOut is the sanitized user view for API responses: the password hash
// and token hashes never leave the server.
type userOut struct {
	Username         string     `json:"username"`
	Role             string     `json:"role"`
	CreatedAt        time.Time  `json:"createdAt"`
	Disabled         bool       `json:"disabled,omitempty"`
	AccountExpiresAt *time.Time `json:"accountExpiresAt,omitempty"`
	QuotaBytes       int64      `json:"quotaBytes,omitempty"`
	NoEmbed          bool       `json:"noEmbed,omitempty"`
	// SourceRoots is this account's allowlist of server folders it may
	// create linked shares from; absent means the account carries none.
	SourceRoots []string `json:"sourceRoots,omitempty"`
	// TwoFactorEnabled reports a CONFIRMED second factor; an enrollment the
	// user never finished reads as off, like everywhere else.
	TwoFactorEnabled bool `json:"twoFactorEnabled,omitempty"`
	// TwoFactorRequired reports that the caller owes a second factor and
	// reaches only the setup routes (twoFactorRestricted). Only GET /api/me
	// sets it, the caller's own account.
	TwoFactorRequired bool  `json:"twoFactorRequired,omitempty"`
	UsedBytes         int64 `json:"usedBytes"`
	ShareCount        int   `json:"shareCount"`
	// LatestClient is the newest app version any of this account's tokens
	// reported itself as; nil when none has reported one yet.
	LatestClient *clientOut `json:"latestClient,omitempty"`
	// SignInOff reports that an administrator turned the account's sign-in
	// off: it holds no device or session and cannot sign in, and its links
	// keep serving.
	SignInOff bool `json:"signInOff,omitempty"`
	// Passwordless reports that the account holds the password marker: it
	// has no password of its own (it signs in with a company login alone,
	// or its sign-in is off).
	Passwordless bool `json:"passwordless,omitempty"`
	// Identities are the company logins the account signs in with, earliest
	// bound first. The admin account routes fill it, and GET /api/me fills
	// the caller's own.
	Identities []identityOut `json:"identities,omitempty"`
	// Groups are the ids of the groups the account belongs to. Only the
	// admin account routes fill it.
	Groups []string `json:"groups,omitempty"`
	// DisplayName is the account's real name: the company login's when the
	// account's earliest identity carries one, else the one an administrator
	// set. DisplayNameFixed says a company login supplies it, so an
	// administrator cannot change it; an identity with no name fixes nothing.
	DisplayName      string `json:"displayName,omitempty"`
	DisplayNameFixed bool   `json:"displayNameFixed,omitempty"`
	// SharedWithMe is how many shares others have shared with the account
	// that its Shared with me lists, counted no further than
	// metadb.SharedCountCap: SharedWithMeCapped says the list holds more than
	// SharedWithMe. PeopleSharing says the account sees someone to share
	// with. Only GET /api/me sets them, each absent when zero or false.
	SharedWithMe       int  `json:"sharedWithMe,omitempty"`
	SharedWithMeCapped bool `json:"sharedWithMeCapped,omitempty"`
	PeopleSharing      bool `json:"peopleSharing,omitempty"`
	// SharingPaused reports that sharing with people is paused on this
	// server (sharingpause.go). Only GET /api/me sets it, absent while it
	// is not.
	SharingPaused bool `json:"sharingPaused,omitempty"`
}

// identityOut is a company login an account signs in with, as the admin
// screens read it: the login's id and kind, the kind's name ("Slack"), the
// login's own label (the workspace), the name the provider gives the
// person, and the provider's last answer about their membership with its
// time (absent until the first check).
type identityOut struct {
	Provider    string     `json:"provider"`
	Kind        string     `json:"kind"`
	Name        string     `json:"name"`
	Label       string     `json:"label"`
	DisplayName string     `json:"displayName,omitempty"`
	LastCheck   string     `json:"lastCheck,omitempty"`
	LastCheckAt *time.Time `json:"lastCheckAt,omitempty"`
}

// identitiesOut is ids as the admin screens read them; nil for none.
func identitiesOut(ids []metadb.AccountIdentity) []identityOut {
	var out []identityOut
	for _, id := range ids {
		out = append(out, identityOut{Provider: id.ProviderID, Kind: id.Kind, Name: kindName(metadb.LoginProvider{Kind: id.Kind, Label: id.Label}),
			Label: id.Label, DisplayName: id.DisplayName, LastCheck: id.LastCheck, LastCheckAt: id.LastCheckAt})
	}
	return out
}

// clientOut is the newest client an account was seen from.
type clientOut struct {
	Version    string    `json:"version"`
	Platform   string    `json:"platform,omitempty"`
	LastUsedAt time.Time `json:"lastUsedAt,omitzero"`
}

// toUserOut is u as an answer shows it, its name read for this one account.
// A read that fails leaves the admin-set name, like the counters below.
func (h *handler) toUserOut(u metadb.User) userOut {
	bound, _ := h.db.IdentityNames([]string{u.Username})
	return h.userOutNamed(u, bound)
}

// userOutNamed is toUserOut with the accounts' identity names already read
// (metadb.IdentityNames): a list reads them once for its whole page. An
// account's name is fixed when its entry in bound is non-empty.
func (h *handler) userOutNamed(u metadb.User, bound map[string]string) userOut {
	// The counters are decoration on an account row: a read that fails
	// reports zeroes rather than failing the account response.
	usage, _ := h.db.Usage(u.Username)
	out := userOut{
		Username: u.Username, Role: u.Role, CreatedAt: u.CreatedAt,
		Disabled: u.Disabled, AccountExpiresAt: u.AccountExpiresAt,
		QuotaBytes: u.QuotaBytes, NoEmbed: u.NoEmbed,
		SourceRoots:      u.SourceRoots,
		TwoFactorEnabled: u.TwoFactorEnabled(),
		UsedBytes:        usage.Bytes + h.fs.SidecarBytes(u.Username), ShareCount: usage.Shares,
		SignInOff: u.SignInOffAt != nil, Passwordless: u.SlackOnly(),
		DisplayName: u.DisplayName,
	}
	if name := bound[u.Username]; name != "" {
		out.DisplayName, out.DisplayNameFixed = name, true
	}
	if tok, ok := u.LatestClient(); ok {
		out.LatestClient = &clientOut{Version: tok.ClientVersion, Platform: tok.ClientPlatform, LastUsedAt: tok.LastUsedAt}
	}
	return out
}

// login exchanges username+password for a long-lived device token, the only
// time the raw token exists in a response. Three keys hold it back: the
// caller's address (10 wrong guesses / 1 h → 12 h block); the account
// name's stranger lane, which the web sign-in reads too (signInLaneKey: 10
// free wrong guesses from every address together, then one per 30 s, never
// a block); and the account's codes, counted once the password was right
// (totpLoginKey).
func (h *handler) login(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	att, ok := h.admitLogin(w, r, now)
	if !ok {
		return
	}
	defer att.abandon()
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		// Label names the device in the token list (optional).
		Label string `json:"label"`
		// TOTP is the second factor for an account that has one: a 6-digit
		// authenticator code, or one of the recovery codes.
		TOTP string `json:"totp"`
	}
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	u, token, ok := h.signIn(w, r, att, req.Username, req.Password, signInLaneKey(req.Username), writeLoginLockedOut, func(u metadb.User) (string, error) {
		return h.db.MintTokenIfPasswordIs(u.Username, req.Label, u.PasswordHash, req.TOTP, now)
	})
	if !ok {
		return
	}
	h.auditCodeUsed(r, u.Username, u.TwoFactorEnabled(), req.TOTP)
	h.auditSignIn(r, u.Username, metadb.SignInMethodPassword, req.Label)
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "user": h.toUserOut(u)})
}

// signIn is every sign-in's check of a username and password, on the
// attempt att the caller admitted on the login lockout: the lane the guess
// is admitted on, the bcrypt cap, the password counted under the attempt's
// keys, the account's code key, and mint, the guarded mint that checks the
// second factor in its own critical section and answers the credential. A
// lane that spaces its guesses is answered as the account's wait
// (writeAccountLockedOut) before any password is compared; a guess that
// locks the caller out is answered by lockedOut. It answers the account and
// that credential, or writes the refusal itself and reports false. Every
// refusal of a guess is recorded as sign-in-refused (a missing code, which
// guesses nothing, is not), and a lockout's once per block
// (auditSignInLockedOut); a right password the account's state refuses is
// recorded as the company login records it (auditAccountRefused); the
// caller records the sign-in.
func (h *handler) signIn(w http.ResponseWriter, r *http.Request, att *pwAttempt, username, password, lane string,
	lockedOut func(http.ResponseWriter, time.Time, time.Time), mint func(u metadb.User) (string, error)) (metadb.User, string, bool) {
	if username == "" || password == "" {
		writeError(w, http.StatusBadRequest, "username and password are required")
		return metadb.User{}, "", false
	}
	if until, ok := att.extend(lane); !ok {
		writeAccountLockedOut(w, until, att.now)
		h.auditSignInLockedOut(r, username, "lane", until, att.now)
		return metadb.User{}, "", false
	}
	if until, over := h.signInMeter.over(username); over {
		// The meter counts correct passwords, so its wait names no failure.
		writeLockedOut(w, until, att.now, "too many sign-ins for this account, try again later")
		h.auditSignInLockedOut(r, username, "meter", until, att.now)
		return metadb.User{}, "", false
	}
	lockedOut = h.signInLockout(r, username, "account", lockedOut)
	u, err := h.authenticate(r.Context(), clientIP(r), username, password)
	switch {
	case errors.Is(err, metadb.ErrBadCredentials):
		if !lockedOutBy(w, att, loginTarget(username), lockedOut) {
			writeRefusal(w, err)
			h.auditPasswordRefused(r, username, "bad-credentials")
		}
		return metadb.User{}, "", false
	case err != nil:
		writeAuthenticateError(w, r, err)
		if h.auditOn() {
			h.auditAccountRefused(r, h.accountNamed(username), err)
		}
		return metadb.User{}, "", false
	}
	h.signInMeter.spend(u.Username)
	// The code is guessed only by someone holding the password, so it also
	// counts under the account, from every address: an account key that the
	// password alone cannot reach keeps a stranger from locking the owner out.
	if until, ok := att.extend(totpLoginKey(u.Username)); !ok {
		lockedOut(w, until, att.now)
		return metadb.User{}, "", false
	}
	// The guarded mint: a password change landing between the Authenticate
	// above and this mint must invalidate the sign-in, not hand out a
	// credential authorized by the replaced password. The second factor is
	// checked in that same critical section, so its spend cannot be raced.
	raw, err := mint(u)
	if err != nil {
		// A wrong code counts exactly like a wrong password. A MISSING code
		// is not counted: the caller has not guessed anything yet (this does
		// tell them the password was right, as every 2FA prompt anywhere
		// does).
		if errors.Is(err, metadb.ErrTOTPInvalid) && lockedOutBy(w, att, u.Username, lockedOut) {
			return metadb.User{}, "", false
		}
		writeRefusal(w, err)
		if errors.Is(err, metadb.ErrTOTPInvalid) {
			h.auditSignInRefused(r, u.Username, "totp-invalid", "")
		}
		h.auditAccountRefused(r, u.Username, err)
		return metadb.User{}, "", false
	}
	// Cleared only once the WHOLE sign-in succeeded. Clearing it on the
	// password alone would let a caller holding a correct password reset the
	// counter on every attempt and guess codes forever.
	att.succeeded(u.Username)
	return u, raw, true
}

// loginTarget is what a wrong sign-in is aimed at on the login lockout: the
// username when it is one an account can have, and unnamedTarget otherwise,
// so a malformed name counts under the address without the limiter keeping
// what the caller typed.
func loginTarget(username string) string {
	if metadb.ValidUsername(username) {
		return username
	}
	return unnamedTarget
}

// signInLaneKey is the stranger lane of the account name username, read by
// the app login and the web sign-in alike. It is a function of the typed
// name alone, lower-cased, with no lookup, so a name no account has gets a
// lane exactly as one an account has, and every name no account can have
// shares signin:?.
func signInLaneKey(username string) string {
	return signInLanePrefix + loginTarget(strings.ToLower(username))
}

// forgetSignInGuesses frees the stranger lane and the sign-in codes' key
// (totpLoginKey) of the account name after its password is set: the
// guesses counted there were aimed at, or made with, a password the account
// no longer has.
func (h *handler) forgetSignInGuesses(name string) {
	h.limits.login.forgetLane(signInLaneKey(name))
	h.limits.login.forgetKey(totpLoginKey(name))
}

// unnamedTarget is the target of a wrong sign-in at a name no account can
// have. No sign-in proves it, so its guesses expire with the window.
const unnamedTarget = "?"

// totpLoginKey is the login lockout's key for the codes guessed at an
// account's sign-in. Step-ups never read it, and login reads it only once
// the password was right.
func totpLoginKey(name string) string {
	return "totp:" + name
}

// admitLogin admits one guess from the caller's address on the login
// lockout, answering 429 itself when the address is refused. The attempt
// must be settled; a deferred abandon settles whatever path returns first.
func (h *handler) admitLogin(w http.ResponseWriter, r *http.Request, now time.Time) (*pwAttempt, bool) {
	att, until, ok := h.limits.login.admit(now, addrKeys(clientIP(r))...)
	if !ok {
		writeLoginLockedOut(w, until, now)
		h.auditSignInLockedOut(r, "", "account", until, now)
	}
	return att, ok
}

// secretGuessPrefix starts the key of an address's guesses at the secrets
// that sign a device in without a password: an invite, a device link's
// secret and its poll secret. They are counted apart from the address's
// sign-in failures with the same limit and block, so a guessed secret costs
// what a guessed password does, while a handful of malformed ones from an
// office's or a carrier's address locks that address out of invites and
// device links, never out of signing in with a password.
const secretGuessPrefix = "secret:"

// admitSecretGuess admits one guess at a sign-in secret from the caller's
// address, or answers the lockout and reports false.
func (h *handler) admitSecretGuess(w http.ResponseWriter, r *http.Request, now time.Time) (*pwAttempt, bool) {
	att, until, ok := h.limits.login.admit(now, secretGuessPrefix+addrKey(clientIP(r)))
	if !ok {
		writeLoginLockedOut(w, until, now)
	}
	return att, ok
}

// lockedOutBy settles att as a wrong guess at target and, when that locks
// the caller out, answers the lockout with write and reports true; otherwise
// the caller answers its own refusal.
func lockedOutBy(w http.ResponseWriter, att *pwAttempt, target string, write func(http.ResponseWriter, time.Time, time.Time)) bool {
	until, blocked := att.failed(target)
	if blocked {
		write(w, until, att.now)
	}
	return blocked
}

// writeLoginLockedOut answers a sign-in from an address, or a code for an
// account, that the login lockout refuses.
func writeLoginLockedOut(w http.ResponseWriter, until, now time.Time) {
	writeLockedOut(w, until, now, "too many failed logins from your address, try again later")
}

// writeAccountLockedOut answers a sign-in that one of the account's keys
// holds back: its lane, or the codes guessed with its right password.
func writeAccountLockedOut(w http.ResponseWriter, until, now time.Time) {
	writeLockedOut(w, until, now, "too many failed sign-ins for this account, try again later")
}

// writeLockedOut is the lockout's 429: coded locked-out, with Retry-After
// naming when the block ends.
func writeLockedOut(w http.ResponseWriter, until, now time.Time, msg string) {
	secs := int(until.Sub(now).Round(time.Second) / time.Second)
	writeRetry(w, http.StatusTooManyRequests, "locked-out", msg, max(secs, 1))
}

// bcryptQueueMax bounds the requests waiting for a bcrypt slot to sign in
// or step up. Each holds a goroutine and its body while it waits, so past
// it a request is answered 503 rather than queued behind work it would
// have to outlast.
const bcryptQueueMax = 32

// bcryptQueuePer48 is how many of the bcryptQueueMax places one IPv6 /48
// holds at once, so a delegation's guesses cannot fill the queue.
const bcryptQueuePer48 = 4

var bcryptQueued atomic.Int32

var (
	bcryptQueuedMu   sync.Mutex
	bcryptQueuedBy48 = map[string]int{}
)

// errBcryptBusy is the answer to a sign-in that found the queue full.
var errBcryptBusy = refuse(http.StatusServiceUnavailable, "", "the server is busy checking passwords, try again shortly")

// takeBcryptPlace reserves a place in the queue for a caller at ip and
// returns the function that gives it back, or false when the queue or the
// caller's /48 is full.
func takeBcryptPlace(ip string) (func(), bool) {
	net48 := webSignInNetKey(ip, 48)
	if net48 != "" {
		bcryptQueuedMu.Lock()
		if bcryptQueuedBy48[net48] >= bcryptQueuePer48 {
			bcryptQueuedMu.Unlock()
			return nil, false
		}
		bcryptQueuedBy48[net48]++
		bcryptQueuedMu.Unlock()
	}
	release48 := func() {
		if net48 == "" {
			return
		}
		bcryptQueuedMu.Lock()
		if bcryptQueuedBy48[net48]--; bcryptQueuedBy48[net48] <= 0 {
			delete(bcryptQueuedBy48, net48)
		}
		bcryptQueuedMu.Unlock()
	}
	if bcryptQueued.Add(1) > bcryptQueueMax {
		bcryptQueued.Add(-1)
		release48()
		return nil, false
	}
	return func() {
		bcryptQueued.Add(-1)
		release48()
	}, true
}

// authenticate checks an account's password under the bcrypt cap, for a
// caller at ip. It waits for a slot only while the client does, and refuses
// with errBcryptBusy when bcryptQueueMax requests are already waiting or the
// caller's IPv6 /48 already holds bcryptQueuePer48 of them.
func (h *handler) authenticate(ctx context.Context, ip, name, password string) (metadb.User, error) {
	leave, ok := takeBcryptPlace(ip)
	if !ok {
		return metadb.User{}, errBcryptBusy
	}
	select {
	case bcryptSem <- struct{}{}:
		leave()
	case <-ctx.Done():
		leave()
		return metadb.User{}, ctx.Err()
	}
	defer func() { <-bcryptSem }()
	return h.db.Authenticate(name, password)
}

// writeAuthenticateError answers an authenticate error other than a wrong
// password: nothing for a client that left, Retry-After on a full queue,
// and the error's own refusal otherwise.
func writeAuthenticateError(w http.ResponseWriter, r *http.Request, err error) {
	if r.Context().Err() != nil {
		return
	}
	if errors.Is(err, errBcryptBusy) {
		w.Header().Set("Retry-After", "2")
	}
	writeRefusal(w, err)
}

// logout revokes the calling device token, a self sign-out: the computers
// it signed in by phone and the web sessions it approved go with it, the
// phones it linked stay (RevokeTokenCascade). A token already gone is
// already signed out.
func (h *handler) logout(w http.ResponseWriter, r *http.Request) {
	if id := h.callerToken(r).ID; id != "" {
		revoked, err := h.db.RevokeTokenCascade(reqUser(r).Username, id, nil)
		if err != nil && !errors.Is(err, metadb.ErrNotFound) {
			writeRefusal(w, err)
			return
		}
		h.auditRevoked(r, reqUser(r), id, revoked)
	}
	w.WriteHeader(http.StatusNoContent)
}

// me is GET /api/me, the caller's own account, with the sharing fields,
// whether sharing with people is paused, and the company logins the caller
// signs in with (fillSharing, fillOwnIdentities).
func (h *handler) me(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	out := h.toUserOut(u)
	out.TwoFactorRequired = h.twoFactorRestricted(u, h.callerToken(r))
	h.fillSharing(&out, u)
	out.SharingPaused = h.sharingPausedNow()
	h.fillOwnIdentities(&out, u)
	writeJSON(w, http.StatusOK, out)
}

// fillOwnIdentities sets the company logins the caller's own account signs
// in with. A read that fails is logged and leaves the field off, as the
// sharing fields are: Passwordless, read from the account row, still says
// whether the account has a password.
func (h *handler) fillOwnIdentities(out *userOut, u metadb.User) {
	ids, err := h.db.AccountIdentities(u.Username)
	if err != nil {
		log.Printf("me: reading the company logins of %s: %v", u.Username, err)
		return
	}
	out.Identities = identitiesOut(ids[u.Username])
}

// fillSharing sets the two sharing fields of the caller's own account, one
// indexed statement each. A statement that fails is logged and leaves its
// field off, since both are decoration on the account answer.
func (h *handler) fillSharing(out *userOut, u metadb.User) {
	n, more, err := h.db.SharedCount(u.Username)
	if err != nil {
		log.Printf("me: counting what is shared with %s: %v", u.Username, err)
	}
	out.SharedWithMe, out.SharedWithMeCapped = n, more
	sees, err := h.db.SeesAnyone(u)
	if err != nil {
		log.Printf("me: reading whether %s sees anyone: %v", u.Username, err)
	}
	out.PeopleSharing = sees
}

// listMyTokens shows the calling USER's device tokens - id, label, dates,
// and which row is the caller itself - never the hashes. This is the only
// place tokens are visible at all: most never expire, so without a list the
// question "what can still sign in as me?" has no answer. A sign-in that
// ends whatever its use names that end as renewAt (metadb.Token.RenewAt);
// one that has ended is not listed.
func (h *handler) listMyTokens(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	cur := h.callerToken(r).ID
	now := time.Now()
	rows := make([]map[string]any, 0, len(u.Tokens))
	for _, tok := range u.Tokens {
		if tok.Ended(now) {
			continue
		}
		row := map[string]any{"id": tok.ID, "label": tok.Label, "createdAt": tok.CreatedAt}
		if !tok.LastUsedAt.IsZero() {
			row["lastUsedAt"] = tok.LastUsedAt
		}
		if tok.ID == cur {
			row["current"] = true
		}
		if tok.ClientVersion != "" {
			row["clientVersion"] = tok.ClientVersion
			row["clientPlatform"] = tok.ClientPlatform
		}
		if tok.ViaToken != "" {
			row["viaToken"] = tok.ViaToken
		}
		// A web session says so: a revoke of the device that approved it
		// always takes it along, and a client names it before confirming.
		if tok.Kind != "" {
			row["kind"] = tok.Kind
		}
		// A computer a phone signed in says so, and names the device that
		// approved it as it was labelled then, kept after that device goes.
		// A password sign-in is no approval and names no method.
		if tok.SignInMethod != "" && tok.SignInMethod != metadb.SignInMethodPassword {
			row["method"] = tok.SignInMethod
		}
		if tok.ApprovedByLabel != "" {
			row["approvedBy"] = tok.ApprovedByLabel
		}
		// A sign-in that ends whatever its use names when: the account
		// signs in again by then.
		if tok.RenewAt != nil {
			row["renewAt"] = tok.RenewAt.UTC()
		}
		rows = append(rows, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": rows})
}

// revokeMyToken signs one device out by token id - the surgical alternative
// to a password change, which signs out everything. Self-scope: the id is
// looked up in the CALLER's own token list, so another user's id is simply
// unknown here. Revoking the calling token is always allowed (it is a
// logout, and clears a web session's cookie); revoking another is refused
// while the caller is younger than freshDeviceAge.
func (h *handler) revokeMyToken(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	id := r.PathValue("id")
	caller := h.callerToken(r)
	if caller.ID == "" {
		writeNoCallerToken(w)
		return
	}
	if id != caller.ID && tooNew(caller) {
		writeDeviceTooNew(w)
		return
	}
	// The revoke takes the computers the device signed in by phone and the
	// web sessions it approved with it, transitively, even when the device
	// signs itself out. The phones it linked through Sign In a Phone go only
	// when alsoLinked names them, which a self sign-out never does.
	var alsoLinked []string
	if id != caller.ID {
		alsoLinked = splitIDList(r.URL.Query().Get("alsoLinked"), metadb.MaxTokensPerAccount)
	}
	revoked, err := h.db.RevokeTokenCascade(u.Username, id, alsoLinked)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	h.auditRevoked(r, u, caller.ID, revoked)
	// A web session among the revoked rows is signed out, so when it is the
	// caller its cookie goes with it, as at DELETE /api/web/session.
	if caller.Kind == metadb.TokenKindWeb && slices.Contains(revoked, caller.ID) {
		clearWebCookie(w)
	}
	w.WriteHeader(http.StatusNoContent)
}

// splitIDList is a comma-separated query value's first max non-empty items.
func splitIDList(v string, max int) []string {
	var out []string
	for id := range strings.SplitSeq(v, ",") {
		if len(out) == max {
			break
		}
		if id != "" {
			out = append(out, id)
		}
	}
	return out
}

// changeOwnPassword sets a new password, which revokes every token the user
// has, including the calling one, and returns a freshly minted replacement
// so the calling device stays signed in: a token to a device, a new session
// cookie to a web session.
func (h *handler) changeOwnPassword(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	var req struct {
		Password string `json:"password"`
		// CurrentPassword is REQUIRED. Without it a stolen device token could
		// change the password and, because SetPassword revokes every token,
		// sign the real owner's devices out with nothing but the token it
		// already had.
		CurrentPassword string `json:"currentPassword"`
		// TOTP is required when the account has a second factor.
		TOTP string `json:"totp"`
		// SignOutOthers revokes every other device. ABSENT MEANS TRUE, so a
		// request that does not state it signs every other device out; a
		// pointer rather than a bool, because a plain one cannot tell "false"
		// from "not sent".
		SignOutOthers *bool `json:"signOutOthers"`
	}
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	if req.Password == "" {
		writeError(w, http.StatusBadRequest, "password is required")
		return
	}
	// Measured before the step-up, which spends the code: a refused password
	// must leave the caller holding a code the server has not accepted.
	if err := checkChosenPassword(req.Password); err != nil {
		writeRefusal(w, err)
		return
	}
	signOutOthers := req.SignOutOthers == nil || *req.SignOutOthers
	if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	// Keeping every device signed in needs no re-mint at all: the caller's own
	// token still authorizes it, so the response carries no token and the
	// client keeps the one it has.
	if !signOutOthers {
		if err := h.db.SetPasswordKeepingTokens(u.Username, req.Password); err != nil {
			writeRefusal(w, err)
			return
		}
		h.forgetSignInGuesses(u.Username)
		h.auditAccount(r, auditlog.ActPasswordChanged, "")
		writeJSON(w, http.StatusOK, map[string]any{"signedOutOthers": false})
		return
	}
	caller := h.callerToken(r)
	// A browser never holds a device token: a web session's replacement is
	// a new web session of the same kind, label, sign-in time and limit, set
	// as the cookie, and the answer carries no token.
	if caller.Kind == metadb.TokenKindWeb {
		var limitedUntil *time.Time
		if caller.Limited {
			end := caller.ExpiresAt
			limitedUntil = &end
		}
		raw, err := h.db.SetPasswordMintingWebSession(u.Username, req.Password, caller.Label, caller.Keep, caller.CreatedAt,
			time.Now(), limitedUntil)
		if err != nil {
			writeRefusal(w, err)
			return
		}
		h.forgetSignInGuesses(u.Username)
		h.auditAccount(r, auditlog.ActPasswordChanged, "")
		setWebCookie(w, raw, caller.Keep)
		writeJSON(w, http.StatusOK, map[string]any{"signedOutOthers": true})
		return
	}
	// The replacement token keeps the calling device's label and sign-in
	// time: the mint below is a continuation of this device's session, not a
	// new anonymous one. A blank row in the token list defeats the list's
	// purpose, and the device's age is what freshDeviceAge reads. A bearer
	// naming no row has no sign-in time to keep, so its replacement is
	// signed in now.
	signedIn := caller.CreatedAt
	if signedIn.IsZero() {
		signedIn = time.Now()
	}
	// One transaction: a mint that fails leaves the old password and this
	// device's token in place. The replacement ends when this token would
	// have.
	var end *time.Time
	if !caller.ExpiresAt.IsZero() {
		e := caller.ExpiresAt
		end = &e
	}
	token, err := h.db.SetPasswordMintingToken(u.Username, req.Password, caller.Label, signedIn, end)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	h.forgetSignInGuesses(u.Username)
	h.auditAccount(r, auditlog.ActPasswordChanged, "")
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "signedOutOthers": true})
}
