package api

import (
	"errors"
	"net/http"
	"time"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/totp"
)

// totpIssuer is the name an authenticator app shows above the account.
const totpIssuer = "HyperDrop"

// totpAccount names the account inside the app. It carries the SERVER, so
// someone with accounts on two HyperDrop servers sees two distinguishable
// rows rather than two identical ones.
func (h *handler) totpAccount(name string) string {
	if id := h.dom.Identity(); id != "" {
		return name + "@" + id
	}
	return name
}

// twoFactorBody is what the enrollment routes accept. The current password is
// required on every one that CHANGES the factor, so a stolen device token can
// neither enrol 2FA (locking the real owner out) nor strip it.
type twoFactorBody struct {
	CurrentPassword string `json:"currentPassword"`
	Code            string `json:"code"`
}

// decodeTwoFactorBody reads an enrollment route's body, which may be empty,
// writing the 400 itself and reporting false when it cannot.
func decodeTwoFactorBody(w http.ResponseWriter, r *http.Request) (twoFactorBody, bool) {
	var b twoFactorBody
	return b, decodeOptionalJSONBody(w, r, 64<<10, &b)
}

// What a 403 step-up-required asks the client to send on its next try, as
// its "stepUp" field.
const (
	// askCode is the second-factor code alone (requireStepUp, an account
	// with a confirmed factor).
	askCode = "code"
	// askPassword is the caller's own password alone (an account without a
	// factor).
	askPassword = "password"
	// askPasswordAndCode is the password and the code, on the routes that
	// change what they guard (requireCurrentPasswordAndCode).
	askPasswordAndCode = "password-and-code"
)

// writeStepUpRequired is the one refusal of a route that needs the caller's
// step-up and was sent none: 403 step-up-required, coded so a client asks
// for what ask names (the "stepUp" field) and sends the request again.
func writeStepUpRequired(w http.ResponseWriter, ask string) {
	msg := "confirm with your own password (and authenticator code)"
	switch ask {
	case askCode:
		msg = "confirm with your authenticator code (or a recovery code)"
	case askPassword:
		msg = "confirm with your own password"
	}
	writeJSON(w, http.StatusForbidden, map[string]string{"error": msg, "code": "step-up-required", "stepUp": ask})
}

// stepUpAsk is what requireStepUp asks of u: the code alone when u has a
// confirmed second factor, the password alone when it has none.
func stepUpAsk(u metadb.User) string {
	if u.TwoFactorEnabled() {
		return askCode
	}
	return askPassword
}

// ownStepUpAsk is what requireCurrentPasswordAndCode asks of u: the password,
// and the code when u has a confirmed second factor.
func ownStepUpAsk(u metadb.User) string {
	if u.TwoFactorEnabled() {
		return askPasswordAndCode
	}
	return askPassword
}

// requireCurrentPassword re-authenticates the caller by password alone, for
// a step-up that never asks the code: enrolment's start, which runs before
// the account can have a second factor, and a fresh device's proof of its
// owner at a sign-in claim or expect (ownerProved), whose approval asks the
// code of an account that has one. It writes the failure response itself,
// returning false when the caller must stop.
func (h *handler) requireCurrentPassword(w http.ResponseWriter, r *http.Request, password string) bool {
	if password == "" {
		writeStepUpRequired(w, askPassword)
		return false
	}
	return h.stepUp(w, r, password, "", false)
}

// requireCurrentPasswordAndCode re-authenticates the caller by password and,
// when the account has a second factor, its code, and writes the failure
// response itself, returning false when the caller must stop. It guards the
// changes of what the password or the factor itself protects (the
// password, the factor turned off or replaced, new recovery codes, a
// company login connected in the password's place); every other step-up is
// requireStepUp. No password is 403 step-up-required, a wrong one 401
// wrong-password, a missing or wrong code 401 totp-required or
// totp-invalid (all coded, so a client asks again rather than giving up); a
// code, once accepted, cannot be replayed, and wrong guesses count on the
// login lockout (stepUp).
func (h *handler) requireCurrentPasswordAndCode(w http.ResponseWriter, r *http.Request, password, code string) bool {
	if password == "" {
		writeStepUpRequired(w, ownStepUpAsk(reqUser(r)))
		return false
	}
	return h.stepUp(w, r, password, code, !h.webElevated(r))
}

// requireStepUp re-confirms a caller already signed in, for a change a
// stolen device token or web session must not make on its own (an admin
// change, the server's settings and address, an update), and writes the
// failure response itself, returning false when the caller must stop.
//
// An account with a confirmed second factor confirms with the code alone
// (a recovery code too), counted on the step-up's keys like an approval's
// code (stepUpCode); one without a factor confirms with its password. A
// request that also sends the password is checked as
// requireCurrentPasswordAndCode checks it, so a client that sends both
// keeps working and a wrong password is refused. On an admin route, a web
// session elevated now (webElevated) is asked nothing: the elevation
// proved the account's factor, or its password without one, within
// webElevateFor. A request carrying nothing this accepts is 403
// step-up-required naming what to send (stepUpAsk).
func (h *handler) requireStepUp(w http.ResponseWriter, r *http.Request, password, code string) bool {
	if h.stepUpUnsent(w, r, password, code) {
		return false
	}
	if password == "" {
		if h.webElevated(r) {
			return true
		}
		return h.stepUpCode(w, r, code)
	}
	return h.stepUp(w, r, password, code, !h.webElevated(r))
}

// stepUpUnsent reports whether a request carries nothing requireStepUp could
// accept, answering 403 step-up-required (stepUpAsk) itself: no password,
// and no code on an account with a second factor, from anything but a web
// session elevated now on an admin route. A route checks it first when it
// must refuse a request that sends no step-up before deciding anything
// that spends the code.
func (h *handler) stepUpUnsent(w http.ResponseWriter, r *http.Request, password, code string) bool {
	if password != "" || h.webElevated(r) {
		return false
	}
	u := reqUser(r)
	if code != "" && u.TwoFactorEnabled() {
		return false
	}
	writeStepUpRequired(w, stepUpAsk(u))
	return true
}

// webElevated reports whether the request is on an admin route (h.admin
// marked it adminRouteKey) from a web session elevated now
// (POST /api/web/session/elevate). The elevation proved the account's
// second factor, or its password when it has none, within webElevateFor,
// so an admin route's own step-up asks that session nothing more
// (requireStepUp, stepUpCode): one admin change from the web never needs
// two codes. Every other route's step-up (the caller's own password, its
// second factor, its recovery codes) asks every caller. The elevation
// itself always asks (webElevate is no admin route), so it cannot extend
// itself.
func (h *handler) webElevated(r *http.Request) bool {
	if onAdmin, _ := r.Context().Value(adminRouteKey).(bool); !onAdmin {
		return false
	}
	tok := h.callerToken(r)
	return tok.Kind == metadb.TokenKindWeb && tok.ElevatedUntil.After(time.Now())
}

// stepUp checks the caller's own password and, with withCode, the second
// factor (login folds the same check into its guarded mint), on the login
// lockout: a wrong password or a wrong code counts exactly as it does at
// login, a missing code does not, and a locked-out caller is refused before
// anything is checked. It counts under admitStepUp's keys: the address,
// the calling token and the account. Only a step-up that proved everything
// the account has clears the guesses aimed at it, so a caller holding the
// right password cannot reset the count between guesses of the code. A
// refused guess is recorded as step-up-refused, a lockout's once per
// account and block (auditStepUpLockedOut), and an accepted recovery code
// as recovery-code-used.
func (h *handler) stepUp(w http.ResponseWriter, r *http.Request, password, code string, withCode bool) bool {
	u := reqUser(r)
	now := time.Now()
	att, until, ok := h.admitStepUp(r, now)
	if !ok {
		writeStepUpLockedOut(w, until, now)
		h.auditStepUpLockedOut(r, until, now)
		return false
	}
	defer att.abandon()
	if until, over := h.signInMeter.over(u.Username); over {
		writeLockedOut(w, until, now, "too many password checks for this account, try again later")
		h.auditStepUpLockedOut(r, until, now)
		return false
	}
	lockedOut := h.stepUpLockout(r)
	switch _, err := h.authenticate(r.Context(), clientIP(r), u.Username, password); {
	case errors.Is(err, metadb.ErrBadCredentials):
		if !lockedOutBy(w, att, u.Username, lockedOut) {
			writeErrorCode(w, http.StatusUnauthorized, "wrong-password", "the current password is wrong")
			h.auditStepUpRefused(r, "wrong-password")
		}
		return false
	case err != nil:
		writeAuthenticateError(w, r, err)
		return false
	}
	h.signInMeter.spend(u.Username)
	switch {
	case withCode:
		if err := h.db.VerifySecondFactor(u.Username, code, now); err != nil {
			if errors.Is(err, metadb.ErrTOTPInvalid) && lockedOutBy(w, att, u.Username, lockedOut) {
				return false
			}
			writeRefusal(w, err)
			if errors.Is(err, metadb.ErrTOTPInvalid) {
				h.auditStepUpRefused(r, "totp-invalid")
			}
			return false
		}
		h.auditCodeUsed(r, u.Username, u.TwoFactorEnabled(), code)
	case u.TwoFactorEnabled():
		// The password alone is not everything this account has.
		return true
	}
	att.succeeded(u.Username)
	return true
}

// stepUpCode checks the caller's second-factor code alone, for a route
// whose caller proved nothing else and needs nothing more than the code, on
// the same lockout keys as stepUp: a wrong code counts, a missing one is
// 401 totp-required and counts nothing, and an accepted code cannot be
// replayed. A right code clears nothing, so guesses spread around right
// codes still add up. On an admin route, an elevated web session
// (webElevated) is not asked.
func (h *handler) stepUpCode(w http.ResponseWriter, r *http.Request, code string) bool {
	if h.webElevated(r) {
		return true
	}
	u := reqUser(r)
	if !h.countedCode(w, r, func(now time.Time) error {
		return h.db.VerifySecondFactor(u.Username, code, now)
	}) {
		return false
	}
	h.auditCodeUsed(r, u.Username, u.TwoFactorEnabled(), code)
	return true
}

// countedCode runs fn, which checks a second-factor code, as one guess on the
// step-up's keys: a locked-out caller is refused before fn runs, and an
// ErrTOTPInvalid from fn counts on the lockout. It writes every refusal
// itself and reports whether fn accepted the code. It clears nothing on
// success, so guesses spread around right codes still add up. A wrong code
// is recorded as step-up-refused, a lockout's once per account and block.
func (h *handler) countedCode(w http.ResponseWriter, r *http.Request, fn func(now time.Time) error) bool {
	now := time.Now()
	att, until, ok := h.admitStepUp(r, now)
	if !ok {
		writeStepUpLockedOut(w, until, now)
		h.auditStepUpLockedOut(r, until, now)
		return false
	}
	defer att.abandon()
	if err := fn(now); err != nil {
		if errors.Is(err, metadb.ErrTOTPInvalid) && lockedOutBy(w, att, reqUser(r).Username, h.stepUpLockout(r)) {
			return false
		}
		writeRefusal(w, err)
		if errors.Is(err, metadb.ErrTOTPInvalid) {
			h.auditStepUpRefused(r, "totp-invalid")
		}
		return false
	}
	return true
}

// admitStepUp admits one step-up guess on the login lockout under three
// keys. The caller's address. The calling token (stepUpTokenKey), at the
// address's limit and block, because a step-up runs under a bearer token
// and a stolen one could otherwise spread its guesses over as many
// addresses as it has. The account (stepUpAccountKey), at a higher limit
// and a short wait (stepUpAccountFailLimit), because a token can mint more
// tokens (approving a browser sign-in takes no step-up on an account
// without a second factor) and each brings guesses of its own. One token's
// guesses therefore block that token for pwBlockFor and the owner's other
// devices for stepUpAccountWait at most. Login reads none of these account
// keys, so guesses made with a stolen token cannot lock the owner out of
// signing in. A bearer naming no token row counts under "account:" in the
// token's place.
func (h *handler) admitStepUp(r *http.Request, now time.Time) (*pwAttempt, time.Time, bool) {
	username := reqUser(r).Username
	own := "account:" + username
	if id := h.callerToken(r).ID; id != "" {
		// A device signed in through a link, a phone sign-in or a web
		// sign-in counts under the token that approved it, up the chain
		// (metadb.TokenLineageRoot): a stolen token that signs in devices
		// of its own gets no fresh set of guesses with each, and so cannot
		// keep the account's shared wait renewed from them.
		own = stepUpTokenKey(h.db.TokenLineageRoot(id))
	}
	return h.limits.login.admit(now, append(addrKeys(clientIP(r)), own, stepUpAccountKey(username))...)
}

// stepUpTokenKey is the step-up's key for the token whose id is id.
func stepUpTokenKey(id string) string {
	return "token:" + id
}

// stepUpAccountPrefix starts the step-up's account keys.
const stepUpAccountPrefix = "stepup:"

// stepUpAccountKey is the step-up's key for the account username, counted
// from all of its tokens together.
func stepUpAccountKey(username string) string {
	return stepUpAccountPrefix + username
}

// writeStepUpLockedOut answers a step-up the login lockout has blocked.
func writeStepUpLockedOut(w http.ResponseWriter, until, now time.Time) {
	writeLockedOut(w, until, now, "too many wrong passwords or codes, try again later")
}

// totpStatus reports the caller's own second factor. Never the secret: it is
// readable exactly once, in the enrollment response.
func (h *handler) totpStatus(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	out := map[string]any{
		"enabled":           u.TwoFactorEnabled(),
		"recoveryCodesLeft": u.RecoveryCodesLeft,
	}
	if u.TwoFactorEnabled() {
		out["confirmedAt"] = u.TOTPConfirmedAt
	}
	// pending distinguishes "never started" from "started, never confirmed",
	// which is what lets a client offer Resume rather than silently restarting.
	out["pending"] = u.TOTPStored != "" && !u.TwoFactorEnabled()
	writeJSON(w, http.StatusOK, out)
}

// totpStart mints a PENDING secret and returns it with its otpauth:// URI.
// Nothing is enabled until totpConfirm, so an abandoned enrollment costs
// nothing and starting again simply replaces the pending secret.
func (h *handler) totpStart(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	body, ok := decodeTwoFactorBody(w, r)
	if !ok {
		return
	}
	if !h.requireCurrentPassword(w, r, body.CurrentPassword) {
		return
	}
	secret, err := h.db.StartTOTP(u.Username)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	h.writeEnrollment(w, u.Username, secret)
}

// writeEnrollment answers a pending secret of the account name with its
// otpauth:// URI.
func (h *handler) writeEnrollment(w http.ResponseWriter, name, secret string) {
	account := h.totpAccount(name)
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":  secret,
		"uri":     totp.URI(secret, totpIssuer, account),
		"issuer":  totpIssuer,
		"account": account,
	})
}

// totpConfirm finishes enrollment and returns the recovery codes ONCE. A
// wrong code counts on the step-up's keys: confirming takes no password,
// so a stolen token could otherwise guess the code of an enrollment its
// owner left pending, turn the factor on and collect the recovery codes. A
// right code clears nothing, since it proves only the pending secret.
func (h *handler) totpConfirm(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	body, ok := decodeTwoFactorBody(w, r)
	if !ok {
		return
	}
	var codes []string
	if !h.countedCode(w, r, func(now time.Time) (err error) {
		codes, err = h.db.ConfirmTOTP(u.Username, body.Code, now)
		return err
	}) {
		return
	}
	h.auditAccount(r, auditlog.ActTwoFactorOn, "")
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "recoveryCodes": codes})
}

// totpReplaceConfirmBody is what the replace's confirm accepts: the
// pending secret's code alone.
type totpReplaceConfirmBody struct {
	Code string `json:"code"`
}

// totpReplaceStart begins replacing the caller's authenticator: the caller's
// password and a code of the factor being replaced (a recovery code too),
// then a PENDING secret answered with its otpauth:// URI, like totpStart's.
// The confirmed factor stays the account's until totpReplaceConfirm, so an
// account that must keep a factor (twoFactorOwed) replaces it without ever
// turning it off. An account with no confirmed factor is refused 409
// totp-off before anything is checked.
func (h *handler) totpReplaceStart(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	body, ok := decodeTwoFactorBody(w, r)
	if !ok {
		return
	}
	if !u.TwoFactorEnabled() {
		writeRefusal(w, metadb.ErrTOTPOff)
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, body.CurrentPassword, body.Code) {
		return
	}
	secret, err := h.db.StartTOTPReplace(u.Username)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	h.writeEnrollment(w, u.Username, secret)
}

// totpReplaceConfirm finishes a replace with a code of the pending secret
// and returns the new recovery codes ONCE. A wrong code counts on the
// step-up's keys, as totpConfirm's does: the start proved the password and
// the old factor, the confirm proves only the pending secret, so a right
// code clears nothing.
func (h *handler) totpReplaceConfirm(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	var body totpReplaceConfirmBody
	if !decodeOptionalJSONBody(w, r, 64<<10, &body) {
		return
	}
	var codes []string
	if !h.countedCode(w, r, func(now time.Time) (err error) {
		codes, err = h.db.ConfirmTOTPReplace(u.Username, body.Code, now)
		return err
	}) {
		return
	}
	h.auditAccount(r, auditlog.ActTwoFactorReplaced, "")
	writeJSON(w, http.StatusOK, map[string]any{"recoveryCodes": codes})
}

// twoFactorOwed reports whether u must keep a second factor: every admin,
// and every account while the "require two-factor for every account" switch
// is on, whatever the sign-in time of the token asking.
func (h *handler) twoFactorOwed(u metadb.User) bool {
	if u.Role == metadb.RoleAdmin {
		return true
	}
	_, on := h.requireTwoFactorSince()
	return on
}

// totpDisable turns the factor off. Password AND a valid code: possession of
// the token alone must not be able to strip the protection the token's owner
// added. An account that must keep a factor (twoFactorOwed) is refused with
// 409 two-factor-required before any code is checked; another admin's reset
// is the way to clear it.
func (h *handler) totpDisable(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	body, ok := decodeTwoFactorBody(w, r)
	if !ok {
		return
	}
	if !u.TwoFactorEnabled() {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	if h.twoFactorOwed(u) {
		writeErrorCode(w, http.StatusConflict, "two-factor-required",
			"This server requires two-factor for this account, so it cannot be turned off.")
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, body.CurrentPassword, body.Code) {
		return
	}
	if err := h.db.DisableTOTP(u.Username); err != nil {
		writeRefusal(w, err)
		return
	}
	h.auditAccount(r, auditlog.ActTwoFactorOff, "")
	writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
}

// totpRecovery issues a fresh set of codes and invalidates every old one.
func (h *handler) totpRecovery(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	body, ok := decodeTwoFactorBody(w, r)
	if !ok {
		return
	}
	if !u.TwoFactorEnabled() {
		writeRefusal(w, metadb.ErrTOTPOff)
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, body.CurrentPassword, body.Code) {
		return
	}
	codes, err := h.db.ResetRecoveryCodes(u.Username)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	h.auditAccount(r, auditlog.ActRecoveryCodesRenewed, "")
	writeJSON(w, http.StatusOK, map[string]any{"recoveryCodes": codes})
}

// adminResetTOTP clears another user's second factor, the answer to a guest
// who lost their phone and their codes.
//
// It REFUSES to target the caller. An admin clearing their own 2FA with
// nothing but a bearer token would mean a stolen admin token defeats 2FA
// outright, and would make recovery codes decorative for the one account that
// has no second admin to unlock it. An admin's own factor is cleared by
// another admin's reset or by Server Management's SSH reset (reset2fa); a
// recovery code signs in but clears nothing.
//
// Clearing ANOTHER account's factor needs the caller's step-up
// (requireStepUp: {"totp"}, or {"currentPassword"} without a factor, in the
// body), for the same reason: with the
// factor gone, a bearer token that can also set that admin's password holds
// an admin identity it chose.
func (h *handler) adminResetTOTP(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == reqUser(r).Username {
		writeErrorCode(w, http.StatusForbidden, "totp-self-reset",
			"turn your own two-factor off with your password and a code, or use a recovery code")
		return
	}
	var creds stepUpCreds
	if !decodeOptionalJSONBody(w, r, 64<<10, &creds) {
		return
	}
	target, err := h.db.User(name)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if !h.requireStepUp(w, r, creds.CurrentPassword, creds.TOTP) {
		return
	}
	// An account read as not an admin is cleared only if it still is not
	// one in the clearing write, so a promotion in between cannot skip the
	// step-up.
	disable := h.db.DisableNonAdminTOTP
	if target.IsAdmin() {
		disable = h.db.DisableTOTP
	}
	switch err := disable(name); {
	case errors.Is(err, metadb.ErrIsAdmin):
		writeStepUpRequired(w, stepUpAsk(reqUser(r)))
		return
	case err != nil:
		writeRefusal(w, err)
		return
	}
	h.auditAccount(r, auditlog.ActTwoFactorReset, name)
	writeJSON(w, http.StatusOK, map[string]any{"username": name, "enabled": false})
}
