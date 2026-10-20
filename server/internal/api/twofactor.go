package api

import (
	"errors"
	"io"
	"net/http"
	"time"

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

func decodeTwoFactorBody(r *http.Request) (twoFactorBody, error) {
	var b twoFactorBody
	data, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		return b, err
	}
	if len(data) == 0 {
		return b, nil
	}
	return b, decodeRequest(data, &b)
}

// requireCurrentPassword re-authenticates the caller by password alone, for
// the one step-up that runs before the account can have a second factor
// (enrolment's start), and writes the failure response itself, returning
// false when the caller must stop.
func (h *handler) requireCurrentPassword(w http.ResponseWriter, r *http.Request, password string) bool {
	if password == "" {
		writeError(w, http.StatusBadRequest, "the current password is required")
		return false
	}
	return h.stepUp(w, r, password, "", false)
}

// requireCurrentPasswordAndCode re-authenticates the caller by password and,
// when the account has a second factor, its code, and writes the failure
// response itself, returning false when the caller must stop.
func (h *handler) requireCurrentPasswordAndCode(w http.ResponseWriter, r *http.Request, password, code string) bool {
	if password == "" {
		writeError(w, http.StatusBadRequest, "the current password is required")
		return false
	}
	return h.stepUp(w, r, password, code, true)
}

// stepUp checks the caller's own password and, with withCode, the second
// factor (login folds the same check into its guarded mint), on the login
// lockout: a wrong password or a wrong code counts exactly as it does at
// login, a missing code does not, and a locked-out caller is refused before
// anything is checked. It counts under two keys, the caller's address and
// the account (stepUpAccountKey), because a step-up runs under a bearer
// token and a stolen one could otherwise spread its guesses over as many
// addresses as it has. Only a step-up that proved everything the account
// has clears them, so a caller holding the right password cannot reset the
// count between guesses of the code.
func (h *handler) stepUp(w http.ResponseWriter, r *http.Request, password, code string, withCode bool) bool {
	u := reqUser(r)
	keys := []string{clientIP(r), stepUpAccountKey(u.Username)}
	now := time.Now()
	for _, key := range keys {
		if _, blocked := h.limits.login.blockedUntil(key, now); blocked {
			writeStepUpLockedOut(w)
			return false
		}
	}
	failed := func() bool {
		locked := false
		for _, key := range keys {
			if _, blocked := h.limits.login.failed(key, now); blocked {
				locked = true
			}
		}
		return locked
	}
	// Under the bcrypt cap like every other compare on an unauthenticated
	// amount of CPU work.
	bcryptSem <- struct{}{}
	_, err := h.db.Authenticate(u.Username, password)
	<-bcryptSem
	if err != nil {
		if failed() {
			writeStepUpLockedOut(w)
			return false
		}
		writeErrorCode(w, http.StatusUnauthorized, "wrong-password", "the current password is wrong")
		return false
	}
	switch {
	case withCode:
		if err := h.db.VerifySecondFactor(u.Username, code, now); err != nil {
			if errors.Is(err, metadb.ErrTOTPInvalid) && failed() {
				writeStepUpLockedOut(w)
				return false
			}
			writeRefusal(w, err)
			return false
		}
	case u.TwoFactorEnabled():
		// The password alone is not everything this account has.
		return true
	}
	for _, key := range keys {
		h.limits.login.success(key)
	}
	return true
}

// stepUpAccountKey is the login lockout's key for an account's step-ups,
// beside the per-address keys. Login never reads it, so guesses made with
// a stolen token cannot lock the owner out of signing in.
func stepUpAccountKey(name string) string {
	return "account:" + name
}

// writeStepUpLockedOut answers a step-up the login lockout has blocked.
func writeStepUpLockedOut(w http.ResponseWriter) {
	writeError(w, http.StatusTooManyRequests, "too many wrong passwords or codes, try again later")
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
	out["pending"] = u.TOTPSecret != "" && !u.TwoFactorEnabled()
	writeJSON(w, http.StatusOK, out)
}

// totpStart mints a PENDING secret and returns it with its otpauth:// URI.
// Nothing is enabled until totpConfirm, so an abandoned enrollment costs
// nothing and starting again simply replaces the pending secret.
func (h *handler) totpStart(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	body, err := decodeTwoFactorBody(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, badJSONMessage(err))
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
	account := h.totpAccount(u.Username)
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":  secret,
		"uri":     totp.URI(secret, totpIssuer, account),
		"issuer":  totpIssuer,
		"account": account,
	})
}

// totpConfirm finishes enrollment and returns the recovery codes ONCE.
func (h *handler) totpConfirm(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	body, err := decodeTwoFactorBody(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, badJSONMessage(err))
		return
	}
	codes, err := h.db.ConfirmTOTP(u.Username, body.Code, time.Now())
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "recoveryCodes": codes})
}

// totpDisable turns the factor off. Password AND a valid code: possession of
// the token alone must not be able to strip the protection the token's owner
// added.
func (h *handler) totpDisable(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	body, err := decodeTwoFactorBody(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, badJSONMessage(err))
		return
	}
	if !u.TwoFactorEnabled() {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, body.CurrentPassword, body.Code) {
		return
	}
	if err := h.db.DisableTOTP(u.Username); err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
}

// totpRecovery issues a fresh set of codes and invalidates every old one.
func (h *handler) totpRecovery(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	body, err := decodeTwoFactorBody(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, badJSONMessage(err))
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
	writeJSON(w, http.StatusOK, map[string]any{"recoveryCodes": codes})
}

// adminResetTOTP clears another user's second factor, the answer to a guest
// who lost their phone and their codes.
//
// It REFUSES to target the caller. An admin clearing their own 2FA with
// nothing but a bearer token would mean a stolen admin token defeats 2FA
// outright, and would make recovery codes decorative for the one account that
// has no second admin to unlock it. The admin disables their own through
// DELETE /api/me/totp, or by spending a recovery code.
//
// Clearing ANOTHER admin's factor needs the caller's step-up
// ({"currentPassword","totp"} in the body), for the same reason: with the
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
	data, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err == nil && len(data) > 0 {
		err = decodeRequest(data, &creds)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, badJSONMessage(err))
		return
	}
	target, err := h.db.User(name)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	if target.IsAdmin() && !h.requireStepUp(w, r, creds) {
		return
	}
	if err := h.db.DisableTOTP(name); err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"username": name, "enabled": false})
}
