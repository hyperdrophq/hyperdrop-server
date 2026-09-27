package api

import (
	"encoding/json"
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
	if d := h.dom.Current(); d != "" {
		return name + "@" + d
	}
	if h.dom.IP != "" {
		return name + "@" + h.dom.IP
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
	return b, json.Unmarshal(data, &b)
}

// requireCurrentPassword re-authenticates the caller and writes the failure
// response itself, returning false when the caller must stop.
func (h *handler) requireCurrentPassword(w http.ResponseWriter, name, password string) bool {
	if password == "" {
		writeError(w, http.StatusBadRequest, "the current password is required")
		return false
	}
	// Under the bcrypt cap like every other compare on an unauthenticated
	// amount of CPU work.
	bcryptSem <- struct{}{}
	_, err := h.db.Authenticate(name, password)
	<-bcryptSem
	if err != nil {
		writeError(w, http.StatusUnauthorized, "the current password is wrong")
		return false
	}
	return true
}

// verifySecondFactor checks the code for an operation OTHER than login (login
// folds the same check into its guarded mint) and writes the error response
// itself, returning non-nil when the caller must stop.
func (h *handler) verifySecondFactor(w http.ResponseWriter, name, code string) error {
	err := h.db.VerifySecondFactor(name, code, time.Now())
	switch {
	case errors.Is(err, metadb.ErrTOTPRequired):
		writeErrorCode(w, http.StatusUnauthorized, "totp-required",
			"this account needs an authenticator code")
	case errors.Is(err, metadb.ErrTOTPInvalid):
		writeErrorCode(w, http.StatusUnauthorized, "totp-invalid",
			"that authenticator code is wrong or already used")
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
	return err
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
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if !h.requireCurrentPassword(w, u.Username, body.CurrentPassword) {
		return
	}
	secret, err := h.db.StartTOTP(u.Username)
	if errors.Is(err, metadb.ErrTOTPAlreadyOn) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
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
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	codes, err := h.db.ConfirmTOTP(u.Username, body.Code, time.Now())
	switch {
	case errors.Is(err, metadb.ErrTOTPNotPending):
		writeError(w, http.StatusConflict, "no two-factor enrollment is in progress")
		return
	case errors.Is(err, metadb.ErrTOTPInvalid):
		writeErrorCode(w, http.StatusUnauthorized, "totp-invalid",
			"that authenticator code is wrong or already used")
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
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
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if !u.TwoFactorEnabled() {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	if !h.requireCurrentPassword(w, u.Username, body.CurrentPassword) {
		return
	}
	if err := h.verifySecondFactor(w, u.Username, body.Code); err != nil {
		return
	}
	if err := h.db.DisableTOTP(u.Username); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
}

// totpRecovery issues a fresh set of codes and invalidates every old one.
func (h *handler) totpRecovery(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	body, err := decodeTwoFactorBody(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if !u.TwoFactorEnabled() {
		writeError(w, http.StatusConflict, "two-factor authentication is not enabled")
		return
	}
	if !h.requireCurrentPassword(w, u.Username, body.CurrentPassword) {
		return
	}
	if err := h.verifySecondFactor(w, u.Username, body.Code); err != nil {
		return
	}
	codes, err := h.db.ResetRecoveryCodes(u.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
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
	if data, err := io.ReadAll(io.LimitReader(r.Body, 64<<10)); err != nil ||
		(len(data) > 0 && json.Unmarshal(data, &creds) != nil) {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	target, err := h.db.User(name)
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if target.IsAdmin() && !h.requireStepUp(w, r, creds) {
		return
	}
	if err := h.db.DisableTOTP(name); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"username": name, "enabled": false})
}
