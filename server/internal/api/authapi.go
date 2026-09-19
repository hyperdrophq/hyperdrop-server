package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"hyperdrop/server/internal/metadb"
	"hyperdrop/server/internal/users"
)

// userOut is the sanitized user view for API responses — the password hash
// and token hashes never leave the server.
type userOut struct {
	Username          string     `json:"username"`
	Role              string     `json:"role"`
	CreatedAt         time.Time  `json:"createdAt"`
	Disabled          bool       `json:"disabled,omitempty"`
	AccountExpiresAt  *time.Time `json:"accountExpiresAt,omitempty"`
	QuotaBytes        int64      `json:"quotaBytes,omitempty"`
	MaxDropBytes      int64      `json:"maxDropBytes,omitempty"`
	MaxDropTTLSeconds int64      `json:"maxDropTTLSeconds,omitempty"`
	NoEmbed           bool       `json:"noEmbed,omitempty"`
	// SourceRoots is this account's allowlist of server folders it may
	// create linked drops from; absent means the account carries none.
	SourceRoots []string `json:"sourceRoots,omitempty"`
	// TwoFactorEnabled reports a CONFIRMED second factor; an enrollment the
	// user never finished reads as off, like everywhere else.
	TwoFactorEnabled bool  `json:"twoFactorEnabled,omitempty"`
	UsedBytes        int64 `json:"usedBytes"`
	DropCount        int   `json:"dropCount"`
}

func (h *handler) toUserOut(u metadb.User) userOut {
	used, count := h.st.OwnerUsage(u.Username)
	return userOut{
		Username: u.Username, Role: u.Role, CreatedAt: u.CreatedAt,
		Disabled: u.Disabled, AccountExpiresAt: u.AccountExpiresAt,
		QuotaBytes: u.QuotaBytes, MaxDropBytes: u.MaxDropBytes,
		MaxDropTTLSeconds: u.MaxDropTTLSeconds, NoEmbed: u.NoEmbed,
		SourceRoots:      u.SourceRoots,
		TwoFactorEnabled: u.TwoFactorEnabled(),
		UsedBytes:        used, DropCount: count,
	}
}

// login exchanges username+password for a long-lived device token — the only
// time the raw token exists in a response. Per-IP lockout like the drop
// password form (10 wrong guesses / 1 h → 12 h block).
func (h *handler) login(w http.ResponseWriter, r *http.Request) {
	ip, now := clientIP(r), time.Now()
	if _, blocked := h.limits.login.blockedUntil(ip, now); blocked {
		writeError(w, http.StatusTooManyRequests, "too many failed logins from your address — try again later")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		// Label names the device in the token list (optional).
		Label string `json:"label"`
		// TOTP is the second factor for an account that has one: a 6-digit
		// authenticator code, or one of the recovery codes.
		TOTP string `json:"totp"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil || json.Unmarshal(body, &req) != nil || req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "username and password are required")
		return
	}
	// Under the bcrypt concurrency cap — login is unauthenticated CPU work.
	bcryptSem <- struct{}{}
	u, err := h.um.Authenticate(req.Username, req.Password)
	<-bcryptSem
	switch {
	case errors.Is(err, users.ErrInactive):
		writeError(w, http.StatusForbidden, "account is disabled or expired")
		return
	case err != nil:
		h.limits.login.fail(ip, now)
		if _, blocked := h.limits.login.blockedUntil(ip, now); blocked {
			writeError(w, http.StatusTooManyRequests, "too many failed logins from your address — try again later")
			return
		}
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	// The guarded mint: a password change landing between the Authenticate
	// above and this mint must invalidate the login, not hand out a token
	// authorized by the replaced password. The second factor is checked in
	// that same critical section, so its spend cannot be raced.
	token, err := h.um.MintTokenIfPasswordIs(u.Username, req.Label, u.PasswordHash, req.TOTP, now)
	switch {
	case errors.Is(err, users.ErrTOTPRequired):
		// Not counted as a failure: the caller has not guessed anything yet.
		// This does tell them the password was right, as every 2FA prompt
		// anywhere does.
		writeErrorCode(w, http.StatusUnauthorized, "totp-required",
			"this account needs an authenticator code")
		return
	case errors.Is(err, users.ErrTOTPInvalid):
		// A wrong code counts exactly like a wrong password, so the per-IP
		// lockout bounds code guessing at no extra cost.
		h.limits.login.fail(ip, now)
		if _, blocked := h.limits.login.blockedUntil(ip, now); blocked {
			writeError(w, http.StatusTooManyRequests, "too many failed logins from your address, try again later")
			return
		}
		writeErrorCode(w, http.StatusUnauthorized, "totp-invalid",
			"that authenticator code is wrong or already used")
		return
	case errors.Is(err, users.ErrBadCredentials):
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Cleared only once the WHOLE login succeeded. Clearing it on the
	// password alone would let a caller holding a correct password reset the
	// counter on every attempt and guess codes forever.
	h.limits.login.success(ip)
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "user": h.toUserOut(legacyUserRow(u))})
}

// logout revokes the calling device token.
func (h *handler) logout(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	hash := users.TokenHash(bearerToken(r))
	for _, tok := range u.Tokens {
		if tok.SHA256 == hash {
			if err := h.um.RevokeToken(u.Username, tok.ID); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			break
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) me(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, h.toUserOut(reqUser(r)))
}

// listMyTokens shows the calling USER's device tokens - id, label, dates,
// and which row is the caller itself - never the hashes. This is the only
// place tokens are visible at all: they never expire, so without a list the
// question "what can still sign in as me?" has no answer.
func (h *handler) listMyTokens(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	cur := users.TokenHash(bearerToken(r))
	rows := make([]map[string]any, 0, len(u.Tokens))
	for _, tok := range u.Tokens {
		row := map[string]any{"id": tok.ID, "label": tok.Label, "createdAt": tok.CreatedAt}
		if !tok.LastUsedAt.IsZero() {
			row["lastUsedAt"] = tok.LastUsedAt
		}
		if tok.SHA256 == cur {
			row["current"] = true
		}
		rows = append(rows, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": rows})
}

// revokeMyToken signs one device out by token id - the surgical alternative
// to a password change, which signs out everything. Self-scope: the id is
// looked up in the CALLER's own token list, so another user's id is simply
// unknown here. Revoking the calling token is allowed (it is a logout).
func (h *handler) revokeMyToken(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	id := r.PathValue("id")
	found := false
	for _, tok := range u.Tokens {
		if tok.ID == id {
			found = true
			break
		}
	}
	if !found {
		writeErrorCode(w, http.StatusNotFound, "not-found", "no such device token")
		return
	}
	if err := h.um.RevokeToken(u.Username, id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// changeOwnPassword sets a new password — which revokes every token the user
// has, including the calling one — and returns a freshly minted replacement
// so the calling device stays signed in.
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
		// SignOutOthers revokes every other device. ABSENT MEANS TRUE, which is
		// what keeps an unstated request on the old behaviour, so a pointer
		// rather than a bool: a plain one cannot tell "false" from "not sent".
		SignOutOthers *bool `json:"signOutOthers"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil || json.Unmarshal(body, &req) != nil || req.Password == "" {
		writeError(w, http.StatusBadRequest, "password is required")
		return
	}
	signOutOthers := req.SignOutOthers == nil || *req.SignOutOthers
	if req.CurrentPassword == "" {
		writeError(w, http.StatusBadRequest, "the current password is required")
		return
	}
	bcryptSem <- struct{}{}
	_, err = h.um.Authenticate(u.Username, req.CurrentPassword)
	<-bcryptSem
	if err != nil {
		writeError(w, http.StatusUnauthorized, "the current password is wrong")
		return
	}
	if err := h.verifySecondFactor(w, u.Username, req.TOTP); err != nil {
		return
	}
	// Keeping every device signed in needs no re-mint at all: the caller's own
	// token still authorizes it, so the response carries no token and the
	// client keeps the one it has.
	if !signOutOthers {
		if err := h.um.SetPasswordKeepingTokens(u.Username, req.Password); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"signedOutOthers": false})
		return
	}
	// The replacement token keeps the calling device's label: the mint below
	// is a continuation of this device's session, not a new anonymous one,
	// and a blank row in the token list defeats the list's purpose.
	var label string
	hash := users.TokenHash(bearerToken(r))
	for _, tok := range u.Tokens {
		if tok.SHA256 == hash {
			label = tok.Label
			break
		}
	}
	if err := h.um.SetPassword(u.Username, req.Password); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	token, err := h.um.MintToken(u.Username, label)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "signedOutOthers": true})
}

// legacyUserRow adapts an account read through the users manager to the row
// the account DTO reads.
func legacyUserRow(u users.User) metadb.User {
	out := metadb.User{Username: u.Username, PasswordHash: u.PasswordHash, Role: u.Role,
		CreatedAt: u.CreatedAt, Disabled: u.Disabled, AccountExpiresAt: u.AccountExpiresAt,
		QuotaBytes: u.QuotaBytes, MaxDropBytes: u.MaxDropBytes,
		MaxDropTTLSeconds: u.MaxDropTTLSeconds, NoEmbed: u.NoEmbed,
		SourceRoots: u.SourceRoots, RecoveryCodesLeft: u.RecoveryCodesLeft()}
	if u.TwoFactor != nil {
		out.TOTPSecret = u.TwoFactor.Secret
		out.TOTPLastStep = u.TwoFactor.LastStep
		if !u.TwoFactor.ConfirmedAt.IsZero() {
			at := u.TwoFactor.ConfirmedAt
			out.TOTPConfirmedAt = &at
		}
	}
	return out
}
