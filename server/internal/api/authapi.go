package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"hyperdrop/server/internal/users"
)

// userOut is the sanitized user view for API responses — the password hash
// and token hashes never leave the server.
type userOut struct {
	Username           string     `json:"username"`
	Role               string     `json:"role"`
	CreatedAt          time.Time  `json:"createdAt"`
	Disabled           bool       `json:"disabled,omitempty"`
	AccountExpiresAt   *time.Time `json:"accountExpiresAt,omitempty"`
	QuotaBytes         int64      `json:"quotaBytes,omitempty"`
	MaxShareBytes      int64      `json:"maxShareBytes,omitempty"`
	MaxShareTTLSeconds int64      `json:"maxShareTTLSeconds,omitempty"`
	NoEmbed            bool       `json:"noEmbed,omitempty"`
	UsedBytes          int64      `json:"usedBytes"`
	ShareCount         int        `json:"shareCount"`
}

func (h *handler) toUserOut(u users.User) userOut {
	used, count := h.st.OwnerUsage(u.Username)
	return userOut{
		Username: u.Username, Role: u.Role, CreatedAt: u.CreatedAt,
		Disabled: u.Disabled, AccountExpiresAt: u.AccountExpiresAt,
		QuotaBytes: u.QuotaBytes, MaxShareBytes: u.MaxShareBytes,
		MaxShareTTLSeconds: u.MaxShareTTLSeconds, NoEmbed: u.NoEmbed,
		UsedBytes: used, ShareCount: count,
	}
}

// login exchanges username+password for a long-lived device token — the only
// time the raw token exists in a response. Per-IP lockout like the share
// password form (10 wrong guesses / 1 h → 12 h block).
func (h *handler) login(w http.ResponseWriter, r *http.Request) {
	ip, now := clientIP(r), time.Now()
	if _, blocked := h.loginLimit.blockedUntil(ip, now); blocked {
		writeError(w, http.StatusTooManyRequests, "too many failed logins from your address — try again later")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		// Label names the device in the token list (optional).
		Label string `json:"label"`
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
		h.loginLimit.fail(ip, now)
		if _, blocked := h.loginLimit.blockedUntil(ip, now); blocked {
			writeError(w, http.StatusTooManyRequests, "too many failed logins from your address — try again later")
			return
		}
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	h.loginLimit.success(ip)
	token, err := h.um.MintToken(u.Username, req.Label)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "user": h.toUserOut(u)})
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

// changeOwnPassword sets a new password — which revokes every token the user
// has, including the calling one — and returns a freshly minted replacement
// so the calling device stays signed in.
func (h *handler) changeOwnPassword(w http.ResponseWriter, r *http.Request) {
	u := reqUser(r)
	var req struct {
		Password string `json:"password"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil || json.Unmarshal(body, &req) != nil || req.Password == "" {
		writeError(w, http.StatusBadRequest, "password is required")
		return
	}
	if err := h.um.SetPassword(u.Username, req.Password); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	token, err := h.um.MintToken(u.Username, "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": token})
}
