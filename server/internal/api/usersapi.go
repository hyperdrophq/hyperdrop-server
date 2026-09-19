package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/users"
)

// Admin user management. Two roles exist, "admin" and "user", and both are
// set at creation and editable afterwards. The one rule is that an admin
// cannot lock themselves out through the API: demoting, disabling, expiring
// or deleting the CALLER's own account is refused (403 self-target), which
// is what keeps every server holding at least one active admin, the caller
// being one.

func (h *handler) listUsers(w http.ResponseWriter, r *http.Request) {
	list, err := h.um.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]userOut, 0, len(list))
	for _, u := range list {
		out = append(out, h.toUserOut(legacyUserRow(u)))
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

// userSettingsReq is the shared settings body for create and PATCH. Pointer
// fields: absent = leave unchanged (create treats absent as zero/off).
type userSettingsReq struct {
	QuotaBytes         *int64     `json:"quotaBytes"`
	MaxDropBytes       *int64     `json:"maxDropBytes"`
	MaxDropTTLSeconds  *int64     `json:"maxDropTTLSeconds"`
	NoEmbed            *bool      `json:"noEmbed"`
	Disabled           *bool      `json:"disabled"`
	AccountExpiresAt   *time.Time `json:"accountExpiresAt"`
	ClearAccountExpiry bool       `json:"clearAccountExpiry"`
	SourceRoots        *[]string  `json:"sourceRoots"`
	// Role is "admin" or "user"; absent leaves it unchanged (create reads
	// absent as "user").
	Role *string `json:"role"`
}

// errBadRole is the 400 a role outside the two known ones earns.
var errBadRole = errors.New("role must be \"admin\" or \"user\"")

func (r userSettingsReq) settings() (users.Settings, error) {
	if r.Role != nil && !users.ValidRole(*r.Role) {
		return users.Settings{}, errBadRole
	}
	for name, v := range map[string]*int64{"quotaBytes": r.QuotaBytes,
		"maxDropBytes": r.MaxDropBytes, "maxDropTTLSeconds": r.MaxDropTTLSeconds} {
		if v != nil && *v < 0 {
			return users.Settings{}, errors.New("negative " + name)
		}
	}
	if r.SourceRoots != nil {
		for _, rel := range *r.SourceRoots {
			if !linked.ValidRel(rel) {
				return users.Settings{}, errors.New("sourceRoots entry " + strconv.Quote(rel) + " is not a root-relative path")
			}
		}
	}
	return users.Settings{QuotaBytes: r.QuotaBytes, MaxDropBytes: r.MaxDropBytes,
		MaxDropTTLSeconds: r.MaxDropTTLSeconds, NoEmbed: r.NoEmbed, Disabled: r.Disabled,
		AccountExpiresAt: r.AccountExpiresAt, ClearAccountExpiry: r.ClearAccountExpiry,
		SourceRoots: r.SourceRoots, Role: r.Role}, nil
}

// locksOutCaller reports whether a PATCH aimed at the caller's own account
// would take its admin access away: a demotion, a suspension, or an expiry
// (a future one included, since the moment it lands there would be no admin
// left to undo it). Clearing an expiry and every limit stay allowed.
func locksOutCaller(req userSettingsReq) bool {
	return (req.Role != nil && *req.Role != users.RoleAdmin) ||
		(req.Disabled != nil && *req.Disabled) ||
		req.AccountExpiresAt != nil
}

// writeSelfTarget is the refusal for an admin aiming a lock-out at their own
// account. Coded, so a client can tell it from a plain permission refusal.
func writeSelfTarget(w http.ResponseWriter) {
	writeErrorCode(w, http.StatusForbidden, "self-target",
		"you cannot demote, suspend, expire or delete your own account; ask another admin")
}

func (h *handler) createUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		// Password "" = the server generates one and returns it once.
		Password string `json:"password"`
		userSettingsReq
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil || json.Unmarshal(body, &req) != nil || req.Username == "" {
		writeError(w, http.StatusBadRequest, "username is required")
		return
	}
	role := users.RoleUser
	if req.Role != nil {
		role = *req.Role
	}
	if !users.ValidRole(role) {
		writeErrorCode(w, http.StatusBadRequest, "bad-role", errBadRole.Error())
		return
	}
	// A user with no quota is not merely generous: an unset limit skips the
	// per-owner admission check entirely, so the only thing between that
	// account and a full disk is the system reserve floor. Creation therefore
	// refuses to guess: send a quota, or 0 to mean "no limit" deliberately.
	// An admin is trusted with the disk already (no create rate limit, every
	// server root), so an absent quota there means no limit.
	if req.QuotaBytes == nil && role == users.RoleUser {
		writeErrorCode(w, http.StatusBadRequest, "quota-required",
			"set a storage quota for this account (quotaBytes; send 0 for no limit)")
		return
	}
	s, err := req.settings()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.Role = nil
	password, generated := req.Password, false
	if password == "" {
		password, generated = users.GeneratePassword(), true
	}
	u, err := h.um.Create(req.Username, password, role, s)
	switch {
	case errors.Is(err, users.ErrBadName):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case errors.Is(err, users.ErrExists):
		writeError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]any{"user": h.toUserOut(legacyUserRow(u))}
	if generated {
		out["password"] = password
	}
	writeJSON(w, http.StatusCreated, out)
}

func (h *handler) getUser(w http.ResponseWriter, r *http.Request) {
	u, err := h.um.Get(r.PathValue("name"))
	if errors.Is(err, users.ErrUserNotFound) {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, h.toUserOut(legacyUserRow(u)))
}

func (h *handler) updateUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req struct {
		userSettingsReq
		// ResetPassword: mint a new generated password (returned once) and
		// revoke every device token the user has.
		ResetPassword bool `json:"resetPassword"`
		// Password non-empty: set exactly this password instead of a
		// generated one, with the same token revocation. It is never echoed
		// back; the caller already holds it.
		Password string `json:"password"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil || json.Unmarshal(body, &req) != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.ResetPassword && req.Password != "" {
		writeError(w, http.StatusBadRequest, "send either resetPassword or password, not both")
		return
	}
	s, err := req.settings()
	if errors.Is(err, errBadRole) {
		writeErrorCode(w, http.StatusBadRequest, "bad-role", err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if name == reqUser(r).Username && locksOutCaller(req.userSettingsReq) {
		writeSelfTarget(w)
		return
	}
	u, err := h.um.Update(name, s)
	if errors.Is(err, users.ErrUserNotFound) {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]any{"user": h.toUserOut(legacyUserRow(u))}
	if req.ResetPassword {
		password := users.GeneratePassword()
		if err := h.um.SetPassword(name, password); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		out["password"] = password
	} else if req.Password != "" {
		if err := h.um.SetPassword(name, req.Password); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// deleteUser removes the account AND all its drops (blob GC as usual).
func (h *handler) deleteUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == reqUser(r).Username {
		writeSelfTarget(w)
		return
	}
	if _, err := h.um.Get(name); errors.Is(err, users.ErrUserNotFound) {
		writeError(w, http.StatusNotFound, "user not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, id := range h.st.IDsOwnedBy(name) {
		if err := h.st.Delete(id); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if err := h.um.Delete(name); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
