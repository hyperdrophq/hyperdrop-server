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

// Admin user management. v1 keeps exactly one admin (the built-in "admin"
// account): created users are always role "user", and the admin account
// itself can't be edited or deleted here.

func (h *handler) listUsers(w http.ResponseWriter, r *http.Request) {
	list, err := h.um.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]userOut, 0, len(list))
	for _, u := range list {
		out = append(out, h.toUserOut(u))
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

// userSettingsReq is the shared settings body for create and PATCH. Pointer
// fields: absent = leave unchanged (create treats absent as zero/off).
type userSettingsReq struct {
	QuotaBytes         *int64     `json:"quotaBytes"`
	MaxShareBytes      *int64     `json:"maxShareBytes"`
	MaxShareTTLSeconds *int64     `json:"maxShareTTLSeconds"`
	NoEmbed            *bool      `json:"noEmbed"`
	Disabled           *bool      `json:"disabled"`
	AccountExpiresAt   *time.Time `json:"accountExpiresAt"`
	ClearAccountExpiry bool       `json:"clearAccountExpiry"`
	SourceRoots        *[]string  `json:"sourceRoots"`
}

func (r userSettingsReq) settings() (users.Settings, error) {
	for name, v := range map[string]*int64{"quotaBytes": r.QuotaBytes,
		"maxShareBytes": r.MaxShareBytes, "maxShareTTLSeconds": r.MaxShareTTLSeconds} {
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
	return users.Settings{QuotaBytes: r.QuotaBytes, MaxShareBytes: r.MaxShareBytes,
		MaxShareTTLSeconds: r.MaxShareTTLSeconds, NoEmbed: r.NoEmbed, Disabled: r.Disabled,
		AccountExpiresAt: r.AccountExpiresAt, ClearAccountExpiry: r.ClearAccountExpiry,
		SourceRoots: r.SourceRoots}, nil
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
	// An account with no quota is not merely generous — an unset limit skips
	// the per-owner admission check entirely, so the only thing between that
	// account and a full disk is the system reserve floor. Creation therefore
	// refuses to guess: send a quota, or 0 to mean "no limit" deliberately.
	if req.QuotaBytes == nil {
		writeErrorCode(w, http.StatusBadRequest, "quota-required",
			"set a storage quota for this account (quotaBytes; send 0 for no limit)")
		return
	}
	s, err := req.settings()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	password, generated := req.Password, false
	if password == "" {
		password, generated = users.GeneratePassword(), true
	}
	u, err := h.um.Create(req.Username, password, users.RoleUser, s)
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
	out := map[string]any{"user": h.toUserOut(u)}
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
	writeJSON(w, http.StatusOK, h.toUserOut(u))
}

func (h *handler) updateUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == users.AdminName {
		writeError(w, http.StatusBadRequest, "the admin account cannot be modified here")
		return
	}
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
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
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
	out := map[string]any{"user": h.toUserOut(u)}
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

// deleteUser removes the account AND all its shares (blob GC as usual).
func (h *handler) deleteUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == users.AdminName {
		writeError(w, http.StatusBadRequest, "the admin account cannot be deleted")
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
