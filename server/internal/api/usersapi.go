package api

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"

	"hyperdrop/server/internal/linked"
	"hyperdrop/server/internal/metadb"
)

// Admin user management. Two roles exist, "admin" and "user", and both are
// set at creation and editable afterwards. The one rule is that an admin
// cannot lock themselves out through the API: demoting, disabling, expiring
// or deleting the CALLER's own account is refused (403 self-target), which
// is what keeps every server holding at least one active admin, the caller
// being one.

func (h *handler) listUsers(w http.ResponseWriter, r *http.Request) {
	list, err := h.db.Users()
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
	// ConfirmRevoke accepts the revoke a narrower allowlist (or a demotion)
	// causes on the account's existing linked drops; without it such an
	// edit is refused 409 revokes-drops with the list of what would be lost.
	ConfirmRevoke bool `json:"confirmRevoke"`
}

// errBadRole is the 400 a role outside the two known ones earns.
var errBadRole = errors.New("role must be \"admin\" or \"user\"")

// errHiddenGrant is the 400 an allowlist entry naming a hidden folder earns.
var errHiddenGrant = errors.New("sourceRoots entry names a hidden folder")

func (r userSettingsReq) settings() (metadb.Settings, error) {
	if r.Role != nil && !metadb.ValidRole(*r.Role) {
		return metadb.Settings{}, errBadRole
	}
	for name, v := range map[string]*int64{"quotaBytes": r.QuotaBytes,
		"maxDropBytes": r.MaxDropBytes, "maxDropTTLSeconds": r.MaxDropTTLSeconds} {
		if v != nil && *v < 0 {
			return metadb.Settings{}, errors.New("negative " + name)
		}
	}
	if r.SourceRoots != nil {
		for _, rel := range *r.SourceRoots {
			if !linked.ValidRel(rel) {
				return metadb.Settings{}, errors.New("sourceRoots entry " + strconv.Quote(rel) + " is not a root-relative path")
			}
			if linked.Hidden(rel) {
				return metadb.Settings{}, errHiddenGrant
			}
		}
	}
	return metadb.Settings{QuotaBytes: r.QuotaBytes, MaxDropBytes: r.MaxDropBytes,
		MaxDropTTLSeconds: r.MaxDropTTLSeconds, NoEmbed: r.NoEmbed, Disabled: r.Disabled,
		AccountExpiresAt: r.AccountExpiresAt, ClearAccountExpiry: r.ClearAccountExpiry,
		SourceRoots: r.SourceRoots, Role: r.Role}, nil
}

// locksOutCaller reports whether a PATCH aimed at the caller's own account
// would take its admin access away: a demotion, a suspension, or an expiry
// (a future one included, since the moment it lands there would be no admin
// left to undo it). Clearing an expiry and every limit stay allowed.
func locksOutCaller(req userSettingsReq) bool {
	return (req.Role != nil && *req.Role != metadb.RoleAdmin) ||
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
	role := metadb.RoleUser
	if req.Role != nil {
		role = *req.Role
	}
	if !metadb.ValidRole(role) {
		writeErrorCode(w, http.StatusBadRequest, "bad-role", errBadRole.Error())
		return
	}
	// A user with no quota is not merely generous: an unset limit skips the
	// per-owner admission check entirely, so the only thing between that
	// account and a full disk is the system reserve floor. Creation therefore
	// refuses to guess: send a quota, or 0 to mean "no limit" deliberately.
	// An admin is trusted with the disk already (no create rate limit, every
	// server root), so an absent quota there means no limit.
	if req.QuotaBytes == nil && role == metadb.RoleUser {
		writeErrorCode(w, http.StatusBadRequest, "quota-required",
			"set a storage quota for this account (quotaBytes; send 0 for no limit)")
		return
	}
	s, err := req.settings()
	if errors.Is(err, errHiddenGrant) {
		writeErrorCode(w, http.StatusBadRequest, "bad-source", err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.Role = nil
	password, generated := req.Password, false
	if password == "" {
		password, generated = metadb.GeneratePassword(), true
	}
	u, err := h.db.CreateUser(req.Username, password, role, s)
	switch {
	case errors.Is(err, metadb.ErrBadName):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case errors.Is(err, metadb.ErrExists):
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
	u, err := h.db.User(r.PathValue("name"))
	if errors.Is(err, metadb.ErrUserNotFound) {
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
	if errors.Is(err, errHiddenGrant) {
		writeErrorCode(w, http.StatusBadRequest, "bad-source", err.Error())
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
	current, err := h.db.User(name)
	if errors.Is(err, metadb.ErrUserNotFound) {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	flips, losses, err := h.sourceAccessChanges(current, s)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(losses) > 0 && !req.ConfirmRevoke {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "this change takes folders away that the account has already shared; confirm to unpublish them",
			"code":  "revokes-drops", "drops": losses})
		return
	}
	u, err := h.db.UpdateUserAccess(name, s, flips)
	if errors.Is(err, metadb.ErrUserNotFound) {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]any{"user": h.toUserOut(u)}
	if req.ResetPassword {
		password := metadb.GeneratePassword()
		if err := h.db.SetPassword(name, password); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		out["password"] = password
	} else if req.Password != "" {
		if err := h.db.SetPassword(name, req.Password); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// deleteUser removes the account AND all its drops, bytes included.
func (h *handler) deleteUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == reqUser(r).Username {
		writeSelfTarget(w)
		return
	}
	if _, err := h.db.User(name); errors.Is(err, metadb.ErrUserNotFound) {
		writeError(w, http.StatusNotFound, "user not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// The drops go first: an account that still owns one cannot be
	// deleted at all.
	if err := h.deleteUserDrops(name); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := h.db.DeleteUser(name); errors.Is(err, metadb.ErrConflict) {
		writeErrorCode(w, http.StatusConflict, "user-has-drops",
			"this account still owns drops")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// deleteUserDrops removes every drop the account owns, ordinary ones and
// catches alike, rows before bytes. Each pass re-reads the first page, so
// the loop shortens by a page per round and needs no cursor.
func (h *handler) deleteUserDrops(name string) error {
	for _, kind := range []string{"", kindCatch} {
		for {
			page, err := h.db.List(metadb.ListQuery{Owner: name, Kind: kind, MaxFiles: 1})
			if err != nil {
				return err
			}
			if len(page.Drops) == 0 {
				break
			}
			for _, d := range page.Drops {
				if err := h.db.DeleteDrop(d.ID); err != nil && !errors.Is(err, metadb.ErrNotFound) {
					return err
				}
				// The rows are gone, so the drop is gone; a directory left
				// behind is the boot orphan pass's to remove.
				if err := h.fs.RemoveDrop(d.ID); err != nil {
					log.Printf("delete user %s: removing drop %s: %v", name, d.ID, err)
				}
			}
		}
	}
	return nil
}
