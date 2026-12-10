package api

import (
	"net/http"
	"time"
)

// directoryRequest is the body of POST /api/login-providers/{id}/directory
// (postLoginDirectory).
type directoryRequest struct {
	Key    string `json:"key"`
	Active *bool  `json:"active"`
	// SignOut is how many accounts the administrator saw activating a
	// pushed directory sign out (directory.counts.signOut).
	SignOut *int `json:"signOut"`
	stepUpCreds
}

// notReadyMapping is the reason a directory step is refused for while the
// acting administrator is not one of the directory's own people.
const notReadyMapping = "mapping"

// directoryMapping refuses a directory step the acting administrator's own
// identity does not hold up: 409 provider-not-ready saying msg, with the
// reason "mapping".
func directoryMapping(msg string) error {
	return &refusal{status: http.StatusConflict, code: "provider-not-ready", msg: msg,
		extra: map[string]any{"reason": notReadyMapping}}
}

// postLoginDirectory is POST /api/login-providers/{id}/directory, an
// administrator's, answered with Cache-Control: no-store. An unknown login
// is 404. A login whose kind's directory is pushed over SCIM takes the push
// branch (pushDirectory). Otherwise, in order: a login whose kind's
// directory is pushed to the server, or one whose credentials read the
// directory, is 400 invalid whatever the body; a key is 400 invalid, since
// no kind takes one; any body but {"active": false} is 400 invalid; a login
// whose directory is none is 400 invalid. Then the step-up, and the
// directory goes to none (metadb.SetDirectoryState), the sign-ins the login
// made ending on a schedule again from now → 200 {"provider": <login>}. No
// unlock code: it narrows nobody's access.
func (h *handler) postLoginDirectory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req directoryRequest
	if !decodeJSONBody(w, r, 64<<10, &req) {
		return
	}
	id := r.PathValue("id")
	p, err := h.db.LoginProvider(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	k, ok := kindOf(p.Kind)
	if ok && k.directory == dirPush && k.scim {
		h.pushDirectory(w, r, p, req)
		return
	}
	switch {
	case !ok || k.directory != dirPull:
		writeRefusal(w, invalid(loginName(p)+" has no directory to change here."))
		return
	case k.rosterWithCredentials:
		writeRefusal(w, invalid(kindName(p)+"'s directory comes with the login's credentials."))
		return
	case req.Key != "":
		writeRefusal(w, invalid(kindName(p)+" takes no directory key."))
		return
	case req.Active == nil || *req.Active:
		writeRefusal(w, invalid(`Send {"active": false} to remove the directory.`))
		return
	case p.DirectoryState == "":
		writeRefusal(w, invalid(loginName(p)+" has no directory to remove."))
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	old := h.directoryOf(p).State
	if err := h.db.SetDirectoryState(id, "", time.Now()); err != nil {
		writeRefusal(w, err)
		return
	}
	h.logins.forget(id)
	h.auditLoginSetting(r, p, "directory", old, dirStateNone)
	h.writeLoginDirectory(w, id)
}

// writeLoginDirectory answers the login id as {"provider": <login>}, read
// again after the change.
func (h *handler) writeLoginDirectory(w http.ResponseWriter, id string) {
	p, err := h.db.LoginProvider(id)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	out, err := h.providerOut(p)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"provider": out})
}
