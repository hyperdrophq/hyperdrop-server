package api

import (
	"io"
	"net/http"
	"time"
)

// sharingPausedNow reports whether sharing with people is paused. A setting
// that cannot be read reads as paused, so a door built on it fails closed,
// and is logged once as noteSwitchRead logs it.
func (h *handler) sharingPausedNow() bool {
	paused, err := h.db.SharingPaused()
	if noteSwitchRead(err, &h.sharingPauseUnread, "sharing", "the pause", "sharing with people reads as paused") != nil {
		return true
	}
	return paused
}

// postSharingPause is POST /api/server/sharing-pause: an admin pauses
// sharing with people (metadb.PauseSharing) or resumes it, with the
// caller's step-up (currentPassword, and totp when the account has a second
// factor), and is answered the settings document. Pausing a paused server
// or resuming a running one changes nothing.
func (h *handler) postSharingPause(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Paused          *bool  `json:"paused"`
		CurrentPassword string `json:"currentPassword"`
		TOTP            string `json:"totp"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
	if err == nil {
		err = decodeRequest(body, &in)
	}
	if err != nil || in.Paused == nil {
		writeInvalidBody(w, err, `expected {"paused": true or false, "currentPassword": "...", "totp": "..."}`)
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, in.CurrentPassword, in.TOTP) {
		return
	}
	change := h.db.ResumeSharing
	if *in.Paused {
		change = h.db.PauseSharing
	}
	was := h.auditOn() && h.sharingPausedNow()
	if err := change(time.Now()); err != nil {
		writeRefusal(w, err)
		return
	}
	h.auditSharingPause(r, was, *in.Paused)
	writeJSON(w, http.StatusOK, h.settings())
}
