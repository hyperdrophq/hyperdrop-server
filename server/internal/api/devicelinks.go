package api

import (
	"net/http"
	"time"

	"hyperdrop/server/internal/metadb"
)

// The desktop's half of signing a phone in (metadb.MintDeviceLink has the
// link's life): the signed-in device mints a link under its password and
// code, renews its secret while the code is on screen, follows the phone's
// claim, and approves it with the number the phone shows or denies it.
// Every route reads and moves only links the CALLING token minted, so
// another device of the same account, like another account, gets
// device-link-invalid.

// freshDeviceAge is how long a device token must have been signed in before
// it may revoke another token (DELETE /api/me/tokens/{id}) or mint a device
// link. A password change that signs other devices out is outside the rule:
// it proves the password and code, and it is the owner's recovery path.
var freshDeviceAge = 24 * time.Hour

// callerToken is the calling token's own row, zero when the bearer names
// none of the account's tokens.
func (h *handler) callerToken(r *http.Request) metadb.Token {
	hash := metadb.TokenHash(bearerToken(r))
	for _, tok := range reqUser(r).Tokens {
		if tok.SHA256 == hash {
			return tok
		}
	}
	return metadb.Token{}
}

// tooNew reports whether tok has been signed in for less than freshDeviceAge.
func tooNew(tok metadb.Token) bool {
	return time.Since(tok.CreatedAt) < freshDeviceAge
}

// writeDeviceTooNew answers a request the fresh-device rule refuses.
func writeDeviceTooNew(w http.ResponseWriter) {
	writeErrorCode(w, http.StatusForbidden, "device-too-new",
		"This device signed in less than a day ago. Sign other devices out, or sign in a phone, from a device that has been signed in longer.")
}

// deviceLinkOut is a minted or renewed link: its raw secret is answered here
// once and never again.
type deviceLinkOut struct {
	ID           string    `json:"id"`
	Secret       string    `json:"secret"`
	ExpiresAt    time.Time `json:"expiresAt"`
	WindowEndsAt time.Time `json:"windowEndsAt"`
}

// mintDeviceLink starts a link from the calling token. The age check runs
// before the step-up, so a fresh token is refused without a password guess
// being checked or counted.
func (h *handler) mintDeviceLink(w http.ResponseWriter, r *http.Request) {
	tok := h.callerToken(r)
	if tooNew(tok) {
		writeDeviceTooNew(w)
		return
	}
	var req struct {
		CurrentPassword string `json:"currentPassword"`
		TOTP            string `json:"totp"`
	}
	if !decodeJSONBody(w, r, 4<<10, &req) {
		return
	}
	if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	link, secret, err := h.db.MintDeviceLink(reqUser(r).Username, tok.ID, clientIP(r), time.Now())
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, deviceLinkOut{ID: link.ID, Secret: secret,
		ExpiresAt: link.ExpiresAt, WindowEndsAt: link.WindowEndsAt})
}

// renewDeviceLink gives the calling token's unclaimed link a new secret.
func (h *handler) renewDeviceLink(w http.ResponseWriter, r *http.Request) {
	link, secret, err := h.db.RenewDeviceLink(reqUser(r).Username, h.callerToken(r).ID, r.PathValue("id"), time.Now())
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, deviceLinkOut{ID: link.ID, Secret: secret,
		ExpiresAt: link.ExpiresAt, WindowEndsAt: link.WindowEndsAt})
}

// deviceLinkStatus is what the desktop shows while it waits: the state and,
// once a phone claimed the link, the name and system it gave and whether it
// claimed from the desktop's own address.
func (h *handler) deviceLinkStatus(w http.ResponseWriter, r *http.Request) {
	link, err := h.db.DeviceLinkFor(reqUser(r).Username, h.callerToken(r).ID, r.PathValue("id"), time.Now())
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		State       string    `json:"state"`
		ExpiresAt   time.Time `json:"expiresAt"`
		Label       string    `json:"label,omitempty"`
		Platform    string    `json:"platform,omitempty"`
		SameNetwork bool      `json:"sameNetwork,omitempty"`
	}{link.State, link.ExpiresAt, link.ClaimLabel, link.ClaimPlatform, link.ClaimSameAddr})
}

// approveDeviceLink approves the calling token's claimed link with the
// number the phone shows; another number burns it.
func (h *handler) approveDeviceLink(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Number int `json:"number"`
	}
	if !decodeJSONBody(w, r, 4<<10, &req) {
		return
	}
	if err := h.db.ApproveDeviceLink(reqUser(r).Username, h.callerToken(r).ID, r.PathValue("id"), req.Number, time.Now()); err != nil {
		writeRefusal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// denyDeviceLink burns the calling token's link in any state before spent.
func (h *handler) denyDeviceLink(w http.ResponseWriter, r *http.Request) {
	if err := h.db.BurnDeviceLink(reqUser(r).Username, h.callerToken(r).ID, r.PathValue("id")); err != nil {
		writeRefusal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
