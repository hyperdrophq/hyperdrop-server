package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"hyperdrop/server/internal/ddns"
)

func (h *handler) ddnsOut() map[string]any {
	out := map[string]any{"configured": false, "name": "", "fqdn": ""}
	if h.ddns == nil {
		return out
	}
	st := h.ddns.Store().Snapshot()
	if st.Name == "" || st.Pending {
		// A refused claim leaves nothing on the store to attach a reason to,
		// so this is the only channel it has: on the Synology path the user
		// reads this from Package Center, never from the app.
		if reason := h.ddns.LastClaimError(); reason != "" {
			out["lastClaimError"] = reason
		}
		return out
	}
	out["configured"] = true
	out["name"] = st.Name
	out["fqdn"] = ddns.FQDN(st.Name)
	out["lastUpdate"] = st.LastUpdate
	out["lastIP"] = st.LastIP
	out["lastError"] = st.LastError
	out["expiresAt"] = st.ExpiresAt
	return out
}

func (h *handler) getDDNS(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, h.ddnsOut())
}

// exportDDNSRecoveryToken is the deliberately narrow escape hatch for a
// server (notably a Synology package) that claimed its free name itself. GET
// /api/ddns stays sanitized forever; this separate POST requires step-up
// authentication so a stolen device bearer cannot also steal the credential
// that moves the server's public address.
func (h *handler) exportDDNSRecoveryToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"currentPassword"`
		TOTP            string `json:"totp"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil || len(body) == 0 || json.Unmarshal(body, &req) != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	u := reqUser(r)
	if !h.requireCurrentPassword(w, u.Username, req.CurrentPassword) {
		return
	}
	if err := h.verifySecondFactor(w, u.Username, req.TOTP); err != nil {
		return
	}
	if h.ddns == nil {
		writeError(w, http.StatusNotFound, "this server has no free domain")
		return
	}
	st := h.ddns.Store().Snapshot()
	if st.Name == "" || st.Token == "" {
		writeError(w, http.StatusNotFound, "this server has no free domain")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name": st.Name, "fqdn": ddns.FQDN(st.Name), "token": st.Token,
	})
}

// putDDNS gives the server a free name. A token adopts a name claimed
// elsewhere: confirm it with the service, persist the name only once that
// succeeds, adopt it as the server's domain, then start the heartbeat that
// keeps the name from lapsing. The service call comes before both the
// persist and the domain adopt deliberately: a name persisted ahead of a
// bad token would leave the server reporting one it does not hold, and
// adopting a name whose records point somewhere else sends the server into
// an ACME attempt that cannot succeed.
//
// No token means claim the name for this install instead: the Synology
// path has no app to hold a token, only DSM's own install wizard, so the
// server must be able to ask the names service for itself.
func (h *handler) putDDNS(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name  string `json:"name"`
		Token string `json:"token"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil || len(body) == 0 || json.Unmarshal(body, &req) != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !ddns.ValidName(req.Name) {
		writeError(w, http.StatusBadRequest,
			"name: use 5 to 32 characters of lowercase letters, digits and hyphens, no doubled hyphens")
		return
	}
	if h.ddns == nil {
		writeError(w, http.StatusServiceUnavailable, "this server has no ddns updater")
		return
	}
	// Detached from the request context for the same reason PUT /api/domain
	// is: a client disconnect must not half-apply the sequence.
	ctx := context.WithoutCancel(r.Context())
	if req.Token == "" {
		if err := h.ddns.Choose(ctx, req.Name, h.st.ServerID()); err != nil {
			var serviceErr *ddns.ServiceError
			if errors.As(err, &serviceErr) {
				status := http.StatusServiceUnavailable
				if errors.Is(err, ddns.ErrClaimRateLimited) {
					status = http.StatusTooManyRequests
				}
				writeJSON(w, status, serviceErr)
				return
			}
			if errors.Is(err, ddns.ErrNamePermanent) {
				writeErrorCode(w, http.StatusConflict, "name-permanent", err.Error())
				return
			}
			writeError(w, claimErrorStatus(err), err.Error())
			return
		}
	} else if _, err := h.ddns.Adopt(ctx, req.Name, req.Token); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if h.dom != nil {
		if err := h.dom.Adopt(ddns.FQDN(req.Name)); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	// The heartbeat keeps the name from lapsing after 60 days of silence;
	// a restart is not the only moment it must be running. A no-op if the
	// loop is already running (a PUT that only changes the token, say).
	h.ddns.Start(context.Background())
	writeJSON(w, http.StatusOK, h.ddnsOut())
}

// claimErrorStatus maps a refusal from Updater.Choose to the status code that
// carries its reason: 409 for a name somebody else holds, 422 for a shape
// or policy refusal, 429 for the per-address rate limit. Anything else
// (a network failure, an unreadable answer) is 502: the service itself did
// not refuse, it could not be reached or understood.
func claimErrorStatus(err error) int {
	switch {
	case errors.Is(err, ddns.ErrNameTaken):
		return http.StatusConflict
	case errors.Is(err, ddns.ErrNameRefused):
		return http.StatusUnprocessableEntity
	case errors.Is(err, ddns.ErrClaimRateLimited):
		return http.StatusTooManyRequests
	default:
		return http.StatusBadGateway
	}
}

// deleteDDNS returns the name to the public pool before forgetting its local
// token. It does not change the server's current domain; the product-level
// domain switch has already installed a replacement before calling this.
func (h *handler) deleteDDNS(w http.ResponseWriter, r *http.Request) {
	if h.ddns != nil {
		if err := h.ddns.Release(context.WithoutCancel(r.Context())); err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		h.ddns.Stop()
	}
	writeJSON(w, http.StatusOK, map[string]any{"configured": false})
}
