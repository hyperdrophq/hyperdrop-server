package api

import (
	"bytes"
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
		out["name"] = st.Name
		if st.Pending && st.Enrollment != nil {
			out["name"] = st.Name
			out["enrollment"] = map[string]any{"approvalURL": st.Enrollment.ApprovalURL, "expiresAt": st.Enrollment.ExpiresAt}
		}
		// A refused claim leaves nothing in the ddns state to attach a reason to,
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

	return out
}

func (h *handler) getDDNS(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, h.ddnsOut())
}

// putDDNS starts account approval, then adopts the domain after publication.
func (h *handler) putDDNS(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string `json:"name"`
		Replace bool   `json:"replace,omitempty"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil || len(body) == 0 || decodeNameRequest(body, &req) != nil {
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
	choose := h.ddns.Choose
	if req.Replace {
		choose = h.ddns.Replace
	}
	// Keep retries alive even when the first claim or publication fails.
	defer h.ddns.Start(context.Background())
	if err := choose(ctx, req.Name, h.fs.ServerID()); err != nil {
		var serviceErr *ddns.ServiceError
		if errors.As(err, &serviceErr) {
			if serviceErr.Code == "account-required" {
				writeJSON(w, http.StatusAccepted, h.ddnsOut())
				return
			}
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

	// Resume periodic address monitoring after connection.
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

// deleteDDNS disconnects DNS before forgetting its machine credential. It does not change the server's current domain; the product-level
// domain switch has already installed a replacement before calling this.
func (h *handler) deleteDDNS(w http.ResponseWriter, r *http.Request) {
	if h.ddns != nil {
		release := func() error { return h.ddns.Release(context.WithoutCancel(r.Context())) }
		if name := r.URL.Query().Get("pendingName"); name != "" {
			release = func() error { return h.ddns.CancelCandidate(context.WithoutCancel(r.Context()), name) }
		}
		if err := release(); err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		h.ddns.Start(context.Background())
	}
	writeJSON(w, http.StatusOK, map[string]any{"configured": false})
}

func decodeNameRequest(body []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return errors.New("invalid trailing JSON")
	}
	return nil
}
