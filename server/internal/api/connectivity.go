package api

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"hyperdrop/server/internal/ddns"
)

func (h *handler) getConnectivity(w http.ResponseWriter, r *http.Request) {
	if h.ddns == nil {
		writeError(w, 503, "connectivity monitoring is unavailable")
		return
	}
	s := h.ddns.Store().Snapshot()
	writeJSON(w, 200, map[string]any{"serverID": h.st.ServerID(), "status": h.ddns.Connectivity(), "freeNamesUsed": boolInt(s.Name != "" || s.AssignedName != ""), "freeNamesLimit": 1, "renameAllowed": false, "hasCustomConfig": s.Custom != nil, "automaticMigration": h.st.ReadOnly() && s.Connectivity.Mode == "custom", "certStatus": h.dom.CertStatus()})
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (h *handler) putConnectivity(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Config   ddns.HTTPConfig `json:"config"`
		Password string          `json:"currentPassword"`
		TOTP     string          `json:"totp"`
	}
	if !decodeJSONBody(w, r, 128<<10, &in) {
		return
	}
	u := reqUser(r)
	if !h.requireCurrentPassword(w, u.Username, in.Password) {
		return
	}
	if h.verifySecondFactor(w, u.Username, in.TOTP) != nil {
		return
	}
	if h.ddns == nil {
		writeError(w, 503, "connectivity monitoring is unavailable")
		return
	}
	if err := h.ddns.ConfigureHTTP(in.Config); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	h.ddns.Start(context.Background())
	h.getConnectivity(w, r)
}

func (h *handler) checkConnectivity(w http.ResponseWriter, r *http.Request) {
	if h.ddns == nil {
		writeError(w, 503, "connectivity monitoring is unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	// Outcomes, including failed requests, are carried by the status and
	// activity response. Never turn a provider body into an API error.
	_ = h.ddns.CheckNow(ctx)
	h.getConnectivity(w, r)
}

func (h *handler) availableDDNS(w http.ResponseWriter, r *http.Request) {
	if h.ddns == nil {
		writeError(w, 503, "connectivity monitoring is unavailable")
		return
	}
	data, err := h.ddns.Available(r.Context(), r.URL.Query().Get("name"))
	if err != nil {
		writeError(w, 502, "free-name availability could not be checked")
		return
	}
	var answer map[string]any
	if json.Unmarshal(data, &answer) != nil {
		writeError(w, 502, "invalid availability response")
		return
	}
	s := h.ddns.Store().Snapshot()
	if s.Name != "" || s.AssignedName != "" {
		answer["claimable"] = map[string]any{"ok": false, "reason": "server-limit"}
	}
	writeJSON(w, 200, answer)
}
