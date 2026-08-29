package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"

	"hyperdrop/server/internal/ddns"
)

// The shape the names service issues: 5 to 32 characters of lowercase
// letters, digits and hyphens, never starting or ending with one, and never
// with two hyphens in a row. Checked here as well as there so a typo is
// refused before it costs a claim.
var ddnsName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{3,30})[a-z0-9]$`)

func validDDNSName(name string) bool {
	return ddnsName.MatchString(name) && !strings.Contains(name, "--")
}

func (h *handler) ddnsOut() map[string]any {
	out := map[string]any{"configured": false, "name": "", "fqdn": ""}
	if h.ddns == nil {
		return out
	}
	st := h.ddns.Store().Snapshot()
	if st.Name == "" {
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

// putDDNS adopts a free name: confirm the token with the service, persist
// the name only once that succeeds, adopt the name as the server's domain,
// then start the heartbeat that keeps the name from lapsing. The service
// call comes before both the persist and the domain adopt deliberately: a
// name persisted ahead of a bad token would leave the server reporting one
// it does not hold, and adopting a name whose records point somewhere else
// sends the server into an ACME attempt that cannot succeed.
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
	if !validDDNSName(req.Name) {
		writeError(w, http.StatusBadRequest,
			"name: use 5 to 32 characters of lowercase letters, digits and hyphens, no doubled hyphens")
		return
	}
	if req.Token == "" {
		writeError(w, http.StatusBadRequest, "token: required")
		return
	}
	if h.ddns == nil {
		writeError(w, http.StatusServiceUnavailable, "this server has no ddns updater")
		return
	}
	// Detached from the request context for the same reason PUT /api/domain
	// is: a client disconnect must not half-apply the sequence.
	if _, err := h.ddns.Adopt(context.WithoutCancel(r.Context()), req.Name, req.Token); err != nil {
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

// deleteDDNS gives the name up. It does not change the server's domain:
// links already issued keep working until the name lapses.
func (h *handler) deleteDDNS(w http.ResponseWriter, r *http.Request) {
	if h.ddns != nil {
		if err := h.ddns.Store().Clear(); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		h.ddns.Stop()
	}
	writeJSON(w, http.StatusOK, map[string]any{"configured": false})
}
