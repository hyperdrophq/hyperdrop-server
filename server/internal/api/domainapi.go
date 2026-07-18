package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"hyperdrop/server/internal/domain"
)

func (h *handler) domainOut() map[string]string {
	return map[string]string{"domain": h.dom.Current(), "ip": h.dom.IP}
}

func (h *handler) getDomain(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, h.domainOut())
}

// putDomain configures the server's custom domain at runtime: validate,
// require the domain to already resolve to this server (protects the ACME
// rate limit), persist, and start certificate management.
func (h *handler) putDomain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain string `json:"domain"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil || len(body) == 0 || json.Unmarshal(body, &req) != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	// Detached from the request context: a client disconnect mid-Set must
	// not half-apply the pipeline or masquerade as a DNS failure.
	var np *domain.ErrNotPointing
	switch err := h.dom.Set(context.WithoutCancel(r.Context()), req.Domain); {
	case errors.Is(err, domain.ErrBadDomain):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, domain.ErrNoTLS):
		writeError(w, http.StatusConflict, err.Error())
	case errors.As(err, &np):
		writeError(w, http.StatusConflict, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		writeJSON(w, http.StatusOK, h.domainOut())
	}
}

func (h *handler) deleteDomain(w http.ResponseWriter, r *http.Request) {
	if err := h.dom.Remove(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
