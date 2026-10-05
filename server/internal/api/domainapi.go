package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/domain"
)

func (h *handler) domainOut() map[string]any {
	out := map[string]any{"domain": h.dom.Current(), "ip": h.dom.IP}
	// Diagnostics, both omitted when empty: per-subject certificate
	// lifecycle from CertMagic's events, and the NAT verdict of the boot
	// probe. Admin-only by the route, so the CA's raw error text is fine.
	if cs := h.dom.CertStatus(); len(cs) != 0 {
		out["certStatus"] = cs
	}
	if v := h.dom.NAT(); v != "" {
		out["nat"] = v
	}
	// What the router's 443 and 80 forwards reach, seen from outside.
	if p, ok := h.dom.Ports(); ok {
		out["ports"] = p
	}
	return out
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
		// Adopt skips the "does it already point here" pre-check. Needed when
		// the server sits behind NAT: the record resolves to the router's WAN
		// IP while this box knows only its LAN address, so the check compares
		// two things that are correctly different. ACME then proves it: the
		// certificate issues, or it does not.
		Adopt bool `json:"adopt,omitempty"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil || len(body) == 0 || json.Unmarshal(body, &req) != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	// Detached from the request context: a client disconnect mid-Set must
	// not half-apply the pipeline or masquerade as a DNS failure.
	set := h.dom.Set
	if req.Adopt {
		set = func(_ context.Context, d string) error { return h.dom.Adopt(d) }
	}
	var np *domain.ErrNotPointing
	apply := func() error { return set(context.WithoutCancel(r.Context()), req.Domain) }
	var applyErr error
	if h.ddns != nil {
		if strings.HasSuffix(strings.ToLower(strings.TrimSuffix(req.Domain, ".")), "."+ddns.Zone) {
			writeError(w, 400, "connect managed domains through account approval")
			return
		}
		applyErr = h.ddns.ChangeDomain(context.WithoutCancel(r.Context()), apply)
	} else {
		applyErr = apply()
	}
	switch err := applyErr; {
	case errors.Is(err, domain.ErrBadDomain):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, domain.ErrNoTLS):
		writeError(w, http.StatusConflict, err.Error())
	case errors.As(err, &np):
		writeError(w, http.StatusConflict, err.Error())
	case err != nil:
		writeRefusal(w, err)
	default:
		writeJSON(w, http.StatusOK, h.domainOut())
	}
}
