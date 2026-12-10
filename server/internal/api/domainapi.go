package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/ddns"
	"hyperdrop/server/internal/domain"
)

func (h *handler) domainOut() map[string]any {
	out := map[string]any{"domain": h.dom.Current(), "ip": h.dom.IP}
	// Diagnostics, both omitted when empty: per-subject certificate
	// lifecycle from CertMagic's events, and the NAT verdict of the boot
	// probe. Admin-only by the route, so the CA's raw error text is fine.
	if cs := h.currentCertStatus(); len(cs) != 0 {
		out["certStatus"] = cs
	}
	if v := h.dom.NAT(); v != "" {
		out["nat"] = v
	}
	// Behind a router the server has no address of its own to report, so it
	// says so and names the public address it was seen leaving from, which
	// is what a domain's records carry.
	if h.dom.BehindNAT {
		out["behindNAT"] = true
		if ip := h.dom.PublicIP(); ip != "" {
			out["publicIP"] = ip
		}
	}
	// What the router's 443 and 80 forwards reach, seen from outside.
	if p, ok := h.dom.Ports(); ok {
		out["ports"] = p
	}
	if f := h.forwardsOut(); len(f) != 0 {
		out["forwards"] = f
	}
	return out
}

// forwardOut is one old address in GET /api/domain: a domain whose hosts
// still answer and redirect to the current one. It never carries a free
// name's token.
type forwardOut struct {
	Domain string `json:"domain"`
	// Kind is "own" or "free".
	Kind string `json:"kind"`
	// Since is when the server left the address, in Unix seconds.
	Since int64 `json:"since"`
	// State is "forwarding", "waiting" (an own domain whose records no
	// longer point here, or whose certificate keeps failing) or "failing" (a
	// free name whose update the names service refuses for now); Detail says
	// why for the last two.
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
	// Certificate is the old domain's certificate, absent while nothing was
	// recorded for it.
	Certificate *domain.CertState `json:"certificate,omitempty"`
}

// forwardsOut lists the server's old address. It is a list on the wire; the
// server keeps one.
func (h *handler) forwardsOut() []forwardOut {
	if h.ddns == nil || h.ddns.Forwards == nil {
		return nil
	}
	certs := h.dom.CertStatus()
	var out []forwardOut
	for _, e := range h.ddns.Forwards.Forwarding(h.dom.Current()) {
		f := forwardOut{Domain: e.Domain, Kind: e.Kind, Since: e.Since, State: e.State, Detail: e.Detail}
		if cs, ok := certs[e.Domain]; ok {
			f.Certificate = &cs
		}
		out = append(out, f)
	}
	return out
}

// deleteForward stops forwarding from the server's old address. It takes no
// step-up, as clearing a free name the server no longer serves takes none:
// it moves nothing the server serves. It runs in order with the address
// changes and is not one, so a change waiting on DSM stays.
func (h *handler) deleteForward(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSuffix(strings.ToLower(r.PathValue("domain")), ".")
	var err error = ddns.ErrNotForwarding
	if h.ddns != nil && domain.Valid(name) {
		h.addressChange(func() bool {
			err = h.ddns.EndForward(context.WithoutCancel(r.Context()), name)
			return false
		})
	}
	switch {
	case errors.Is(err, ddns.ErrNotForwarding):
		writeErrorCode(w, http.StatusNotFound, "not-forwarding", err.Error())
	case errors.Is(err, ddns.ErrNamesUnreachable):
		writeErrorCode(w, http.StatusBadGateway, "names-unreachable",
			"the free name could not be disconnected, so it still forwards: "+err.Error())
	case err != nil:
		// The forwards file did not take the write: a failure of this
		// server's own storage, answered as every such failure is.
		writeRefusal(w, err)
	default:
		writeJSON(w, http.StatusOK, h.domainOut())
	}
}

// currentCertStatus is the certificate state of the names this server is
// reached by now: the current domain, its file origin and the IP. An old
// address's certificate is reported with the old address, so its failure
// never reads as the current domain's.
func (h *handler) currentCertStatus() map[string]domain.CertState {
	all := h.dom.CertStatus()
	if len(all) == 0 {
		return nil
	}
	current := h.dom.Current()
	out := map[string]domain.CertState{}
	for subject, st := range all {
		if subject == current || (current != "" && subject == ShareHost(current)) || net.ParseIP(subject) != nil {
			out[subject] = st
		}
	}
	return out
}

// addressChange runs change, one of the app's address changes, through the
// deployment's hook when it has one.
func (h *handler) addressChange(change func() bool) {
	if h.dep.AddressChange == nil {
		change()
		return
	}
	h.dep.AddressChange(change)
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
		// The caller's step-up (stepUpCreds), which every PUT requires.
		stepUpCreds
	}
	if !decodeJSONBody(w, r, 1<<16, &req) {
		return
	}
	// Detached from the request context: a client disconnect mid-Set must
	// not half-apply the pipeline or masquerade as a DNS failure.
	set := h.dom.Set
	if req.Adopt {
		set = func(_ context.Context, d string) error { return h.dom.Adopt(d) }
	}
	apply := func() error { return set(context.WithoutCancel(r.Context()), req.Domain) }
	var applyErr error
	var was string
	if h.auditOn() {
		was = h.dom.Current()
	}
	if h.ddns != nil && ddns.InFreeZone(strings.ToLower(strings.TrimSuffix(req.Domain, "."))) {
		writeError(w, 400, "a hyperdrop.link name is connected through your HyperDrop account: choose it as a free address (PUT /api/ddns), not as a domain of your own")
		return
	}
	// Adopting moves every link and the certificate onto a name nothing has
	// shown resolves to this server, so it takes the caller's own password
	// (and code), the step-up PUT /api/connectivity takes: a bearer token
	// alone must not be able to point the server at a name its holder
	// controls. Checked before anything is applied.
	if req.Adopt && !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
		return
	}
	// Without Adopt the step-up is checked only after the domain is known to
	// be valid and to point here, so a code is not spent on a request that
	// would be refused anyway.
	if !req.Adopt {
		if err := h.dom.CheckPointsHere(r.Context(), req.Domain); err != nil {
			writeDomainError(w, err)
			return
		}
		if !h.requireCurrentPasswordAndCode(w, r, req.CurrentPassword, req.TOTP) {
			return
		}
	}
	h.addressChange(func() bool {
		if h.ddns != nil {
			applyErr = h.ddns.ChangeDomain(context.WithoutCancel(r.Context()), apply)
		} else {
			applyErr = apply()
		}
		return applyErr == nil
	})
	if applyErr != nil {
		writeDomainError(w, applyErr)
		return
	}
	if h.auditOn() {
		h.audit(r, auditlog.ActDomainChanged, auditWhat{
			Detail: auditlog.SettingChanged{Field: "domain", Old: was, New: h.dom.Current()}})
	}
	writeJSON(w, http.StatusOK, h.domainOut())
}

// writeDomainError maps a domain.Manager refusal to its response.
func writeDomainError(w http.ResponseWriter, err error) {
	var np *domain.ErrNotPointing
	switch {
	case errors.Is(err, domain.ErrBadDomain):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, domain.ErrNoTLS), errors.Is(err, domain.ErrBehindRouter), errors.As(err, &np):
		writeError(w, http.StatusConflict, err.Error())
	default:
		writeRefusal(w, err)
	}
}
