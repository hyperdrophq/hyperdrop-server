package api

import (
	"net/http"

	"hyperdrop/server/internal/ddns"
)

// The page a browser gets at any host but the two origins while the server's
// domain is a free name that does not serve it. Such a name resolves nowhere,
// or at a stranger's server when somebody else owns it, so no redirect goes
// there. The approval link is a capability (whoever opens it first can take
// the name into their account), so the page only says where the
// administrator finds it.
var addressPendingTmpl = page("address-pending", "addresspending.html")

type addressPendingData struct {
	// Domain is the free name's full address.
	Domain string
	Status ddns.NameStatus
}

// serveAddressPending answers a GET or HEAD with the page and reports true
// while domain, which the caller is about to redirect to, is a free name that
// does not serve this server; otherwise it writes nothing. The answer is a 503: the page goes away once the name is
// connected.
func (h *handler) serveAddressPending(w http.ResponseWriter, r *http.Request, domain string) bool {
	if h.ddns == nil || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		return false
	}
	data := addressPendingData{Domain: domain}
	if data.Status = h.ddns.NameStatus(data.Domain); data.Status == ddns.NameServes {
		return false
	}
	tmpl := addressPendingTmpl
	if r.Method == http.MethodHead {
		tmpl = nil
	}
	h.renderPage(w, unframed, http.StatusServiceUnavailable, true, tmpl, data)
	return true
}

// ServeAddressPending is the same page for port 80, whose redirect would lead
// to the same name.
func (s *Server) ServeAddressPending(w http.ResponseWriter, r *http.Request, domain string) bool {
	return s.h.serveAddressPending(w, r, domain)
}
