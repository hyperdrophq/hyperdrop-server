package api

import "net/http"

// The server's front page, at / and /join. An invite names the server, and a
// recipient who clicks that address before reading the rest of the message
// lands here rather than on a 404: the page says where to get HyperDrop and
// how to join. An invite's own link is /join with the join code in the URL
// FRAGMENT, which the browser never sends: the page's script reads it,
// shows the sign-in and offers the hyperdrop://join link that fills the
// app's Join step, so the server serving the page never sees a password.
//
// Self-contained like the 404 page: no second request, no branding beyond
// HyperDrop's own, and nothing about this server but its canonical address.
var joinTmpl = page("join", "join.html")

type joinPageData struct {
	// The server's canonical origin (canonicalBase), what the recipient
	// types into the Join step.
	Server string
}

func (h *handler) joinPage(w http.ResponseWriter, r *http.Request) {
	tmpl := joinTmpl
	if r.Method == http.MethodHead {
		tmpl = nil
	}
	renderPage(w, 0, true, tmpl, joinPageData{Server: h.canonicalBase(r)})
}
