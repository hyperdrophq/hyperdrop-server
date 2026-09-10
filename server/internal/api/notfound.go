package api

import (
	"log"
	"net/http"
	"strings"
)

// brandedNotFoundWriter upgrades a route handler's ordinary 404 into the
// same finished page as the public catch-all, while leaving every successful
// response byte-for-byte alone. It lives INSIDE compressText at registration
// time: a missing /share page may then be compressed normally, instead of a
// wrapper outside the mux accidentally labelling an uncompressed page gzip.
//
// Only human-facing public routes opt into this wrapper. The status poll,
// anonymous upload endpoint, API, thumbnails and preview assets keep their
// machine-readable or asset-shaped failures.
type brandedNotFoundWriter struct {
	h        *handler
	w        http.ResponseWriter
	r        *http.Request
	wrote    bool
	replaced bool
}

func (w *brandedNotFoundWriter) Header() http.Header { return w.w.Header() }

func (w *brandedNotFoundWriter) WriteHeader(code int) {
	if w.wrote {
		return
	}
	w.wrote = true
	// A 404 that already declared a JSON body is meant for a machine:
	// writeErrorCode's error code is the answer, and burying it under the
	// branded page would hand a CLI a web page instead. Only a bare 404
	// becomes the page.
	if code == http.StatusNotFound && !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		w.replaced = true
		w.h.notFoundPage(w.w, w.r)
		return
	}
	w.w.WriteHeader(code)
}

func (w *brandedNotFoundWriter) Write(p []byte) (int, error) {
	if w.replaced {
		// net/http's http.NotFound writes "404 page not found" after setting
		// the status. Consume that stale body after replacing it.
		return len(p), nil
	}
	if !w.wrote {
		w.wrote = true
	}
	return w.w.Write(p)
}

// Unwrap lets http.ResponseController reach optional capabilities (notably
// Flush) on the real writer for successful streaming responses.
func (w *brandedNotFoundWriter) Unwrap() http.ResponseWriter { return w.w }

func (h *handler) brandedNotFound(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		next(&brandedNotFoundWriter{h: h, w: w, r: r}, r)
	}
}

// The public catch-all. It is deliberately self-contained: a missing path
// must not trigger more missing asset requests, and a custom-domain owner
// should get the same finished page as a free HyperDrop domain without any
// server-specific branding or information leaking into it.
var notFoundTmpl = page("not-found", "notfound.html")

func (h *handler) notFoundPage(w http.ResponseWriter, r *http.Request) {
	noIndex(w)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	if r.Method == http.MethodHead {
		return
	}
	if err := notFoundTmpl.Execute(w, nil); err != nil {
		log.Printf("404 page: %v", err)
	}
}
