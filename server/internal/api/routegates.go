package api

import (
	"net/http"

	"hyperdrop/server/internal/sharefs"
)

// The named gate combinations the route table is built from.
//
// One name per combination rather than the middleware composed by hand at
// every line (`h.auth(refuseReadOnly(h.fs, h.upload))`), because hand
// composition is all opt-in: nothing there says which combination a route
// ought to have, so the only thing standing between a new route and a write
// accepted on a frozen server is the author remembering to type
// `refuseReadOnly`. These names say what a route IS, and
// `routegates_test.go` walks the finished mux and refuses a mutating route
// that never passed through the read-only gate, so forgetting is a red test
// rather than a silent hole.
//
// The axes:
//   - auth/admin: who may call it.
//   - refuseReadOnly: refused while the file layer is frozen, because a
//     frozen volume must not change under the operation that froze it.
//   - compressText: negotiated gzip on a JSON answer.
//   - ddnsOnly: a route that exists only where the address updater runs.

// read is a signed-in GET whose JSON body is worth compressing.
func (h *handler) read(next http.HandlerFunc) http.Handler {
	return h.auth(compressText(next))
}

// adminRead is an admin-only GET whose JSON body is worth compressing.
func (h *handler) adminRead(next http.HandlerFunc) http.Handler {
	return h.admin(compressText(next))
}

// write is a signed-in mutation: refused while frozen.
func (h *handler) write(next http.HandlerFunc) http.Handler {
	return h.auth(refuseReadOnly(h.fs, next))
}

// adminWrite is an admin-only mutation.
func (h *handler) adminWrite(next http.HandlerFunc) http.Handler {
	return h.admin(refuseReadOnly(h.fs, next))
}

// anonWrite is the server's ONE anonymous write path: a stranger uploading
// into an inbox. Auth here is the request id plus the password cookie,
// checked inside the handler, so this wears the write gate without the bearer
// one. Deliberately a method like the rest, so the route table reads uniformly
// and this route's absence of auth is a named thing rather than a bare call.
func (h *handler) anonWrite(next http.HandlerFunc) http.HandlerFunc {
	return refuseReadOnly(h.fs, next)
}

// ddnsOnly is the gate for a route that exists only on a server running
// the address updater: 503 ddns-unavailable anywhere else, so the handler
// behind it always has one.
func (h *handler) ddnsOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.ddns == nil {
			writeErrorCode(w, http.StatusServiceUnavailable, "ddns-unavailable",
				"connectivity monitoring is unavailable")
			return
		}
		next(w, r)
	}
}

// refuseReadOnly answers 409 read-only while the file layer is frozen and
// passes the request on otherwise. It is the one place the freeze meets a
// request, so the code and the message have a single spelling.
func refuseReadOnly(fs *sharefs.FS, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if fs.ReadOnly() {
			writeErrorCode(w, http.StatusConflict, "read-only",
				"this server is not accepting changes right now")
			return
		}
		next(w, r)
	}
}
