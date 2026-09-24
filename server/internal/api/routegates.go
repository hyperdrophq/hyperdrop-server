package api

import "net/http"

// The named gate combinations the route table is built from.
//
// One name per combination rather than the middleware composed by hand at
// every line (`h.auth(refuseReadOnly(h.fs, h.upload))`), because hand
// composition is all opt-in: nothing there says which combination a route
// ought to have, so the only thing standing between a new route and a write
// accepted on a server frozen mid-cutover is the author remembering to type
// `refuseReadOnly`. These names say what a route IS, and
// `routegates_test.go` walks the finished mux and refuses a mutating route
// that never passed through the read-only gate, so forgetting is a red test
// rather than a silent hole.
//
// The axes:
//   - auth/admin: who may call it.
//   - refuseReadOnly: refused while the file layer is frozen for a migration
//     cutover, because a write accepted then is silently undone by the
//     cutover's re-sync.
//   - compressText: negotiated gzip on a JSON answer.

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
