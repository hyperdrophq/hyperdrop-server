package api

import "net/http"

// The named gate combinations the route table is built from.
//
// The table used to compose four middleware axes by hand at every line, all of
// them opt-in: `h.auth(refuseReadOnly(h.st, refuseDegraded(h.st, h.upload)))`.
// Nothing said which combination a route ought to have, so the only thing
// stopping a new route from accepting writes on a server frozen mid-cutover
// was the author remembering to type `refuseReadOnly`. These names say what a
// route IS, and `routegates_test.go` walks the finished mux and refuses a
// mutating route that never passed through the read-only gate, so forgetting
// is a red test rather than a silent hole.
//
// The axes:
//   - auth/admin: who may call it.
//   - refuseReadOnly: refused while the store is frozen for a migration
//     cutover, because a write accepted then is silently undone by the
//     cutover's re-sync.
//   - refuseDegraded: refused when the store has shed its index and cannot
//     answer for what it holds.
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
	return h.auth(refuseReadOnly(h.st, next))
}

// heavyWrite is a write that also needs the index: refused while frozen AND
// while degraded.
func (h *handler) heavyWrite(next http.HandlerFunc) http.Handler {
	return h.auth(refuseReadOnly(h.st, refuseDegraded(h.st, next)))
}

// adminWrite is an admin-only mutation.
func (h *handler) adminWrite(next http.HandlerFunc) http.Handler {
	return h.admin(refuseReadOnly(h.st, next))
}

// adminHeavyWrite is an admin-only mutation that also needs the index.
func (h *handler) adminHeavyWrite(next http.HandlerFunc) http.Handler {
	return h.admin(refuseReadOnly(h.st, refuseDegraded(h.st, next)))
}

// mintWrite is share creation: a write that is additionally refused when the
// volume is full, since a share minted with nowhere to put its bytes is a link
// that can only fail.
func (h *handler) mintWrite(next http.HandlerFunc) http.Handler {
	return h.auth(refuseReadOnly(h.st, refuseAtCapacity(h.st, next)))
}

// anonWrite is the server's ONE anonymous write path: a stranger uploading
// into a receive link. Auth here is the request id plus the password cookie,
// checked inside the handler, so this wears the write gates without the bearer
// one. Deliberately a method like the rest, so the route table reads uniformly
// and this route's absence of auth is a named thing rather than a bare call.
func (h *handler) anonWrite(next http.HandlerFunc) http.HandlerFunc {
	return refuseReadOnly(h.st, refuseDegraded(h.st, next))
}
