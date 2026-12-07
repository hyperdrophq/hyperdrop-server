package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"net/http"
	"time"

	"hyperdrop/server/internal/auditlog"
)

// The Access entries: who opened, downloaded or uploaded what, written where
// the bytes begin to leave (transferWriter) and after every refusal, so an
// answer that refuses writes nothing. auditcoverage_test.go drives every path
// that serves bytes and walks the mux for a route that is not classified.

// access is what a route that serves one file records of the transfer: the
// action and who reads. Its zero value records nothing.
type access struct {
	action string
	who    reader
}

// publicReader is readerOf for a public route. A link unfurler reads
// nothing the log records, its fetch of a card's video included, and with
// the log off it is the zero reader at once.
func (h *handler) publicReader(r *http.Request, v shareView) reader {
	if !h.auditLog.On() || isUnfurler(r.UserAgent()) {
		return reader{}
	}
	return h.readerOf(r, v)
}

// fileAction is the action a read of one file through route is: a Live
// Share's file is relayed, any other file is viewed on an inline route (/view,
// /site, a file link's View) and downloaded on the others.
func fileAction(v shareView, inline bool) string {
	switch {
	case v.LiveShare:
		return auditlog.ActLiveRelayed
	case inline:
		return auditlog.ActFileViewed
	}
	return auditlog.ActFileDownloaded
}

// auditGuess records one guess at v's share password made through via
// (auditlog.ViaLink, ViaFileLink or ViaInbox): password-wrong with Result
// wrong-password for a wrong one, every one, as the lockout bounds them; and
// password-passed for a right one, once per visitor, share and
// auditTransferWindow, since a right password in an address is sent again
// by every load of the page that holds it.
func (h *handler) auditGuess(r *http.Request, v shareView, via string, right bool) {
	if !h.auditLog.On() {
		return
	}
	if right {
		h.auditTransfer(r, auditlog.ActPasswordPassed, v, nil, reader{Kind: auditlog.KindVisitor, Via: via}, nil)
		return
	}
	h.audit(r, auditlog.ActPasswordWrong, auditWhat{Via: via, Share: &v, Result: "wrong-password"})
}

// auditLockedOut records a guess at v's password the lockout refused before
// it was checked: password-wrong with Result locked-out, once per address,
// share and block, until is when the block ends.
func (h *handler) auditLockedOut(r *http.Request, v shareView, via string, now, until time.Time) {
	if !h.auditLog.On() {
		return
	}
	if !h.auditOnce.admit(h.onceKey(r, "locked-out", v.ID), now, until.Sub(now), h.auditLog.On) {
		return
	}
	h.audit(r, auditlog.ActPasswordWrong, auditWhat{Via: via, Share: &v, Result: "locked-out"})
}

// auditInboxUpload records an anonymous upload of f (named name, bytes long)
// into the inbox v.
func (h *handler) auditInboxUpload(r *http.Request, v shareView, f fileView, name string, bytes int64) {
	h.audit(r, auditlog.ActInboxUpload, auditWhat{Via: auditlog.ViaInbox, Share: &v, File: &f,
		Detail: auditlog.Uploaded{Name: name, Bytes: bytes}})
}

// auditInboxFull records an upload the inbox v refused as full
// (receive-full): the name asked for and the length it declared, once per
// address, inbox and auditTransferWindow, since a sender's retries meet the
// same refusal and no lockout counts them.
func (h *handler) auditInboxFull(r *http.Request, v shareView, name string, bytes int64) {
	if !h.auditLog.On() {
		return
	}
	if !h.auditOnce.admit(h.onceKey(r, "receive-full", v.ID), h.auditLog.Now(), auditTransferWindow, h.auditLog.On) {
		return
	}
	h.audit(r, auditlog.ActInboxUpload, auditWhat{Via: auditlog.ViaInbox, Share: &v, Result: "receive-full",
		Detail: auditlog.Uploaded{Name: name, Bytes: bytes}})
}

// onceKey is auditOnce's key for what at share from r's address, keyed as
// the lockouts key it (addrKey): an HMAC under the volume's secret, so the
// table holds no address in the clear.
func (h *handler) onceKey(r *http.Request, what, share string) [32]byte {
	mac := hmac.New(sha256.New, h.fs.Secret())
	for _, part := range []string{"audit-once", what, addrKey(clientIP(r)), share} {
		mac.Write([]byte(part))
		mac.Write([]byte{0})
	}
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}
