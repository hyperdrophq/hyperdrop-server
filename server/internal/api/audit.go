package api

import (
	"encoding/hex"
	"net/http"

	"hyperdrop/server/internal/auditlog"
	"hyperdrop/server/internal/metadb"
)

// auditVisitorLen is how much of a public request's visitor token an entry
// keeps: the first 16 hex characters, enough to tell one visitor's requests
// from another's within the log and nothing a cookie or a hash could be
// recovered from.
const auditVisitorLen = 16

// auditWhat is what an entry is about, beyond who made the request: Actor
// names the account when it is not the request's signed-in one ("" for the
// request's, if any), Share and File are copied by name, Target is the other
// account, group, device or login, and Result is "" for ok or a refusal's
// code.
type auditWhat struct {
	Actor  string
	Share  *shareView
	File   *fileView
	Target string
	Result string
	Detail auditlog.Detail
}

// audit records action, made by the request r, in the audit log. With the log
// off it returns at once, before it reads anything from the request, and
// builds no entry. It never waits on the file.
func (h *handler) audit(r *http.Request, action string, w auditWhat) {
	if !h.auditLog.On() {
		return
	}
	h.auditLog.Append(h.auditEntry(r, action, w))
}

// auditBy records action made by no request: the server itself
// (auditlog.KindSystem), the company login's directory (KindDirectory) or a
// command on the box (KindOperator). With the log off it returns at once.
func (h *handler) auditBy(kind, action string, w auditWhat) {
	if !h.auditLog.On() {
		return
	}
	h.auditLog.Append(h.auditEntryBy(kind, action, w))
}

// auditEntry is the entry r's action makes: the actor (w.Actor, or the
// request's signed-in account, or a visitor when there is neither), the
// address as clientIP reads it, the agent (an app's X-HyperDrop-Client, or
// the User-Agent) cleaned and cut, how a signed-in caller came (its device
// token or the web session), and for a public request the visitor's token
// cut to auditVisitorLen hex characters. It copies nothing else from the
// request: no header but those two, no cookie, no query and no body.
func (h *handler) auditEntry(r *http.Request, action string, w auditWhat) auditlog.Entry {
	e := h.auditEntryBy(auditlog.KindUser, action, w)
	e.Via = ""
	e.Address = clientIP(r)
	agent := r.Header.Get("X-HyperDrop-Client")
	if agent == "" {
		agent = r.UserAgent()
	}
	e.Agent = auditlog.CleanAgent(agent)
	account := reqUser(r).Username
	if account != "" {
		e.Via = auditlog.ViaToken
		if h.callerToken(r).Kind == metadb.TokenKindWeb {
			e.Via = auditlog.ViaWebSession
		}
	}
	if e.Actor == "" {
		e.Actor = account
	}
	if e.Actor == "" {
		e.ActorKind = auditlog.KindVisitor
		tok := h.visitorToken(r)
		e.Visitor = hex.EncodeToString(tok[:])[:auditVisitorLen]
	}
	return e
}

// auditEntryBy is the entry an action made by kind, with no request, makes.
// A command on the box comes by the command line.
func (h *handler) auditEntryBy(kind, action string, w auditWhat) auditlog.Entry {
	if h.auditBuilt != nil {
		h.auditBuilt()
	}
	e := auditlog.Entry{ActorKind: kind, Actor: w.Actor, Action: action, Result: w.Result, Target: w.Target, Detail: w.Detail}
	if e.Result == "" {
		e.Result = "ok"
	}
	if kind == auditlog.KindOperator {
		e.Via = auditlog.ViaCLI
	}
	if w.Share != nil {
		e.ShareID, e.ShareName = w.Share.ID, w.Share.Name
	}
	if w.File != nil {
		e.FilePath, e.FileSlug = w.File.Path, w.File.Slug
	}
	return e
}
