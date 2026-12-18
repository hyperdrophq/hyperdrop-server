package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"hyperdrop/core/loginnotice"
	"hyperdrop/core/pushseal"
)

// sentLoginKeys bounds the memory of the company-login outages pushed.
const sentLoginKeys = 16

// loginFacts is a company login as its notices read it: when its directory
// stopped answering, and the redirect address its provider's app owes
// (newRedirect), both only while it is on (loginOn); and Told, the address
// the admins were last told it owes (needs_redirect).
type loginFacts struct {
	ID, Label    string
	UnknownSince *time.Time
	NewRedirect  string
	Told         string
}

// loginFacts answers every company login as its notices read it.
func (h *handler) loginFacts() ([]loginFacts, error) {
	list, err := h.db.LoginProviders()
	if err != nil {
		return nil, err
	}
	out := make([]loginFacts, 0, len(list))
	for _, p := range list {
		f := loginFacts{ID: p.ID, Label: p.Label, Told: p.NeedsRedirect}
		if loginOn(p) {
			f.UnknownSince, f.NewRedirect = p.UnknownSince, h.newRedirect(p)
		}
		out = append(out, f)
	}
	return out, nil
}

// loginNotice is one notice a pass sends, of kind; address is the redirect
// address an address notice tells, recorded on the login id before it is
// sent.
type loginNotice struct {
	n           loginnotice.Notice
	kind        string
	id, address string
}

// loginNoticePass tells every admin's devices, once per event, that a
// company login's directory has not answered for loginnotice.FailingAfter
// (pushKindLoginFailing), and that a login owes its provider the server's
// new redirect address (pushKindLoginAddress); the words are
// core/loginnotice's. An outage is remembered by its key in push_state,
// which carries when it started, so an outage that ends and starts again
// is told again; a pass that meets the outages for the first time (a new
// server, or one back from an absence) only records those due for longer
// than pushAbsence, as domainChangePass does. An owed address is
// remembered on the login itself (needs_redirect, the address told): it is
// told when the address owed differs from the one told, and the mark is
// cleared once nothing is owed, so a later change is told again. Both are
// recorded BEFORE anything is sent, after the admins are read. Like
// domainChangePass it never asks p.quiet: no computer shows these. It
// answers whether everything was recorded.
func (p *pusher) loginNoticePass(ctx context.Context) (complete bool) {
	if p.logins == nil {
		return true
	}
	facts, err := p.logins()
	if err != nil {
		p.logEvery("login-notices", "push: company logins: %v", err)
		return false
	}
	raw, stored, err := p.db.PushState(pushStateServer, pushStateLogin)
	if err != nil {
		p.logEvery("login-notice-state", "push: company-login memory: %v", err)
		return false
	}
	var mem sentKeys
	parsed := stored && json.Unmarshal([]byte(raw), &mem) == nil
	if !parsed {
		mem = sentKeys{}
	}
	known := parsed && !(p.amnesia && !p.recorded[pushStateServer])
	unreadable := stored && !parsed
	now := p.now()
	complete = true
	var fresh []loginNotice
	for _, f := range facts {
		if f.UnknownSince != nil && loginnotice.FailingDue(*f.UnknownSince, now) {
			n := loginnotice.ChecksFailing(f.ID, f.Label, *f.UnknownSince)
			due := f.UnknownSince.Add(loginnotice.FailingAfter)
			if !mem.note(n.Key) && (known || !unreadable && now.Sub(due) <= pushAbsence) {
				fresh = append(fresh, loginNotice{n: n, kind: pushKindLoginFailing})
			}
		}
		switch {
		case f.NewRedirect != "" && f.NewRedirect != f.Told:
			fresh = append(fresh, loginNotice{n: loginnotice.NeedsAddress(f.ID, f.Label, f.NewRedirect),
				kind: pushKindLoginAddress, id: f.ID, address: f.NewRedirect})
		case f.NewRedirect == "" && f.Told != "":
			if err := p.db.SetNeedsRedirect(f.ID, ""); err != nil {
				p.logEvery("login-notice-mark", "push: company login %s: clearing the address told: %v", f.ID, err)
				complete = false
			}
		}
	}
	admins, ok := p.recordSent(pushStateLogin, mem, sentLoginKeys, len(fresh) > 0)
	if !ok {
		return false
	}
	var send []loginNotice
	for _, n := range fresh {
		if n.address != "" {
			if err := p.db.SetNeedsRedirect(n.id, n.address); err != nil {
				p.logEvery("login-notice-mark", "push: company login %s: recording the address told: %v", n.id, err)
				complete = false
				continue
			}
		}
		send = append(send, n)
	}
	for _, a := range admins {
		if ctx.Err() != nil {
			return complete
		}
		for _, n := range send {
			p.deliver(ctx, a, n.kind, loginNoticeCollapse(n.n.Key),
				pushseal.Message{Title: n.n.Title, Body: n.n.Body, Thread: "company-login"})
		}
	}
	return complete
}

// loginNoticeCollapse is the push's collapse id, cl-<24 hex>: a SHA-256 of
// the notice's key, stable per event and of a fixed length, well inside the
// relay's 64 characters.
func loginNoticeCollapse(key string) string {
	sum := sha256.Sum256([]byte("companyLogin\x00" + key))
	return "cl-" + hex.EncodeToString(sum[:12])
}
