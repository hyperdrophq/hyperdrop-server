package api

import (
	"context"
	"encoding/json"
	"time"

	"hyperdrop/core/loginnotice"
	"hyperdrop/core/pushseal"
	"hyperdrop/server/internal/metadb"
)

// sentLoginTrustKeys bounds the memory of the trust changes pushed: the
// server lists no more than loginnotice.TrustChangesKept at a time.
const sentLoginTrustKeys = 16

// loginTrustNotices answers the SAML logins' trust changes of the week
// before now (metadb.LoginTrustChanges), oldest first, worded by
// core/loginnotice with each login's name (loginName); a change of a login
// that no longer exists is left out.
func loginTrustNotices(db *metadb.DB, now time.Time) ([]loginnotice.TrustNotice, error) {
	changes, err := db.LoginTrustChanges(now)
	if err != nil || len(changes) == 0 {
		return nil, err
	}
	logins, err := db.LoginProviders()
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(logins))
	for _, p := range logins {
		names[p.ID] = loginName(p)
	}
	var out []loginnotice.TrustNotice
	for _, c := range changes {
		if name, ok := names[c.Login]; ok {
			out = append(out, loginnotice.TrustChanged(c, name))
		}
	}
	return out, nil
}

// loginTrustPass pushes each trust change not yet told to every admin's
// devices, once (pushKindLoginTrust; admins read each pass, so a demoted
// admin is not told). The keys are recorded BEFORE sending, and a pass that
// meets the changes for the first time (a new server, or one back from an
// absence) only records those older than pushAbsence and sends the newer
// ones, as domainChangePass does. It never asks p.quiet: the computers post
// the same notices from status's loginTrustNotices, and a computer in use
// must not hold back the phone's. It answers whether the changes were
// recorded completely.
func (p *pusher) loginTrustPass(ctx context.Context) (complete bool) {
	now := p.now()
	notices, err := loginTrustNotices(p.db, now)
	if err != nil {
		p.logEvery("login-trust", "push: company-login trust changes: %v", err)
		return false
	}
	raw, stored, err := p.db.PushState(pushStateServer, pushStateLoginTrust)
	if err != nil {
		p.logEvery("login-trust-state", "push: company-login trust memory: %v", err)
		return false
	}
	var mem sentKeys
	parsed := stored && json.Unmarshal([]byte(raw), &mem) == nil
	if !parsed {
		mem = sentKeys{}
	}
	known := parsed && !(p.amnesia && !p.recorded[pushStateServer])
	unreadable := stored && !parsed
	var fresh []loginnotice.TrustNotice
	for _, n := range notices {
		if !mem.note(n.Key) && (known || !unreadable && now.Sub(n.At) <= pushAbsence) {
			fresh = append(fresh, n)
		}
	}
	admins, ok := p.recordSent(pushStateLoginTrust, mem, sentLoginTrustKeys, len(fresh) > 0)
	if !ok {
		return false
	}
	for _, a := range admins {
		if ctx.Err() != nil {
			return true
		}
		for _, n := range fresh {
			p.deliver(ctx, a, pushKindLoginTrust, loginNoticeCollapse(n.Key),
				pushseal.Message{Title: n.Title, Body: n.Body, Thread: "company-login"})
		}
	}
	return true
}
