package jobs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"hyperdrop/core/apibase"
	"hyperdrop/servermanagement/flow"
)

// signOutWait bounds the sign-out that ends every install that signed in.
const signOutWait = 10 * time.Second

// nextJoin is what the agent relays once an install's join code is shown.
const nextJoin = "Open in HyperDrop in the Server Management window signs you in to HyperDrop Desktop; on another computer, sign in with the address, login and password it shows. It asks you to turn on two-factor."

// installForm is the install Params name, and the free name to claim (empty
// for a domain): exactly one of a domain and a free name.
func installForm(p Params) (flow.InstallForm, string, error) {
	form := flow.InstallForm{AdminUser: strings.TrimSpace(p.AdminUser), ResetAdmin: p.ResetAdmin, AutoUpdate: !p.AutoUpdateOff, AuditLog: !p.AuditLogOff}
	if form.AdminUser != "" && !flow.ValidUsername(form.AdminUser) {
		return flow.InstallForm{}, "", badParams(flow.UsernameRule)
	}
	domain, free := strings.TrimSpace(p.Domain), strings.TrimSpace(p.FreeName)
	if (domain == "") == (free == "") {
		return flow.InstallForm{}, "", badParams("an install takes exactly one of a domain and a free name")
	}
	if domain != "" {
		form.Domain = domain
		return form, "", nil
	}
	name := flow.NormalizeName(free)
	if !flow.LooksLikeAName(name) {
		return flow.InstallForm{}, "", badParams(fmt.Sprintf("%q is not a free name: %s", free, flow.NameRule))
	}
	form.Domain, form.FreeName = flow.FQDN(name), true
	return form, name, nil
}

// handover is what an install hands back once the server is on the box.
type handover struct {
	in       flow.Installed
	server   string
	user     string
	free     bool
	fqdn     string
	claimed  bool
	kept     bool   // the box kept the domain it already served
	approval bool   // the names service asked for the owner's approval
	failure  error  // a coded failure after the install; the credentials are still revealed
	joinCode string // secret
	joinLink string // secret
}

// install installs the newest server over SSH: the person's confirmation on
// the page when an agent started it (which also sets the new server's audit
// log choice), the SSH secret from the page, Provision (its questions answered on the page; the agent can only
// cancel one), the
// free name's claim unless the box kept its domain, the join code, the
// sign-out, then the credentials revealed on the page. An install that
// succeeded but could not sign in (signin-failed) or claim its name
// (name-taken and every other claim failure) still reveals the admin
// password and join code, then fails with that code. A cancel after the
// server is installed still reveals them.
func (d Deps) install(ctx context.Context, j *Job) error {
	form, name, err := installForm(j.Params())
	if err != nil {
		return err
	}
	if !j.Params().PersonStarted {
		if form.AuditLog, err = j.WaitConfirmInstall(form.Domain, form.AuditLog); err != nil {
			return err
		}
	}
	f, err := d.connection(j)
	if err != nil {
		return err
	}
	form.ConnectForm = f
	p := &progress{j: j, stepLabel: flow.InstallStepLabel, records: !form.FreeName}
	ask := func(q flow.Question) flow.Answer {
		a, err := j.WaitQuestion(q)
		if err != nil {
			return "cancel"
		}
		return a
	}
	in, err := d.Actions.Provision(ctx, form, p.event, ask)
	form.Password, form.KeyPassphrase = "", ""
	var ce *flow.CodedError
	signInFailed := errors.As(err, &ce) && ce.Code == "signin-failed" && in.Password != ""
	if err != nil && !signInFailed {
		return p.endWith(err)
	}
	p.end("done")

	h := &handover{in: in, server: in.BaseURL, user: in.Username, free: form.FreeName, fqdn: form.Domain, kept: in.KeptDomain}
	if h.user == "" {
		h.user = form.AdminUser
	}
	if signInFailed {
		h.failure = err
	}
	if h.free && !signInFailed && !in.KeptDomain {
		d.claim(ctx, j, name, h, ask)
	}
	return d.handBack(ctx, j, h)
}

// claim claims the free name for the installed server, waiting on the page
// or the agent for the owner's approval while the names service asks for
// it. The approval wait ends at the first link's expiry (else 15 minutes),
// and the name is asked for once more then. An account whose claim needs a
// fresh authenticator code is asked for it on the page through ask, before
// each claim once the first needed one; the agent can only cancel it. A
// cancel during the claim is an interruption, and a claim that fails is the
// install's failure.
func (d Deps) claim(ctx context.Context, j *Job, name string, h *handover, ask func(flow.Question) flow.Answer) {
	label := "Claiming " + h.fqdn
	j.SetStep("claim", label, "running")
	expired, coded := false, false
	for {
		c, err := flow.ClaimAsking(func(code string) (flow.Claim, error) {
			return d.Actions.ClaimName(ctx, name, h.in, code)
		}, ask, h.user, &coded)
		switch {
		case err != nil && ctx.Err() != nil:
			h.interrupted(j)
			return
		case err != nil:
			j.SetStep("claim", label, "failed")
			h.failure = &flow.CodedError{Code: claimCode(err),
				Message: "could not claim " + h.fqdn + ": " + err.Error() + "; the server is installed on its address: choose the name again in HyperDrop Desktop under Settings, Servers, Domain"}
			return
		case c.Taken:
			j.SetStep("claim", label, "failed")
			h.failure = &flow.CodedError{Code: "name-taken",
				Message: h.fqdn + " was taken by somebody else: the server is installed on its address; choose another name in HyperDrop Desktop under Settings, Servers, Domain"}
			return
		case c.Configured:
			if c.FQDN != "" {
				h.fqdn = c.FQDN
			}
			h.claimed = true
			h.server = "https://" + h.fqdn
			j.SetStep("claim", label, "done")
			return
		}
		h.approval = true
		if expired {
			j.SetStep("claim", label, "failed")
			return
		}
		approved, err := j.WaitApproval(c.ApprovalURL, c.ApprovalExpires)
		if err != nil {
			h.interrupted(j)
			return
		}
		expired = !approved
	}
}

// interrupted records a claim cut short by a cancel.
func (h *handover) interrupted(j *Job) {
	j.SetStep("claim", "Claiming "+h.fqdn, "failed")
	h.failure = &flow.CodedError{Code: "interrupted",
		Message: "the wait for approval of " + h.fqdn + " was interrupted: the server is installed on its address and the free name is not claimed; choose it again in HyperDrop Desktop under Settings, Servers, Domain"}
}

// claimCode is a failed claim's code: the error's own (a coded error, or
// the server's code on a refusal it relayed), else claim-failed.
func claimCode(err error) string {
	var ce *flow.CodedError
	if errors.As(err, &ce) && ce.Code != "" {
		return ce.Code
	}
	var he *apibase.HTTPError
	if errors.As(err, &he) && he.Code != "" {
		return he.Code
	}
	return "claim-failed"
}

// handBack makes the join code, signs the run out on a context that
// outlives a cancelled job (by at most signOutWait), records the non-secret
// result, and reveals the credentials on the page until the person saves
// them. A failure after the install is set on the job before the reveal, so
// the agent sees it while the credentials are shown, and is the job's
// outcome once they are saved.
func (d Deps) handBack(ctx context.Context, j *Job, h *handover) error {
	j.NoteSecret(h.in.Password)
	j.NoteSecret(h.in.Token)
	rest := context.WithoutCancel(ctx)
	code, link, err := d.Actions.JoinCode(rest, h.server, h.user, h.in.Password)
	if err != nil {
		j.AddLog("Could not make the join code: " + err.Error() + "; sign in from HyperDrop Desktop with the login and admin password instead.")
		code, link = "", ""
	}
	j.NoteSecret(code)
	j.NoteSecret(link)
	h.joinCode, h.joinLink = code, link
	outCtx, cancel := context.WithTimeout(rest, signOutWait)
	if err := d.Actions.SignOut(outCtx, h.in); err != nil {
		j.AddLog("Could not sign Server Management out of the server: " + err.Error())
	}
	cancel()
	h.in.Token = ""

	j.SetResult("server", h.server)
	j.SetResult("adminUser", h.user)
	j.SetResult("version", h.in.Version)
	j.SetResult("serverID", h.in.ServerID)
	j.SetResult("dnsPending", h.in.DNSPending)
	if h.in.AuditLog != nil {
		j.SetResult("auditLog", *h.in.AuditLog)
	}
	if h.free {
		j.SetResult("freeName", map[string]any{"fqdn": h.fqdn, "claimed": h.claimed})
	}
	j.SetNext(h.next())
	if h.failure != nil {
		j.SetError(h.failure)
	}

	c := Credentials{Server: h.server, AdminUser: h.user, Password: h.in.Password, JoinCode: code, JoinLink: link}
	h.in.Password, h.joinCode, h.joinLink = "", "", ""
	j.SetStep(stepCredentials, labelCredentials, "running")
	saved, err := j.WaitCredentials(c)
	if !saved {
		j.SetStep(stepCredentials, labelCredentials, "failed")
	} else {
		j.SetStep(stepCredentials, labelCredentials, "done")
	}
	if err != nil {
		return err
	}
	return h.failure
}

// The credentials step, the last of an install: the person saving the
// admin password and join code the page reveals.
const (
	stepCredentials  = "credentials"
	labelCredentials = "Save your credentials"
)

// next is the sentence the agent relays once the credentials are shown.
func (h *handover) next() string {
	s := nextJoin
	if h.joinCode == "" {
		s = "Sign in from HyperDrop Desktop as " + h.user + " with the admin password shown in the Server Management window. It asks you to turn on two-factor."
	}
	if h.free && !h.claimed && h.failure == nil {
		switch {
		case h.kept:
			s += " The server kept the domain it already served, so the free name " + h.fqdn + " is not claimed."
		case h.approval:
			s += " The free name " + h.fqdn + " is not claimed: nobody approved this server in time. Choose it again in HyperDrop Desktop under Settings, Servers, Domain."
		default:
			s += " The free name " + h.fqdn + " is not claimed: choose it again in HyperDrop Desktop under Settings, Servers, Domain."
		}
	}
	if h.in.DNSPending {
		s += " DNS is still spreading: links work once it reaches everyone, usually within a few minutes."
	}
	return s
}
