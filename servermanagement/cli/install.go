package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"hyperdrop/core/accountrule"
	"hyperdrop/core/apibase"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/servers"
)

const (
	// claimPoll is how often an install asks again whether a free name's
	// owner approved this server.
	claimPoll = 10 * time.Second
	// claimWait is how long an install waits for that approval when the
	// names service named no expiry for its link.
	claimWait = 15 * time.Minute
	// signOutWait bounds the sign-out that ends every install.
	signOutWait = 10 * time.Second
)

// pause waits d or until ctx ends; tests replace it with a fake clock.
var pause = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// errRevealNeeded is the refusal when the credentials an install hands back
// would go nowhere a person reads: stdout is not a terminal, --reveal was
// not passed and no Server Management window can open (Env.Window is nil).
var errRevealNeeded = &flow.CodedError{Code: "reveal-needed",
	Message: "stdout is not a terminal, so the admin password and join code would not be shown: pass --reveal to print them, or run in a terminal"}

// nextStep is the hand-back's last instruction.
const nextStep = "Open the join link in HyperDrop Desktop, or sign in with the server address, login and password above. It asks you to turn on two-factor."

// freeNameJSON is a free-name install's name in the answer.
type freeNameJSON struct {
	FQDN    string `json:"fqdn"`
	Claimed bool   `json:"claimed"`
}

// installAnswer is install's --json answer. Code and Message are set when
// the run fails after the server was installed, so the credentials are
// still handed back.
type installAnswer struct {
	Code       string        `json:"code,omitempty"`
	Message    string        `json:"message,omitempty"`
	Server     string        `json:"server"`
	AdminUser  string        `json:"adminUser"`
	Version    string        `json:"version"`
	ServerID   string        `json:"serverID"`
	DNSPending bool          `json:"dnsPending"`
	FreeName   *freeNameJSON `json:"freeName,omitempty"`
	Password   string        `json:"password"`
	JoinCode   string        `json:"joinCode"`
}

// runInstall is `install [ssh flags] (--domain D | --free-name NAME)
// [--admin-user N] [--reset-admin] [--no-auto-update] [--no-audit-log]
// [--reveal] [--json] [--progress=json]`: it installs the newest server over
// SSH, claims a free name, and hands back the admin password and join code.
// A new server installs updates on its own unless --no-auto-update, and
// keeps an audit log unless --no-audit-log (--auto-update and --audit-log
// state the defaults, and either pair together is a usage error). The flags are checked first.
// With stdout not a terminal and no --reveal, or an SSH secret nothing on
// this command line can supply and no --reveal, the install runs as a job
// (installJob) whose window asks for that secret and shows the hand-back;
// with no Window, the first is refused reveal-needed before any
// credential is read and the second password-needed, and on a machine
// where no window can open the job is refused window-failed before it
// dials. Otherwise the
// command line asks and hands back itself: prompts on a terminal, the
// hand-back on stdout, holding the target's lock (lockTarget) until it
// ends.
func runInstall(ctx context.Context, jobs Jobs, _ servers.Store, env Env, args []string) int {
	jsonMode := wantsJSON(args)
	fs := newFlags("install")
	out := addOutputFlags(fs)
	sshf := addSSHFlags(fs)
	var domain, freeName, adminUser string
	var resetAdmin, autoUpdate, noAutoUpdate, auditLog, noAuditLog, reveal bool
	fs.StringVar(&domain, "domain", "", "a domain you own, whose A records point at the box")
	fs.StringVar(&freeName, "free-name", "", "a free <name>.hyperdrop.link name to claim")
	fs.StringVar(&adminUser, "admin-user", "", "the first administrator's account name")
	fs.BoolVar(&resetAdmin, "reset-admin", false, "set a new admin password on a box that already has an admin")
	fs.BoolVar(&autoUpdate, "auto-update", false, "have a new server install each signed HyperDrop release on its own, the default")
	fs.BoolVar(&noAutoUpdate, "no-auto-update", false, "have a new server leave each release for an administrator to install (a box that already runs HyperDrop keeps its setting)")
	fs.BoolVar(&auditLog, "audit-log", false, "have a new server keep an audit log, the default. "+accountrule.AuditConfirm)
	fs.BoolVar(&noAuditLog, "no-audit-log", false, "have a new server keep no audit log (a box that already runs HyperDrop keeps its setting). "+accountrule.AuditConfirm)
	fs.BoolVar(&reveal, "reveal", false, "print the admin password and join code when stdout is not a terminal, instead of showing them in the Server Management window")
	if err := parse(env, fs, out, args); err != nil {
		return fail(env, jsonMode, "usage", err)
	}
	jsonMode = out.json

	form := flow.InstallForm{AdminUser: adminUser, ResetAdmin: resetAdmin, AutoUpdate: !noAutoUpdate, AuditLog: !noAuditLog}
	name := ""
	switch {
	case autoUpdate && noAutoUpdate:
		return fail(env, jsonMode, "usage", usagef("pass at most one of --auto-update and --no-auto-update"))
	case auditLog && noAuditLog:
		return fail(env, jsonMode, "usage", usagef("pass at most one of --audit-log and --no-audit-log"))
	case adminUser != "" && !flow.ValidUsername(adminUser):
		return fail(env, jsonMode, "usage", usagef("%s", flow.UsernameRule))
	case (domain == "") == (freeName == ""):
		return fail(env, jsonMode, "usage", usagef("pass exactly one of --domain and --free-name"))
	case domain != "":
		form.Domain = domain
	default:
		name = flow.NormalizeName(freeName)
		if !flow.LooksLikeAName(name) {
			return fail(env, jsonMode, "usage", usagef("--free-name %q is not a name: %s", freeName, flow.NameRule))
		}
		form.Domain, form.FreeName = flow.FQDN(name), true
	}

	if err := sshf.validate(); err != nil {
		return fail(env, jsonMode, "usage", err)
	}
	windowed := !env.StdoutTTY && !reveal
	if windowed && env.Window == nil {
		return fail(env, jsonMode, "reveal-needed", errRevealNeeded)
	}

	cf, err := sshf.form(env)
	switch {
	case err == nil:
	case !reveal && windowAvailable(env, err):
		cf, windowed = sshf.target(), true
	case reveal && windowAvailable(env, err):
		return fail(env, jsonMode, "password-needed",
			fmt.Errorf("%w; or leave out --reveal and the Server Management window asks for it", err))
	default:
		return formFailure(env, jsonMode, err)
	}
	if windowed {
		return installJob(ctx, env, jsonMode, out.progress, installRequest(cf, domain, name, adminUser, form))
	}
	form.ConnectForm = cf
	unlock, err := lockTarget(env, cf, jobKindInstall)
	if err != nil {
		return fail(env, jsonMode, "job-running", err)
	}
	defer unlock()

	onEvent := progress(env, out.progress)
	q := &asker{env: env}
	in, err := jobs.Provision(ctx, form, onEvent, q.ask)
	var ce *flow.CodedError
	signInFailed := errors.As(err, &ce) && ce.Code == "signin-failed" && in.Password != ""
	if err != nil && !signInFailed {
		if errors.As(err, &ce) && ce.Code == "admin-exists" {
			err = &flow.CodedError{Code: "admin-exists", Message: q.adminExistsRefusal()}
		}
		return fail(env, jsonMode, "install-failed", err)
	}

	h := handBack{in: in, server: in.BaseURL, user: in.Username}
	if h.user == "" {
		h.user = adminUser
	}
	if signInFailed {
		h.failure = &failure{Code: ce.Code, Message: ce.Message}
	}
	if form.FreeName {
		h.freeName = &freeNameJSON{FQDN: form.Domain}
		h.kept = in.KeptDomain
		if !signInFailed && !in.KeptDomain {
			claimFreeName(ctx, jobs, env, onEvent, q.ask, name, &h)
		}
	}
	return h.deliver(ctx, jobs, env, jsonMode)
}

// asker answers Provision's questions: on a terminal it asks the person,
// otherwise it cancels.
type asker struct {
	env Env
	// admins are the accounts the admin-exists question named.
	admins []string
}

func (a *asker) ask(q flow.Question) flow.Answer {
	switch q.Kind {
	case "admin-exists":
		a.admins = q.Admins
		if !a.env.StdinTTY {
			return "cancel"
		}
		return a.adminExists(q)
	case "totp":
		if !a.env.StdinTTY {
			return "cancel"
		}
		return a.totp(q)
	}
	return "cancel"
}

// adminExists prints the admin-exists question on stderr and reads the
// choice from stdin: r resets the password, k (offered only when the
// domain changes) resets it keeping the current domain, anything else
// cancels.
func (a *asker) adminExists(q flow.Question) flow.Answer {
	w := a.env.Stderr
	text := "This server already holds HyperDrop data with an admin account"
	if len(q.Admins) > 0 {
		text += " (" + strings.Join(q.Admins, ", ") + ")"
	}
	fmt.Fprintln(w, text+", and re-installing cannot change its password. Your shares are kept.")
	if q.DomainChanging {
		fmt.Fprintf(w, "It currently serves %s. Installing a different domain breaks the links already shared from it.\n", q.CurrentDomain)
		fmt.Fprintln(w, "  r  set a new admin password and serve the new domain")
		fmt.Fprintf(w, "  k  set a new admin password and keep %s\n", q.CurrentDomain)
	} else {
		fmt.Fprintln(w, "  r  set a new admin password")
	}
	fmt.Fprintln(w, "  anything else cancels and leaves the server as it is")
	fmt.Fprint(w, "Choice: ")
	line, err := readLine(a.env.Stdin)
	if err != nil {
		return "cancel"
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "r":
		return "reset"
	case "k":
		if q.DomainChanging {
			return "reset-keep-domain"
		}
	}
	return "cancel"
}

// totp prompts on stderr for the authenticator code of the account the
// question names (naming none when it names none) and reads it, echoed,
// from stdin; an empty line cancels.
func (a *asker) totp(q flow.Question) flow.Answer {
	if q.Retry {
		fmt.Fprintln(a.env.Stderr, "That code was wrong or already used.")
	}
	if q.Purpose == flow.PurposeClaim {
		fmt.Fprintln(a.env.Stderr, "Claiming the free name needs a fresh authenticator code: wait for the app to show the next one.")
	}
	if q.Account != "" {
		fmt.Fprintf(a.env.Stderr, "Authenticator code for %s: ", q.Account)
	} else {
		fmt.Fprint(a.env.Stderr, "Authenticator code: ")
	}
	line, err := readLine(a.env.Stdin)
	code := strings.TrimSpace(line)
	if err != nil || code == "" {
		return "cancel"
	}
	return flow.Answer("code:" + code)
}

// adminExistsRefusal is the admin-exists refusal in the command line's
// words, which name the flag that answers it.
func (a *asker) adminExistsRefusal() string {
	who := "an admin account"
	if len(a.admins) > 0 {
		who += " (" + strings.Join(a.admins, ", ") + ")"
	}
	return "this server already holds HyperDrop data with " + who +
		" whose password a reinstall cannot change: rerun with --reset-admin to set a new admin password. Your shares are kept either way."
}

// claimFreeName claims the free name for the installed server, waiting
// for the owner's approval while the names service asks for it: it asks
// every claimPoll until the name is connected, taken, or the deadline
// passes. The deadline is fixed by the first answer awaiting approval (its
// link's expiry, else claimWait from then) and never moves, since the names
// service mints a fresh link whenever the last one expires. Each distinct
// approval link is printed through onEvent. An account whose claim needs a
// fresh authenticator code is asked for it through ask; a poll of a claim
// the server already waits on asks for none. A cancelled ctx ends the wait
// as an interruption, and a claim that fails is the run's failure.
func claimFreeName(ctx context.Context, jobs Jobs, env Env, onEvent func(flow.Event), ask func(flow.Question) flow.Answer, name string, h *handBack) {
	fqdn := h.freeName.FQDN
	var deadline time.Time
	for {
		coded := false
		c, err := flow.ClaimAsking(func(code string) (flow.Claim, error) {
			return jobs.ClaimName(ctx, name, h.in, code)
		}, ask, h.user, &coded)
		switch {
		case err != nil && ctx.Err() != nil:
			h.interrupted()
			return
		case err != nil:
			h.failure = &failure{Code: claimCode(err),
				Message: "could not claim " + fqdn + ": " + err.Error() + "; the server is installed on its address: choose the name again in HyperDrop Desktop under Settings, Servers, Domain"}
			return
		case c.Taken:
			h.failure = &failure{Code: "name-taken",
				Message: fqdn + " was taken by somebody else: the server is installed on its address; choose another name in HyperDrop Desktop under Settings, Servers, Domain"}
			return
		case c.Configured:
			if c.FQDN != "" {
				fqdn = c.FQDN
				h.freeName.FQDN = fqdn
			}
			h.freeName.Claimed = true
			h.server = "https://" + fqdn
			return
		}
		now := env.Now()
		if deadline.IsZero() {
			deadline = now.Add(claimWait)
			if !c.ApprovalExpires.IsZero() {
				deadline = c.ApprovalExpires
			}
		}
		if !now.Before(deadline) {
			return
		}
		if c.ApprovalURL != "" && c.ApprovalURL != h.approvalURL {
			onEvent(flow.Event{Kind: "approve", Label: fqdn, Line: c.ApprovalURL})
			h.approvalURL = c.ApprovalURL
		}
		if err := pause(ctx, claimPoll); err != nil {
			h.interrupted()
			return
		}
	}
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

// handBack is what an install gives back once the server is installed.
type handBack struct {
	in          flow.Installed
	server      string
	user        string
	freeName    *freeNameJSON
	kept        bool   // the box kept the domain it already served
	approvalURL string // the last approval link printed, for an unclaimed name
	failure     *failure
}

// interrupted records a free-name wait cut short by a cancelled context.
func (h *handBack) interrupted() {
	h.failure = &failure{Code: "interrupted",
		Message: "the wait for approval of " + h.freeName.FQDN + " was interrupted: the server is installed on its address and the free name is not claimed; choose it again in HyperDrop Desktop under Settings, Servers, Domain"}
}

// deliver makes the join code, signs the run out (a failure is a warning)
// on a context that outlives a cancelled run, by at most signOutWait, so an
// interrupted run still revokes its sign-in, and writes the hand-back: with --json one object, else a block on
// stdout. A run that failed after the install exits 1, its sentence on
// stderr in human mode and in the object's code and message with --json.
func (h *handBack) deliver(ctx context.Context, jobs Jobs, env Env, jsonMode bool) int {
	code, _, err := jobs.JoinCode(ctx, h.server, h.user, h.in.Password)
	if err != nil {
		warn(env, "could not make the join code: %v; sign in from HyperDrop Desktop with the login and admin password instead", err)
		code = ""
	}
	outCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), signOutWait)
	defer cancel()
	if err := jobs.SignOut(outCtx, h.in); err != nil {
		warn(env, "could not sign Server Management out of the server: %v", err)
	}
	exit := 0
	if h.failure != nil {
		exit = 1
	}
	if jsonMode {
		a := installAnswer{Server: h.server, AdminUser: h.user, Version: h.in.Version, ServerID: h.in.ServerID,
			DNSPending: h.in.DNSPending, FreeName: h.freeName, Password: h.in.Password, JoinCode: code}
		if h.failure != nil {
			a.Code, a.Message = h.failure.Code, h.failure.Message
		}
		writeJSON(env.Stdout, a)
		return exit
	}
	w := env.Stdout
	fmt.Fprintln(w, "HyperDrop Server is installed.")
	fmt.Fprintf(w, "Server:         %s\n", h.server)
	fmt.Fprintf(w, "Login:          %s\n", h.user)
	fmt.Fprintf(w, "Admin password: %s\n", h.in.Password)
	if code != "" {
		fmt.Fprintf(w, "Join code:      %s\n", code)
	}
	fmt.Fprintln(w)
	if code != "" {
		fmt.Fprintln(w, nextStep)
	}
	if h.freeName != nil && !h.freeName.Claimed && h.failure == nil {
		switch {
		case h.kept:
			fmt.Fprintf(w, "The server kept the domain it already served, so the free name %s is not claimed.\n", h.freeName.FQDN)
		case h.approvalURL != "":
			fmt.Fprintf(w, "The free name %s is not claimed: nobody approved this server at %s in time. Choose it again in HyperDrop Desktop under Settings, Servers, Domain.\n", h.freeName.FQDN, h.approvalURL)
		default:
			fmt.Fprintf(w, "The free name %s is not claimed: choose it again in HyperDrop Desktop under Settings, Servers, Domain.\n", h.freeName.FQDN)
		}
	}
	if h.in.DNSPending {
		fmt.Fprintln(w, "DNS is still spreading: links work once it reaches everyone, usually within a few minutes.")
	}
	printAuditLog(w, h.in.AuditLog)
	if h.failure != nil {
		fmt.Fprintf(env.Stderr, "error: %s\n", h.failure.Message)
	}
	return exit
}

// installRequest is the install job for target: a domain, or the free
// name's <name>, with form's choices for the new server. The person typed
// it, so the job asks no confirmation.
func installRequest(target flow.ConnectForm, domain, name, adminUser string, form flow.InstallForm) JobRequest {
	return JobRequest{Kind: jobs.KindInstall, Target: target, Agent: agentFor("install"),
		Params: jobs.Params{Domain: domain, FreeName: name, AdminUser: adminUser, ResetAdmin: form.ResetAdmin,
			AutoUpdateOff: !form.AutoUpdate, AuditLogOff: !form.AuditLog, PersonStarted: true}}
}

// installJobAnswer is install's --json answer when the install ran as a
// job: what installAnswer says but the secrets, which the window showed,
// and whether the person saved them there. Code and Message are set when
// the run failed after the server was installed, or the credentials were
// not saved.
type installJobAnswer struct {
	Code             string        `json:"code,omitempty"`
	Message          string        `json:"message,omitempty"`
	Server           string        `json:"server"`
	AdminUser        string        `json:"adminUser"`
	Version          string        `json:"version"`
	ServerID         string        `json:"serverID"`
	DNSPending       bool          `json:"dnsPending"`
	FreeName         *freeNameJSON `json:"freeName,omitempty"`
	CredentialsSaved bool          `json:"credentialsSaved"`
}

// errNotSaved is the failure of an install job that ended done with its
// credentials unsaved in the window.
var errNotSaved = &flow.CodedError{Code: "credentials-not-saved",
	Message: "the admin password and join code were not saved in the Server Management window and are gone: run install again with --reset-admin to set a new admin password"}

// installJob runs the install as a job and answers from its final state.
// A job that ended before the server was installed fails under its own
// code (install-failed when it has none). Once the server is installed the
// answer names it: exit 0 when the person saved the credentials, else 1,
// under the failure after the install or credentials-not-saved. A cancel
// or Ctrl-C after the install warns on stderr that the credentials shown
// in the window are gone.
func installJob(ctx context.Context, env Env, jsonMode bool, mode string, req JobRequest) int {
	s, interrupted, err := runJob(ctx, env, mode, req)
	installed := resultString(s, "server") != ""
	saved, _ := s.Result["credentialsSaved"].(bool)
	if installed && !saved && (err != nil || s.Status == jobs.StatusCancelled) {
		warn(env, "the server at %s is installed, but the admin password and join code shown in the Server Management window are gone: run install again with --reset-admin to set a new admin password", resultString(s, "server"))
	}
	if err != nil {
		return fail(env, jsonMode, "install-failed", err)
	}
	if !installed || s.Status == jobs.StatusCancelled {
		return fail(env, jsonMode, "install-failed", jobFailure(s, interrupted, "install-failed"))
	}
	a := installJobAnswer{Server: resultString(s, "server"), AdminUser: resultString(s, "adminUser"),
		Version: resultString(s, "version"), ServerID: resultString(s, "serverID"), CredentialsSaved: saved}
	a.DNSPending, _ = s.Result["dnsPending"].(bool)
	if fn, ok := s.Result["freeName"].(map[string]any); ok {
		a.FreeName = &freeNameJSON{}
		a.FreeName.FQDN, _ = fn["fqdn"].(string)
		a.FreeName.Claimed, _ = fn["claimed"].(bool)
	}
	var failure error
	switch {
	case s.Status != jobs.StatusDone:
		failure = jobFailure(s, interrupted, "install-failed")
	case !saved:
		failure = errNotSaved
	}
	exit := 0
	if failure != nil {
		exit = 1
		var ce *flow.CodedError
		if errors.As(failure, &ce) {
			a.Code, a.Message = ce.Code, ce.Message
		}
	}
	if jsonMode {
		writeJSON(env.Stdout, a)
		return exit
	}
	w := env.Stdout
	fmt.Fprintln(w, "HyperDrop Server is installed.")
	fmt.Fprintf(w, "Server:         %s\n", a.Server)
	fmt.Fprintf(w, "Login:          %s\n", a.AdminUser)
	if saved {
		fmt.Fprintln(w, "The admin password and join code were shown in the Server Management window.")
	}
	if saved && s.Next != "" {
		fmt.Fprintln(w)
		fmt.Fprintln(w, s.Next)
	}
	if on, ok := s.Result["auditLog"].(bool); ok {
		printAuditLog(w, &on)
	}
	if failure != nil {
		fmt.Fprintf(env.Stderr, "error: %s\n", failure.Error())
	}
	return exit
}

// printAuditLog writes the audit log's state as the installed server
// reported it, in the one-line installer's words: on, the sentence every
// installer shows and the command that turns it off on the box; off, where
// an administrator turns it on; nothing when the server did not say.
func printAuditLog(w io.Writer, on *bool) {
	switch {
	case on == nil:
	case *on:
		fmt.Fprintln(w, accountrule.AuditInstalledOn)
		fmt.Fprintln(w, "    "+accountrule.AuditOffOnTheBox)
	default:
		fmt.Fprintln(w, accountrule.AuditInstalledOff)
	}
}

// resultString is the string result field key of s, or empty.
func resultString(s jobs.State, key string) string {
	v, _ := s.Result[key].(string)
	return v
}
