package mcpserver

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/native"
	"hyperdrop/servermanagement/servers"
)

func readOnly() *mcp.ToolAnnotations { return &mcp.ToolAnnotations{ReadOnlyHint: true} }

func nonDestructive() *mcp.ToolAnnotations {
	no := false
	return &mcp.ToolAnnotations{DestructiveHint: &no}
}

// idempotent is a tool that writes, destroys nothing, and changes nothing
// more when repeated.
func idempotent() *mcp.ToolAnnotations {
	no := false
	return &mcp.ToolAnnotations{DestructiveHint: &no, IdempotentHint: true}
}

func destructive() *mcp.ToolAnnotations {
	yes := true
	return &mcp.ToolAnnotations{DestructiveHint: &yes}
}

type noArgs struct{}

// sshIn is the SSH login every tool that reaches a box takes. It has no
// password or passphrase: a job asks for those in its window.
type sshIn struct {
	Host    string `json:"host" jsonschema:"the box's address: an IPv4 address or a host name"`
	Port    int    `json:"port,omitempty" jsonschema:"the SSH port (default 22)"`
	User    string `json:"user,omitempty" jsonschema:"the SSH user: root (the default), or one with passwordless sudo"`
	Auth    string `json:"auth" jsonschema:"how to log in: key (a private key file, see ssh_keys), agent (a key held by ssh-agent) or password (the job asks the user for it in the Server Management window)"`
	KeyPath string `json:"key_path,omitempty" jsonschema:"the private key file, for auth key; if it has a passphrase the job asks the user for it in the Server Management window"`
	HostKey string `json:"host_key,omitempty" jsonschema:"the SHA256:... host key fingerprint the box must present on first contact; it must agree with the key Server Management recorded for a known box and never replaces it; empty uses the recorded key, or trusts the box on first contact"`
}

// form is in as a connection form. A password login is refused unless
// password is set: only a job asks for the password, in its window.
func (in sshIn) form(password bool) (flow.ConnectForm, error) {
	f := flow.ConnectForm{Host: strings.TrimSpace(in.Host), Port: in.Port, User: strings.TrimSpace(in.User),
		Auth: strings.TrimSpace(in.Auth), KeyPath: strings.TrimSpace(in.KeyPath), HostKey: strings.TrimSpace(in.HostKey)}
	bad := func(msg string) error { return &flow.CodedError{Code: "bad-target", Message: msg} }
	if f.Host == "" {
		return f, bad("host is required")
	}
	if f.Port == 0 {
		f.Port = 22
	}
	if f.Port < 1 || f.Port > 65535 {
		return f, bad("port must be between 1 and 65535")
	}
	if f.User == "" {
		f.User = "root"
	}
	if f.HostKey != "" && !strings.HasPrefix(f.HostKey, "SHA256:") {
		return f, bad("host_key takes a SHA256:... fingerprint")
	}
	switch f.Auth {
	case "key":
		if f.KeyPath == "" {
			return f, bad("auth key needs key_path")
		}
	case "agent":
		f.KeyPath = ""
	case "password":
		f.KeyPath = ""
		if !password {
			return f, &flow.CodedError{Code: "password-needed", Message: passwordNeeded}
		}
	default:
		return f, bad("auth is key, agent or password")
	}
	return f, nil
}

// passwordNeeded is check_server's refusal of a password login.
const passwordNeeded = "check_server cannot use a password: no tool takes one. Start the job you need (install_server, rescue_account, reset_two_factor or remove_server) with auth password; it asks the user for the password in the Server Management window."

// passphraseNeeded is check_server's refusal of an encrypted key.
const passphraseNeeded = "the key file has a passphrase, which check_server cannot ask for. Start the job you need (install_server, rescue_account, reset_two_factor or remove_server) with this key; it asks the user for the passphrase in the Server Management window."

func (t *tools) register(s *mcp.Server) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_servers",
		Description: "The servers this Server Management installed or added, each with its live status (online, unreachable or changed), the version it runs, and a newer released server when there is one.",
		Annotations: readOnly(),
	}, t.listServers)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "ssh_keys",
		Description: "The private key files in ~/.ssh, for auth key.",
		Annotations: readOnly(),
	}, t.sshKeys)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "check_server",
		Description: "Check a box over SSH before an install: its kernel, whether the user can run sudo, and the HyperDrop server it runs, if any (changed is set when a listed server now answers as a different one). Takes auth key or agent; for a password login start the job instead, which asks for it in the Server Management window. It never changes the server list.",
		Annotations: readOnly(),
	}, t.checkServer)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "confirm_server_identity",
		Description: "For a listed server that now answers as a different HyperDrop server (a job failed with server-changed, or check_server says changed) or presents a new SSH host key (host-key-changed): runs the same SSH check and records the server's current identity as trusted, so reset and removal jobs run again. When the box presents a new SSH host key, it answers a job_id instead: the job's Server Management window shows the key the box presents and only the user trusts it there; poll get_job. Ask the user first whether the box was reinstalled on purpose. Takes auth key or agent.",
		Annotations: idempotent(),
	}, t.confirmIdentity)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "install_server",
		Description: "Start installing the newest HyperDrop server on a box over SSH, with exactly one of domain (one the user owns) or free_name (<name>.hyperdrop.link). Answers a job_id at once: poll get_job. The Server Management window opens at once for the user to confirm the install, which touches nothing on the box until they do and which no answer confirms, then asks for what else the job needs (the SSH password, an approval, the admin password and join code at the end). On a box that already has an admin, the user chooses in that window whether to set a new admin password.",
		Annotations: destructive(),
	}, t.installServer)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "rescue_account",
		Description: "Start an account rescue using the box's SSH access: a new password for any account on the server, its second factor off, or both, for when nobody can sign in as an administrator or an authenticator is lost. Answers a job_id at once: poll get_job. The Server Management window lists the server's accounts (administrators only on a server older than 1.6.3, which says so), and the user picks the account there, chooses what to change, types any new password twice and confirms; account, reset_sign_in and clear_two_factor only propose, no tool carries the password and no answer confirms it. get_job's result is {account, role, passwordSet, twoFactorCleared, serverVersion, othersHidden}.",
		Annotations: destructive(),
	}, t.rescueAccount)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "reset_two_factor",
		Description: "Start turning one account's second factor off using the box's SSH access; rescue_account does this and more. Answers a job_id at once: poll get_job. The user always confirms the reset in the Server Management window, which names the account and the host, and no answer confirms it.",
		Annotations: destructive(),
	}, t.resetTwoFactor)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "remove_server",
		Description: "Start removing HyperDrop from a box. Answers a job_id at once; the user always confirms the removal in the Server Management window by typing the host, and no answer confirms it.",
		Annotations: destructive(),
	}, t.removeServer)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "synology_guide",
		Description: "The steps to install HyperDrop on a Synology NAS: package page and source, how DSM installs it, the install wizard's values, router forwards and the page for ports already taken, and for a domain the two DNS records at this network's public IPv4. The long instructions are web pages (installSteps, and refused for a Package Center that refuses the package); send the person there rather than repeating them.",
		Annotations: readOnly(),
	}, t.synologyGuide)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "get_job",
		Description: "A job's state: its status (running, waiting, done, failed, cancelled), what it waits for, its steps and log, its non-secret result, its error, whether its window is open, and the next sentence to relay.",
		Annotations: readOnly(),
	}, t.getJob)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "answer_job",
		Description: "Answer a job: approved once the user approved a free name, or cancel to stop the job. A password, a code, an install's, a removal's, a two-factor reset's or an account rescue's confirmation, a new admin password for a box that already has an admin, and saving the credentials are the user's, in the Server Management window.",
		Annotations: nonDestructive(),
	}, t.answerJob)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "show_job",
		Description: "Open the job's Server Management window again, for a user who closed it or cannot find it.",
		Annotations: nonDestructive(),
	}, t.showJob)
}

// ---- servers ----

// serverEntry is one row of list_servers: the row's own fields and its
// live probe.
type serverEntry struct {
	servers.Row
	Status      string `json:"status"`
	LiveVersion string `json:"liveVersion,omitempty"`
	Latest      string `json:"latest,omitempty"`
}

type listServersOut struct {
	Servers []serverEntry `json:"servers"`
	Update  *UpdateNotice `json:"update,omitempty"`
}

func (t *tools) listServers(ctx context.Context, _ *mcp.CallToolRequest, _ noArgs) (*mcp.CallToolResult, listServersOut, error) {
	rows, err := t.list.Load()
	if err != nil {
		return nil, listServersOut{}, t.refuse("list-failed", err.Error())
	}
	statuses := native.ProbeAll(ctx, t.a, rows)
	out := listServersOut{Servers: []serverEntry{}, Update: t.update()}
	for i, r := range rows {
		out.Servers = append(out.Servers, serverEntry{Row: r, Status: statuses[i].State, LiveVersion: statuses[i].Version, Latest: statuses[i].Latest})
	}
	return nil, out, nil
}

type sshKeysOut struct {
	Keys   []string      `json:"keys"`
	Update *UpdateNotice `json:"update,omitempty"`
}

func (t *tools) sshKeys(ctx context.Context, _ *mcp.CallToolRequest, _ noArgs) (*mcp.CallToolResult, sshKeysOut, error) {
	keys := t.a.SSHKeys(ctx)
	if keys == nil {
		keys = []string{}
	}
	return nil, sshKeysOut{Keys: keys, Update: t.update()}, nil
}

type checkOut struct {
	Uname            string `json:"uname"`
	Sudo             string `json:"sudo"`
	InstalledVersion string `json:"installedVersion,omitempty"`
	ServerID         string `json:"serverID,omitempty"`
	// Changed is set when the listed server now answers with another
	// identity than the one recorded; only confirm_server_identity records
	// the new one.
	Changed bool          `json:"changed,omitempty"`
	Update  *UpdateNotice `json:"update,omitempty"`
	// Log is the tail of the installed server's own log, which by
	// construction holds no secret (server/internal/api/responselog.go).
	Log string `json:"log,omitempty"`
}

// sshCheck is check_server's and confirm_server_identity's SSH half: in as a
// connection form (key or agent only) and the box's verdict, the host key
// checked on the way. A host_key that disagrees with the key Server Management
// recorded is refused before anything dials.
func (t *tools) sshCheck(ctx context.Context, in sshIn) (flow.ConnectForm, flow.CheckResult, error) {
	f, err := in.form(false)
	if err != nil {
		return f, flow.CheckResult{}, t.fail(err)
	}
	res, err := t.check(ctx, f)
	if err != nil {
		return f, res, t.checkFailure(err)
	}
	return f, res, nil
}

// check is the SSH check of f, a host_key that disagrees with the key
// Server Management recorded refused (flow.HostKeyChanged) before it dials.
func (t *tools) check(ctx context.Context, f flow.ConnectForm) (flow.CheckResult, error) {
	if err := t.a.CheckHostKey(f); err != nil {
		return flow.CheckResult{}, err
	}
	return t.a.Check(ctx, f)
}

// checkFailure is a failed check as a tool's error result: an encrypted key
// is passphrase-needed, anything else as fail answers it.
func (t *tools) checkFailure(err error) error {
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		return t.refuse("passphrase-needed", passphraseNeeded)
	}
	return t.fail(err)
}

// checkServer never writes: it reports the server a box answers as, a
// listed row's identity included, and leaves the list as it is.
func (t *tools) checkServer(ctx context.Context, _ *mcp.CallToolRequest, in sshIn) (*mcp.CallToolResult, checkOut, error) {
	f, res, err := t.sshCheck(ctx, in)
	if err != nil {
		return nil, checkOut{}, err
	}
	out := checkOut{Uname: res.Uname, Sudo: res.Sudo, Update: t.update(), Log: res.Log}
	row, ok := listedRow(t.list, f)
	if !ok {
		// An unlisted box is probed at its host: its address, or a name
		// that may be the server's domain.
		row = servers.Row{Host: f.Host, Port: f.Port, Domain: f.Host}
	}
	st := t.a.Identity(ctx, row)
	if st.State == "online" || st.State == "changed" {
		out.InstalledVersion, out.ServerID = st.Version, st.ServerID
		out.Changed = st.State == "changed"
	}
	return nil, out, nil
}

type confirmOut struct {
	Uname            string `json:"uname,omitempty"`
	Sudo             string `json:"sudo,omitempty"`
	InstalledVersion string `json:"installedVersion,omitempty"`
	ServerID         string `json:"serverID,omitempty"`
	// JobID, Window and Next are set instead when the box presents a new
	// SSH host key: the job's window asks the person to trust it.
	JobID  string        `json:"job_id,omitempty"`
	Window string        `json:"window,omitempty"`
	Next   string        `json:"next,omitempty"`
	Update *UpdateNotice `json:"update,omitempty"`
}

// confirmIdentity is confirm_server_identity: once the SSH check of a listed
// server passes (its host key included), the identity and version the
// server reports are recorded on its row (native.Repin), which clears a
// changed status. An unlisted target is refused before anything dials, and
// a server that answers with no identity records nothing. A box that
// presents a new SSH host key starts a confirm-identity job instead, whose
// window shows the key the box presented for the person to trust; the key
// is the one the job itself observes, never one the agent names, and a
// host_key that disagrees with the recorded key is refused.
func (t *tools) confirmIdentity(ctx context.Context, req *mcp.CallToolRequest, in sshIn) (*mcp.CallToolResult, confirmOut, error) {
	f, err := in.form(false)
	if err != nil {
		return nil, confirmOut{}, t.fail(err)
	}
	if _, ok := listedRow(t.list, f); !ok {
		return nil, confirmOut{}, t.refuse("no-such-server", "no listed server is "+net.JoinHostPort(f.Host, strconv.Itoa(f.Port))+"; only a listed server has an identity to confirm")
	}
	res, err := t.check(ctx, f)
	var changed *flow.HostKeyChanged
	if errors.As(err, &changed) && changed.Presented != "" {
		return t.trustInWindow(req, f)
	}
	if err != nil {
		return nil, confirmOut{}, t.checkFailure(err)
	}
	row, repinned, err := native.Repin(ctx, t.a, t.list, f.Host, f.Port)
	if err != nil {
		return nil, confirmOut{}, t.refuse("list-failed", err.Error())
	}
	if !repinned || row.ServerID == "" {
		return nil, confirmOut{}, t.refuse("no-identity", "the SSH check passed, but the HyperDrop server did not answer with its identity; nothing was recorded")
	}
	return nil, confirmOut{Uname: res.Uname, Sudo: res.Sudo, InstalledVersion: row.Version, ServerID: row.ServerID, Update: t.update()}, nil
}

// trustInWindow starts the confirm-identity job for f, whose window asks
// the person to trust the new host key, and answers its id.
func (t *tools) trustInWindow(req *mcp.CallToolRequest, f flow.ConnectForm) (*mcp.CallToolResult, confirmOut, error) {
	if !t.canOpen() {
		return nil, confirmOut{}, t.refuse("window-failed", noWindow)
	}
	j, err := t.m.Start(jobs.KindConfirmIdentity, f, jobs.Params{}, agentName(req))
	if err != nil {
		return nil, confirmOut{}, t.fail(err)
	}
	return nil, confirmOut{JobID: j.ID(), Window: j.State().Window,
		Next:   "The box presents a new SSH host key: ask the person to compare it in the Server Management window with the one their provider shows, and trust it there only if the box was rebuilt on purpose; poll get_job.",
		Update: t.update()}, nil
}

// listedRow is the row of list f names, if any.
func listedRow(list servers.Store, f flow.ConnectForm) (servers.Row, bool) {
	rows, err := list.Load()
	if err != nil {
		return servers.Row{}, false
	}
	return servers.Find(rows, net.JoinHostPort(f.Host, strconv.Itoa(f.Port)))
}

// ---- jobs ----

type installIn struct {
	sshIn
	Domain     string `json:"domain,omitempty" jsonschema:"a domain the user owns, whose DNS they can edit; give this or free_name"`
	FreeName   string `json:"free_name,omitempty" jsonschema:"a free <name>.hyperdrop.link address: 5 to 32 letters, digits and hyphens; give this or domain"`
	AdminUser  string `json:"admin_user,omitempty" jsonschema:"the administrator account's username (default admin)"`
	AutoUpdate *bool  `json:"auto_update,omitempty" jsonschema:"true or left out makes a new server install each signed HyperDrop release on its own; false leaves each release for an administrator to install. Ask the user; a box that already runs HyperDrop keeps its setting"`
}

type resetIn struct {
	sshIn
	Account string `json:"account" jsonschema:"the account whose second factor to turn off"`
}

type rescueIn struct {
	sshIn
	Account        string `json:"account,omitempty" jsonschema:"the account to propose; the user picks the account in the Server Management window, which lists every one"`
	ResetSignIn    bool   `json:"reset_sign_in,omitempty" jsonschema:"propose setting a new password, which the user types twice in the Server Management window; no tool carries it"`
	ClearTwoFactor bool   `json:"clear_two_factor,omitempty" jsonschema:"propose turning the account's second factor off"`
}

type removeIn struct {
	sshIn
	Purge bool `json:"purge,omitempty" jsonschema:"also delete the data directory and the service user (every share is lost)"`
}

type startOut struct {
	JobID  string        `json:"job_id"`
	Window string        `json:"window"`
	Update *UpdateNotice `json:"update,omitempty"`
}

func (t *tools) installServer(_ context.Context, req *mcp.CallToolRequest, in installIn) (*mcp.CallToolResult, startOut, error) {
	return t.start(req, jobs.KindInstall, in.sshIn, jobs.Params{Domain: in.Domain, FreeName: in.FreeName, AdminUser: in.AdminUser,
		AutoUpdateOff: in.AutoUpdate != nil && !*in.AutoUpdate})
}

func (t *tools) resetTwoFactor(_ context.Context, req *mcp.CallToolRequest, in resetIn) (*mcp.CallToolResult, startOut, error) {
	return t.start(req, jobs.KindResetTwoFactor, in.sshIn, jobs.Params{Account: in.Account})
}

func (t *tools) rescueAccount(_ context.Context, req *mcp.CallToolRequest, in rescueIn) (*mcp.CallToolResult, startOut, error) {
	return t.start(req, jobs.KindRescueAccount, in.sshIn, jobs.Params{Account: in.Account, SetPassword: in.ResetSignIn, ClearTwoFactor: in.ClearTwoFactor})
}

func (t *tools) removeServer(_ context.Context, req *mcp.CallToolRequest, in removeIn) (*mcp.CallToolResult, startOut, error) {
	return t.start(req, jobs.KindRemove, in.sshIn, jobs.Params{Purge: in.Purge})
}

// noWindow is a start's refusal on a machine where no job window can open:
// the job could neither ask for a secret nor hand back an install's
// credentials.
const noWindow = "no Server Management window can open on this machine: run the job in a terminal with hyperdrop-server-management"

// start starts a job of kind and answers its id at once. The job opens its
// window itself (needsPerson) whenever it waits for the person, and on a
// machine where no window can open it is refused window-failed before it
// starts; a host_key that disagrees with the key Server Management recorded is
// refused host-key-changed before it starts.
func (t *tools) start(req *mcp.CallToolRequest, kind jobs.Kind, login sshIn, p jobs.Params) (*mcp.CallToolResult, startOut, error) {
	f, err := login.form(true)
	if err != nil {
		return nil, startOut{}, t.fail(err)
	}
	if err := t.a.CheckHostKey(f); err != nil {
		return nil, startOut{}, t.fail(err)
	}
	if err := p.Check(kind); err != nil {
		return nil, startOut{}, t.fail(err)
	}
	if !t.canOpen() {
		return nil, startOut{}, t.refuse("window-failed", noWindow)
	}
	j, err := t.m.Start(kind, f, p, agentName(req))
	if err != nil {
		return nil, startOut{}, t.fail(err)
	}
	return nil, startOut{JobID: j.ID(), Window: j.State().Window, Update: t.update()}, nil
}

type jobIn struct {
	JobID string `json:"job_id" jsonschema:"the job id a start answered"`
}

// jobOut is a job's state as get_job and answer_job answer it.
type jobOut struct {
	jobs.State
	Update *UpdateNotice `json:"update,omitempty"`
}

// job finds the job id names.
func (t *tools) job(id string) (*jobs.Job, error) {
	j, ok := t.m.Get(strings.TrimSpace(id))
	if !ok {
		return nil, t.refuse("no-such-job", "this Server Management has no job by that id")
	}
	return j, nil
}

func (t *tools) getJob(_ context.Context, _ *mcp.CallToolRequest, in jobIn) (*mcp.CallToolResult, jobOut, error) {
	j, err := t.job(in.JobID)
	if err != nil {
		return nil, jobOut{}, err
	}
	return nil, jobOut{State: j.State(), Update: t.update()}, nil
}

type answerIn struct {
	JobID  string `json:"job_id" jsonschema:"the job id"`
	Answer string `json:"answer" jsonschema:"approved once the user approved the free name; cancel to stop the job"`
}

func (t *tools) answerJob(_ context.Context, _ *mcp.CallToolRequest, in answerIn) (*mcp.CallToolResult, jobOut, error) {
	j, err := t.job(in.JobID)
	if err != nil {
		return nil, jobOut{}, err
	}
	if err := j.Answer(in.Answer); err != nil {
		return nil, jobOut{}, t.fail(err)
	}
	return nil, jobOut{State: j.State(), Update: t.update()}, nil
}

type showOut struct {
	Window string        `json:"window"`
	Update *UpdateNotice `json:"update,omitempty"`
}

func (t *tools) showJob(_ context.Context, _ *mcp.CallToolRequest, in jobIn) (*mcp.CallToolResult, showOut, error) {
	j, err := t.job(in.JobID)
	if err != nil {
		return nil, showOut{}, err
	}
	if err := t.window(j, true); err != nil {
		return nil, showOut{}, t.fail(err)
	}
	return nil, showOut{Window: j.State().Window, Update: t.update()}, nil
}

// ---- synology ----

type synologyIn struct {
	Domain    string `json:"domain,omitempty" jsonschema:"a domain the user owns for the NAS; give this or free_name"`
	FreeName  string `json:"free_name,omitempty" jsonschema:"a free <name>.hyperdrop.link address for the NAS; give this or domain"`
	PublicIP  string `json:"public_ip,omitempty" jsonschema:"the router's public IPv4 for the DNS records; detected when left out"`
	AdminUser string `json:"admin_user,omitempty" jsonschema:"the Admin username to type into the install wizard; admin when left out"`
}

type synologyOut struct {
	PackagePage   string `json:"packagePage"`
	PackageSource string `json:"packageSource"`
	DSMNote       string `json:"dsmNote"`
	// InstallSteps is the site's step-by-step guide; Refused is its
	// troubleshooting entry for a Package Center that refuses the package.
	InstallSteps string `json:"installSteps"`
	Refused      string `json:"refused"`
	// Wizard is what to type into the package's install wizard.
	Wizard    string   `json:"wizard"`
	HTTPPort  int      `json:"httpPort"`
	HTTPSPort int      `json:"httpsPort"`
	Forwards  []string `json:"forwards"`
	// ForwardHelp says when the certificate arrives and links the page
	// for router ports already taken (ReverseProxyPage).
	ForwardHelp      string `json:"forwardHelp"`
	ReverseProxyPage string `json:"reverseProxyPage"`
	// PublicIP and Records are a domain's: the two A records at the
	// router's public IPv4. PublicIPNote says why they are missing.
	PublicIP     string        `json:"publicIP,omitempty"`
	Records      []flow.Record `json:"records,omitempty"`
	PublicIPNote string        `json:"publicIPNote,omitempty"`
	FolderHint   string        `json:"folderHint"`
	Update       *UpdateNotice `json:"update,omitempty"`
}

func (t *tools) synologyGuide(ctx context.Context, _ *mcp.CallToolRequest, in synologyIn) (*mcp.CallToolResult, synologyOut, error) {
	rawDomain, rawName := strings.TrimSpace(in.Domain), strings.TrimSpace(in.FreeName)
	if (rawDomain == "") == (rawName == "") {
		return nil, synologyOut{}, t.refuse("bad-params", "the guide takes exactly one of a domain and a free name")
	}
	out := synologyOut{
		PackagePage: flow.SynologyDownloadURL, PackageSource: flow.SynologyPackageSource, DSMNote: flow.SynologyDSMNote,
		InstallSteps: flow.SynologyInstallStepsURL, Refused: flow.SynologyRefusedURL,
		HTTPPort: flow.SynologyHTTPPort, HTTPSPort: flow.SynologyHTTPSPort,
		Forwards:    flow.SynologyForwardRules(flow.SynologyHTTPPort, flow.SynologyHTTPSPort, rawName != ""),
		ForwardHelp: flow.SynologyForwardHelp, ReverseProxyPage: flow.SynologyReverseProxyURL,
		FolderHint: flow.SynologyLinkedFolderHint, Update: t.update(),
	}
	adminUser := strings.TrimSpace(in.AdminUser)
	if adminUser != "" && !flow.ValidUsername(adminUser) {
		return nil, synologyOut{}, t.refuse("bad-params", "admin_user takes "+flow.UsernameRule)
	}
	if rawName != "" {
		name := flow.NormalizeName(rawName)
		if !flow.LooksLikeAName(name) {
			return nil, synologyOut{}, t.refuse("bad-params", strconv.Quote(rawName)+" is not a free name: "+flow.NameRule)
		}
		out.Wizard = flow.SynologyWizardSummary(adminUser, "", name)
		return nil, out, nil
	}
	domain, ok := flow.UsableDomain(rawDomain)
	if !ok {
		return nil, synologyOut{}, t.refuse("bad-params", strconv.Quote(rawDomain)+" is not a domain name")
	}
	out.Wizard = flow.SynologyWizardSummary(adminUser, domain, "")
	ip := strings.TrimSpace(in.PublicIP)
	if ip != "" && !isIPv4(ip) {
		return nil, synologyOut{}, t.refuse("bad-params", "public_ip takes the router's public IPv4 address")
	}
	if ip == "" {
		if detected, err := t.a.PublicIP(ctx); err == nil && isIPv4(detected) {
			ip = detected
		}
	}
	if ip == "" {
		out.PublicIPNote = "This network's public IPv4 could not be detected; ask the user for the one their router shows and call synology_guide again with public_ip for the two DNS records."
		return nil, out, nil
	}
	out.PublicIP = ip
	out.Records = flow.SynologyRecords(domain, ip)
	return nil, out, nil
}

// isIPv4 says whether s is a dotted IPv4 address.
func isIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil && !strings.Contains(s, ":")
}
