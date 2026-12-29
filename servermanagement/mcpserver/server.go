// Package mcpserver is Server Management's MCP server: the tools an AI agent
// uses to check, install, reset and remove a HyperDrop server and to guide a
// Synology install. The install, reset and removal run as jobs (package
// jobs) that return at once; the agent polls get_job. No tool takes or
// answers a secret: the SSH password, a key's passphrase, an authenticator
// code, the removal's confirmation and the credentials an install hands
// back live only in the job and its Server Management window, which opens
// whenever a job waits for the person.
package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hyperdrop/core/agents"
	"hyperdrop/servermanagement"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/native"
	"hyperdrop/servermanagement/servers"
	"hyperdrop/servermanagement/update"
)

// Actions is what the tools call directly, outside any job; *native.Actions
// is one.
type Actions interface {
	SSHKeys(ctx context.Context) []string
	Check(ctx context.Context, f flow.ConnectForm) (flow.CheckResult, error)
	// CheckHostKey refuses a form whose host key disagrees with the one
	// Server Management recorded for its host, before anything dials.
	CheckHostKey(f flow.ConnectForm) error
	Identity(ctx context.Context, r servers.Row) native.Status
	LatestRelease(ctx context.Context) string
	PublicIP(ctx context.Context) (string, error)
}

var _ Actions = (*native.Actions)(nil)

// UpdateNotice names a Server Management release newer than the one running; it
// rides on every tool result as "update", with Message the sentence the
// agent relays (UpdateMessage). No tool installs it: the person updates
// in Server Management (Update now, or the download link where no signed build
// is published for the computer) or, for a packaged copy, with its package
// manager, and this MCP server keeps running its
// own version until it is restarted.
type UpdateNotice struct {
	Version string   `json:"version"`
	Notes   []string `json:"notes"`
	URL     string   `json:"url"`
	Message string   `json:"message"`
}

// UpdateMessage is the sentence an update notice carries for version; command
// is the package manager's for a packaged copy, "" for any other.
func UpdateMessage(version, command string) string {
	if command != "" {
		return "Server Management " + version + " is available: ask the person to update it with `" + command + "`, then restart this MCP server."
	}
	return "Server Management " + version + " is available: ask the person to update it in Server Management (Update now, or its download link), then restart this MCP server."
}

// withMessage wraps update so each notice it answers carries its Message.
func withMessage(update func() *UpdateNotice) func() *UpdateNotice {
	return func() *UpdateNotice {
		n := update()
		if n == nil {
			return nil
		}
		c := *n
		c.Message = UpdateMessage(c.Version, servermanagement.UpgradeCommand(servermanagement.Package))
		return &c
	}
}

// instructions are returned at initialization. They name the workflow, so
// an agent reaches for check_server and install_server rather than a shell,
// and the rules that keep every secret in the Server Management window.
const instructions = "Use these tools to set up a HyperDrop share server: install it on a Linux VPS over SSH, check a box, rescue an account (a new password or two-factor off, rescue_account), remove it, or guide an install on a Synology NAS (synology_guide). " +
	"Workflow: pick the SSH login (ssh_keys lists local keys), run check_server first, then install_server. Installs, rescues, resets and removals run as jobs that answer a job_id at once: poll get_job until its status is done, failed or cancelled, and relay its next sentence. " +
	"When a job's status is waiting, tell the user the Server Management window needs them; show_job opens that window again if they closed it. When get_job shows a job waiting with window none, call show_job: its window never opened. " +
	"A job that fails with server-changed found a listed server answering as a different one: ask the user whether the box was reinstalled on purpose, and only then call confirm_server_identity. " +
	"A refusal with host-key-changed means the box presents another SSH host key than the one Server Management recorded: never pass a fingerprint as host_key to get past it; ask the user whether the box was rebuilt on purpose, and only then call confirm_server_identity without host_key, which asks the user to trust the new key in the Server Management window. " +
	"Never ask the user for a password, code or passphrase in chat; point them to the Server Management window, which asks for each one itself. No tool takes a password. " +
	"An install, a removal, an account rescue and a two-factor reset are always confirmed by the user in the window: install_server, remove_server, rescue_account or reset_two_factor starts one, and no answer confirms it; in a rescue the user also picks the account and types any new password there. No tool forgets a listed server: the person forgets one in Server Management's list. answer_job answers only a free name's approval (approved) or cancels; on a box that already has an admin, the user chooses in the window whether to set a new admin password. " +
	"When a result carries update, relay its message once. No tool updates Server Management."

// Runners are the jobs' runners over d (jobs.Runners) for this MCP
// server's Manager: a job refused for a changed server names
// confirm_server_identity.
func Runners(d jobs.Deps) map[jobs.Kind]jobs.RunFunc {
	d.Confirm = func(host string) string {
		return "if the box was reinstalled on purpose, call confirm_server_identity on " + host
	}
	return jobs.Runners(d)
}

// launchFunc opens a job's window from its record; jobs.Launch is the one
// NewServer uses.
type launchFunc func(configDir, id string) error

// NewServer is the MCP server over m, whose jobs it starts, and a, whose
// checks it runs, with list the server list. version names this Server
// Management; each client that starts a session is recorded in the use record
// at usePath (agents.RecordUse), "" recording nothing; update answers a
// newer release, or nil, for every tool result, which carries it with its
// Message. It
// sets m.OnWait, so each job opens its window when it needs the person,
// and refuses every job before it starts on a machine where no window can
// open (jobs.CanOpenWindow).
func NewServer(m *jobs.Manager, a Actions, list servers.Store, version, usePath string, update func() *UpdateNotice) *mcp.Server {
	return newServer(m, a, list, version, usePath, update, jobs.Launch,
		func() bool { return jobs.CanOpenWindow(runtime.GOOS, os.Getenv, exec.LookPath) })
}

func newServer(m *jobs.Manager, a Actions, list servers.Store, version, usePath string, update func() *UpdateNotice, launch launchFunc, canOpen func() bool) *mcp.Server {
	if update == nil {
		update = func() *UpdateNotice { return nil }
	}
	t := &tools{m: m, a: a, list: list, update: withMessage(update), windows: &jobs.Windows{Launch: launch}, canOpen: canOpen}
	m.OnWait = t.needsPerson
	s := mcp.NewServer(&mcp.Implementation{Name: "hyperdrop-server-management", Version: version},
		&mcp.ServerOptions{Instructions: instructions, InitializedHandler: agents.InitializedHandler(usePath)})
	t.register(s)
	return s
}

// tools holds what every tool works with.
type tools struct {
	m       *jobs.Manager
	a       Actions
	list    servers.Store
	update  func() *UpdateNotice
	windows *jobs.Windows
	// canOpen reports whether a job's window can open on this machine.
	canOpen func() bool
}

// needsPerson is the Manager's OnWait: a job waiting for the person gets
// its window. A window that does not open is noted in the job's log.
func (t *tools) needsPerson(j *jobs.Job) {
	if err := t.window(j, false); err != nil && !errors.Is(err, errEnded) {
		j.AddLog("The Server Management window did not open: " + err.Error())
	}
}

// errEnded is window's answer for a job that has ended.
var errEnded = jobs.ErrJobEnded

// window makes sure j's page is served and a window shows it
// (jobs.Windows.Show); reopen (show_job) always opens a new window on a
// fresh token.
func (t *tools) window(j *jobs.Job, reopen bool) error {
	return t.windows.Show(j, reopen)
}

// agentName is the MCP client's name and version from its initialize
// request, the job's "Requested by" line: printable characters only,
// bounded, and empty when the client named nothing (the window then reads
// "your AI agent").
func agentName(req *mcp.CallToolRequest) string {
	if req == nil || req.Session == nil {
		return ""
	}
	p := req.Session.InitializeParams()
	if p == nil || p.ClientInfo == nil {
		return ""
	}
	name := strings.TrimSpace(printable(p.ClientInfo.Name) + " " + printable(p.ClientInfo.Version))
	if r := []rune(name); len(r) > maxAgentName {
		name = strings.TrimSpace(string(r[:maxAgentName]))
	}
	return name
}

// maxAgentName bounds the agent's name as a job shows it.
const maxAgentName = 64

// printable is s without control or other unprintable characters.
func printable(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s))
}

// toolError is a tool's refusal as the agent reads it: the text of the
// error result is {"code","message"}, with the update notice when there is
// one.
type toolError struct {
	Code    string        `json:"code"`
	Message string        `json:"message"`
	Update  *UpdateNotice `json:"update,omitempty"`
}

func (e *toolError) Error() string {
	b, _ := json.Marshal(e)
	return string(b)
}

// fail is err as a tool's error result: a coded error keeps its code,
// anything else is code "failed". A changed host key names its host and
// how the person trusts the new key, never a fingerprint.
func (t *tools) fail(err error) error {
	e := &toolError{Code: "failed", Message: err.Error(), Update: t.update()}
	var hk *flow.HostKeyChanged
	var ce *flow.CodedError
	switch {
	case errors.As(err, &hk):
		e.Code, e.Message = "host-key-changed", hostKeyChanged(hk.Host)
	case errors.As(err, &ce):
		e.Code, e.Message = ce.Code, ce.Message
	}
	return e
}

// hostKeyChanged is a host-key-changed refusal of host as the agent reads
// it.
func hostKeyChanged(host string) string {
	return "the SSH host key of " + host + " is not the one Server Management recorded for it, so nothing was sent to it. " +
		"Only the person can trust a new key: ask them whether the box was rebuilt on purpose, and if it was, call confirm_server_identity for it without host_key, " +
		"which asks them to compare and trust the key the box presents in the Server Management window (a server that is not listed is added with Add existing in Server Management, which asks the same)."
}

// refuse is a coded refusal as a tool's error result.
func (t *tools) refuse(code, message string) error {
	return t.fail(&flow.CodedError{Code: code, Message: message})
}

// checkUpdate is update.Cached, replaced in tests.
var checkUpdate = update.Cached

// WatchUpdate asks once, in the background, whether a newer Server Management
// is released (update.Cached over update.ManifestURL: the answer cached
// for an hour in configDir, the request bounded to ten seconds), and
// answers the func NewServer takes: nil until that answer arrives, and
// whenever it names no newer release.
func WatchUpdate(ctx context.Context, configDir string) func() *UpdateNotice {
	var (
		mu     sync.Mutex
		notice *UpdateNotice
	)
	go func() {
		n, ok := checkUpdate(ctx, http.DefaultClient, filepath.Join(configDir, "update-check.json"),
			update.ManifestURL(), servermanagement.Version, servermanagement.Build, servermanagement.DownloadPage)
		if !ok {
			return
		}
		mu.Lock()
		notice = &UpdateNotice{Version: n.Version, Notes: n.Notes, URL: n.URL}
		mu.Unlock()
	}()
	return func() *UpdateNotice {
		mu.Lock()
		defer mu.Unlock()
		return notice
	}
}
