package mcpserver

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"

	"hyperdrop/core/agents"
	"hyperdrop/servermanagement"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/native"
	"hyperdrop/servermanagement/servers"
	"hyperdrop/servermanagement/update"
)

// The secrets the fakes hand the jobs; no tool result may carry any of them.
const (
	sshPW      = "Ssh-Pw-7c1e0b"
	adminPW    = "Admin-Pw-4d93aa"
	joinSecret = "HDJOIN-5e6f7a8b9c"
)

// wrongPW is an SSH password the fake refuses, for a failed install.
const wrongPW = "Wrong-Pw-2b8f61"

// sessionTok is the session token an echoing install signs in with.
const sessionTok = "Sess-Tok-91ac3e"

// rescueNewPW is the new password a rescue's window is given.
const rescueNewPW = "Rescue-Pw-6a2c9d"

var secrets = []string{sshPW, adminPW, joinSecret, wrongPW, sessionTok, rescueNewPW}

// askDomain is the domain whose install asks the admin-exists question.
const askDomain = "ask.example.com"

// fakeActions answers the tools' direct calls.
type fakeActions struct {
	mu       sync.Mutex
	keys     []string
	checkRes flow.CheckResult
	checkErr error
	checks   []flow.ConnectForm
	status   native.Status
	probed   []servers.Row
	latest   string
	publicIP string
	ipErr    error
	// hostKeyErr answers CheckHostKey.
	hostKeyErr error
}

func (f *fakeActions) CheckHostKey(flow.ConnectForm) error { return f.hostKeyErr }

func (f *fakeActions) SSHKeys(context.Context) []string { return f.keys }

func (f *fakeActions) Check(_ context.Context, form flow.ConnectForm) (flow.CheckResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checks = append(f.checks, form)
	return f.checkRes, f.checkErr
}

func (f *fakeActions) Identity(_ context.Context, r servers.Row) native.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.probed = append(f.probed, r)
	return f.status
}

func (f *fakeActions) LatestRelease(context.Context) string { return f.latest }

func (f *fakeActions) PublicIP(context.Context) (string, error) { return f.publicIP, f.ipErr }

// fakeRunner is the jobs' SSH and API work: an install that answers the
// admin password and a join code, a reset and a removal that succeed.
// provisioning, when set, holds Provision until it is closed.
type fakeRunner struct {
	// calls counts every call.
	calls        atomic.Int32
	provisioning chan struct{}
	// identity answers Identity; the zero value answers online.
	identity native.Status
	// resets counts ResetSecondFactor calls, rescues RescueAccount calls.
	resets  atomic.Int32
	rescues atomic.Int32
	// echo makes the box print back every secret the run holds: the SSH
	// password, and the admin password and session token once noted.
	echo bool
	// fail makes Provision and ResetSecondFactor fail with an error whose
	// message carries the SSH password and the admin password.
	fail bool
	// autoUpdate is the automatic-update choice the last Provision carried.
	autoUpdate atomic.Bool
}

func (f *fakeRunner) Provision(ctx context.Context, form flow.InstallForm, onEvent func(flow.Event), ask func(flow.Question) flow.Answer) (flow.Installed, error) {
	f.calls.Add(1)
	f.autoUpdate.Store(form.AutoUpdate)
	if form.Password != "" && form.Password != sshPW {
		return flow.Installed{}, errors.New("wrong ssh password")
	}
	onEvent(flow.Event{Kind: "phase", Label: "install"})
	if f.echo || f.fail {
		flow.NoteSecret(ctx, adminPW)
	}
	if f.echo {
		onEvent(flow.Event{Kind: "output", Line: "remote: ssh " + form.Password + " admin " + adminPW})
		flow.NoteSecret(ctx, sessionTok)
		onEvent(flow.Event{Kind: "output", Line: "remote: token " + sessionTok})
	}
	if f.fail {
		return flow.Installed{}, errors.New("ssh: disconnect from the peer: " + form.Password + " " + adminPW)
	}
	if form.Domain == askDomain && ask(flow.Question{Kind: "admin-exists", Admins: []string{"admin"}}) == "cancel" {
		return flow.Installed{}, &flow.CodedError{Code: "admin-exists", Message: "the server already has an admin"}
	}
	if f.provisioning != nil {
		select {
		case <-f.provisioning:
		case <-ctx.Done():
			return flow.Installed{}, ctx.Err()
		}
	}
	return flow.Installed{BaseURL: "https://" + form.Domain, Username: "admin", Password: adminPW,
		ServerID: "sid-1", Version: "4.2.0"}, nil
}

func (f *fakeRunner) Check(context.Context, flow.ConnectForm) (flow.CheckResult, error) {
	f.calls.Add(1)
	return flow.CheckResult{Uname: "Linux", Sudo: "root"}, nil
}

func (f *fakeRunner) ClaimName(_ context.Context, name string, _ flow.Installed, _ string) (flow.Claim, error) {
	f.calls.Add(1)
	return flow.Claim{Configured: true, FQDN: flow.FQDN(name)}, nil
}

func (f *fakeRunner) SignOut(context.Context, flow.Installed) error {
	f.calls.Add(1)
	return nil
}

func (f *fakeRunner) JoinCode(context.Context, string, string, string) (string, string, error) {
	f.calls.Add(1)
	return joinSecret, "hyperdrop://join?code=" + joinSecret, nil
}

func (f *fakeRunner) ResetSecondFactor(_ context.Context, form flow.ConnectForm, account string, onEvent func(flow.Event)) (flow.ResetResult, error) {
	f.calls.Add(1)
	f.resets.Add(1)
	if f.echo {
		onEvent(flow.Event{Kind: "output", Line: "remote: ssh " + form.Password})
	}
	if f.fail {
		return flow.ResetResult{}, &flow.CodedError{Code: "ssh-auth", Message: "the server said: " + form.Password}
	}
	return flow.ResetResult{Account: account}, nil
}

func (f *fakeRunner) ListAccounts(_ context.Context, form flow.ConnectForm, onEvent func(flow.Event)) (flow.AccountList, error) {
	f.calls.Add(1)
	if f.echo {
		onEvent(flow.Event{Kind: "output", Line: "remote: ssh " + form.Password})
	}
	return flow.AccountList{Version: "1.6.3", ServerID: "sid-1", Accounts: []flow.RescueAccount{
		{Name: "alice", Role: "admin", Standing: "active", TwoFactor: "on"},
		{Name: "carol", Role: "user", Standing: "active", TwoFactor: "on"}}}, nil
}

func (f *fakeRunner) RescueAccount(_ context.Context, _ flow.ConnectForm, r flow.RescueRequest, onEvent func(flow.Event)) (flow.RescueResult, error) {
	f.calls.Add(1)
	f.rescues.Add(1)
	if f.echo {
		onEvent(flow.Event{Kind: "output", Line: "remote: new " + r.NewPassword})
	}
	return flow.RescueResult{Account: flow.RescueAccount{Name: r.Account, Role: "user", Standing: "active", TwoFactor: "on"},
		Version: "1.6.3", PasswordSet: r.NewPassword != "", TwoFactorCleared: r.ClearTwoFactor}, nil
}

func (f *fakeRunner) Uninstall(context.Context, flow.ConnectForm, bool, func(flow.Event)) error {
	f.calls.Add(1)
	return nil
}

func (f *fakeRunner) Identity(context.Context, servers.Row) native.Status {
	f.calls.Add(1)
	if f.identity.State != "" {
		return f.identity
	}
	return native.Status{State: "online"}
}

// world is one MCP server over a real Manager with fake work, and a client
// session connected to it in memory. Every tool result the session sees is
// searched for the secrets.
type world struct {
	m        *jobs.Manager
	actions  *fakeActions
	runner   *fakeRunner
	list     servers.Store
	cs       *mcp.ClientSession
	launches chan string
	dir      string

	mu     sync.Mutex
	notice *UpdateNotice
	// tokens are every page token a job record has held, each a secret no
	// tool result may carry.
	tokens []string
}

// recordTokens adds the token of every job record now in w's jobs
// directory to w.tokens and answers them all.
func (w *world) recordTokens(t *testing.T) []string {
	t.Helper()
	paths, _ := filepath.Glob(filepath.Join(w.dir, "jobs", "*.json"))
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, p := range paths {
		r, err := jobs.ReadRecord(w.dir, strings.TrimSuffix(filepath.Base(p), ".json"))
		if err == nil && r.Token != "" && !slices.Contains(w.tokens, r.Token) {
			w.tokens = append(w.tokens, r.Token)
		}
	}
	return append([]string(nil), w.tokens...)
}

func newWorld(t *testing.T, client *mcp.Implementation) *world {
	t.Helper()
	return newWorldWindow(t, client, func() bool { return true })
}

// newWorldWindow is newWorld on a machine where canOpen says whether a
// window can open.
func newWorldWindow(t *testing.T, client *mcp.Implementation, canOpen func() bool) *world {
	t.Helper()
	dir := t.TempDir()
	w := &world{actions: &fakeActions{}, runner: &fakeRunner{}}
	return w.serve(t, client, canOpen, dir, w.actions, w.runner, servers.Store{Path: filepath.Join(dir, "servers.json")})
}

// serve connects w's client to an MCP server over a, whose jobs run over
// r, with list the server list and dir the config directory.
func (w *world) serve(t *testing.T, client *mcp.Implementation, canOpen func() bool, dir string, a Actions, r jobs.Runner, list servers.Store) *world {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	w.m = jobs.NewManager(ctx, dir, nil)
	w.list = list
	w.launches = make(chan string, 16)
	w.dir = dir
	w.m.SetRunners(Runners(jobs.Deps{Actions: r, Servers: w.list, Home: dir}))
	launch := func(configDir, id string) error {
		if configDir != dir {
			t.Errorf("launched in %q, want %q", configDir, dir)
		}
		if _, err := jobs.ReadRecord(configDir, id); err != nil {
			t.Errorf("launched job %s with no record: %v", id, err)
		}
		w.launches <- id
		return nil
	}
	s := newServer(w.m, a, w.list, "0.3.4", filepath.Join(dir, "mcp-clients.json"), func() *UpdateNotice {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.notice
	}, launch, canOpen)
	st, ct := mcp.NewInMemoryTransports()
	ss, err := s.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	if client == nil {
		client = &mcp.Implementation{Name: "claude-code", Version: "2.1"}
	}
	cs, err := mcp.NewClient(client, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.cs = cs
	// The server session ends, and with it the recording of the client's
	// use in dir, before the temp dir is removed.
	t.Cleanup(func() {
		cs.Close()
		ss.Wait()
		cancel()
	})
	return w
}

// call runs a tool and answers its result as JSON: the structured content,
// or the text of an error. It fails the test when any part of the result
// carries a secret.
func (w *world) call(t *testing.T, name string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := w.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	whole, _ := json.Marshal(res)
	for _, s := range append(append([]string(nil), secrets...), w.recordTokens(t)...) {
		if strings.Contains(string(whole), s) {
			t.Fatalf("%s's result carries the secret %q: %s", name, s, whole)
		}
	}
	if res.IsError {
		var text []string
		for _, c := range res.Content {
			if tc, ok := c.(*mcp.TextContent); ok {
				text = append(text, tc.Text)
			}
		}
		return strings.Join(text, ""), true
	}
	out, _ := json.Marshal(res.StructuredContent)
	return string(out), false
}

// ok is call for a result that must not be an error, decoded into v.
func (w *world) ok(t *testing.T, name string, args map[string]any, v any) string {
	t.Helper()
	out, isErr := w.call(t, name, args)
	if isErr {
		t.Fatalf("%s(%v) failed: %s", name, args, out)
	}
	if v != nil {
		if err := json.Unmarshal([]byte(out), v); err != nil {
			t.Fatalf("%s: %v in %s", name, err, out)
		}
	}
	return out
}

// refused is call for a result that must be an error with code.
func (w *world) refused(t *testing.T, name string, args map[string]any, code string) toolErr {
	t.Helper()
	out, isErr := w.call(t, name, args)
	if !isErr {
		t.Fatalf("%s(%v) succeeded, want %s: %s", name, args, code, out)
	}
	var e toolErr
	if err := json.Unmarshal([]byte(out), &e); err != nil || e.Code != code {
		t.Fatalf("%s(%v): want %s, got %s", name, args, code, out)
	}
	return e
}

type toolErr struct {
	Code    string        `json:"code"`
	Message string        `json:"message"`
	Update  *UpdateNotice `json:"update"`
}

type started struct {
	JobID  string `json:"job_id"`
	Window string `json:"window"`
}

type jobState struct {
	jobs.State
	Update *UpdateNotice `json:"update"`
}

func (w *world) job(t *testing.T, id string) jobState {
	t.Helper()
	var s jobState
	w.ok(t, "get_job", map[string]any{"job_id": id}, &s)
	return s
}

// until polls get_job until cond holds.
func (w *world) until(t *testing.T, id, what string, cond func(jobState) bool) jobState {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		s := w.job(t, id)
		if cond(s) {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; state %+v", what, s)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// confirmInstall confirms an agent's install on its page, as the person
// does, taking the launch of the window it waited in.
func (w *world) confirmInstall(t *testing.T, id string) {
	t.Helper()
	w.until(t, id, "the install's confirm", waitingOn(jobs.WaitConfirm))
	if got := w.launched(t); got != id {
		t.Fatalf("launched %s, want %s", got, id)
	}
	w.get(t, id).Act(flow.Input{Action: jobs.ActConfirm})
}

func waitingOn(wt jobs.Waiting) func(jobState) bool {
	return func(s jobState) bool { return s.Status == jobs.StatusWaiting && s.Waiting == wt }
}

func (w *world) launched(t *testing.T) string {
	t.Helper()
	select {
	case id := <-w.launches:
		return id
	case <-time.After(3 * time.Second):
		t.Fatal("no window was launched")
		return ""
	}
}

func (w *world) noLaunch(t *testing.T) {
	t.Helper()
	select {
	case id := <-w.launches:
		t.Fatalf("a window was launched for %s", id)
	case <-time.After(50 * time.Millisecond):
	}
}

func (w *world) get(t *testing.T, id string) *jobs.Job {
	t.Helper()
	j, ok := w.m.Get(id)
	if !ok {
		t.Fatalf("no job %s", id)
	}
	return j
}

var jobIDShape = regexp.MustCompile(`^[0-9a-f]{16}$`)

// No tool takes a secret, and no tool's result names one: a password pasted
// into the chat has no parameter to go to.
func TestNoToolTakesOrNamesASecret(t *testing.T) {
	w := newWorld(t, nil)
	res, err := w.cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	annotations := map[string]*mcp.ToolAnnotations{}
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
		annotations[tool.Name] = tool.Annotations
		for _, p := range properties(tool.InputSchema) {
			l := strings.ToLower(p)
			if p == "job_id" {
				continue
			}
			for _, bad := range []string{"password", "passphrase", "secret", "totp", "code"} {
				if strings.Contains(l, bad) {
					t.Errorf("%s takes %q", tool.Name, p)
				}
			}
		}
		for _, p := range properties(tool.OutputSchema) {
			l := strings.ToLower(p)
			for _, bad := range []string{"password", "passphrase", "secret", "totp", "join", "token"} {
				if strings.Contains(l, bad) {
					t.Errorf("%s answers %q", tool.Name, p)
				}
			}
		}
	}
	for _, tool := range res.Tools {
		if tool.Name == "install_server" && slices.Contains(properties(tool.InputSchema), "reset_admin") {
			t.Error("install_server takes reset_admin: only the person chooses a new admin password")
		}
		// The audit log is chosen only by the person: in Server
		// Management's form or command line, or on an agent install's
		// confirmation in the window, never by an agent.
		if tool.Name == "install_server" {
			for _, p := range properties(tool.InputSchema) {
				if strings.Contains(strings.ToLower(p), "audit") {
					t.Errorf("install_server takes %q", p)
				}
			}
		}
		// An account rescue's new password is typed in the window, and the
		// window alone confirms the rescue: its tool takes only the login
		// and what it proposes.
		if tool.Name == "rescue_account" {
			got := properties(tool.InputSchema)
			slices.Sort(got)
			want := []string{"account", "auth", "clear_two_factor", "host", "host_key", "key_path", "port", "reset_sign_in", "user"}
			if !slices.Equal(got, want) {
				t.Errorf("rescue_account takes %v, want %v", got, want)
			}
			for _, p := range got {
				if strings.Contains(p, "confirm") || strings.Contains(p, "new") {
					t.Errorf("rescue_account takes %q", p)
				}
			}
		}
	}
	slices.Sort(names)
	want := []string{"answer_job", "check_server", "confirm_server_identity", "get_job", "install_server", "list_servers",
		"remove_server", "rescue_account", "reset_two_factor", "show_job", "ssh_keys", "synology_guide"}
	if !slices.Equal(names, want) {
		t.Fatalf("tools %v, want %v", names, want)
	}
	for _, n := range []string{"list_servers", "ssh_keys", "check_server", "get_job", "synology_guide"} {
		if a := annotations[n]; a == nil || !a.ReadOnlyHint {
			t.Errorf("%s is not read-only: %+v", n, a)
		}
	}
	for _, n := range []string{"install_server", "remove_server", "rescue_account", "reset_two_factor"} {
		if a := annotations[n]; a == nil || a.ReadOnlyHint || a.DestructiveHint == nil || !*a.DestructiveHint {
			t.Errorf("%s is not destructive: %+v", n, a)
		}
	}
	if a := annotations["confirm_server_identity"]; a == nil || a.ReadOnlyHint || a.DestructiveHint == nil || *a.DestructiveHint || !a.IdempotentHint {
		t.Errorf("confirm_server_identity is not a non-destructive idempotent write: %+v", a)
	}
	for _, n := range []string{"answer_job", "show_job"} {
		if a := annotations[n]; a == nil || a.ReadOnlyHint || a.DestructiveHint == nil || *a.DestructiveHint {
			t.Errorf("%s is not non-destructive: %+v", n, a)
		}
	}
}

// properties lists every property name in a JSON schema, at any depth.
func properties(schema any) []string {
	raw, _ := json.Marshal(schema)
	var m any
	json.Unmarshal(raw, &m)
	var out []string
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if props, ok := x["properties"].(map[string]any); ok {
				for k := range props {
					out = append(out, k)
				}
			}
			for _, sub := range x {
				walk(sub)
			}
		case []any:
			for _, sub := range x {
				walk(sub)
			}
		}
	}
	walk(m)
	return out
}

// A box that prints back every secret its run holds, and an error that
// carries them, never put one in get_job or any other tool result: each
// shows as [hidden], and an error keeps its code.
func TestRemoteOutputAndErrorsNeverCarryASecret(t *testing.T) {
	give := func(t *testing.T, w *world, id string) {
		t.Helper()
		w.until(t, id, "the password wait", waitingOn(jobs.WaitPassword))
		w.get(t, id).Act(flow.Input{Action: jobs.ActPassword, Values: map[string]string{"password": sshPW}})
	}
	t.Run("install output", func(t *testing.T) {
		w := newWorld(t, nil)
		w.runner.echo = true
		var start started
		w.ok(t, "install_server", map[string]any{"host": "203.0.113.9", "auth": "password", "domain": "hd.example.com"}, &start)
		w.confirmInstall(t, start.JobID)
		give(t, w, start.JobID)
		s := w.until(t, start.JobID, "the credentials", waitingOn(jobs.WaitCredentials))
		if log := strings.Join(s.Log, "\n"); !strings.Contains(log, "remote: ssh [hidden] admin [hidden]") || !strings.Contains(log, "remote: token [hidden]") {
			t.Fatalf("log %q", log)
		}
		w.get(t, start.JobID).Act(flow.Input{Action: jobs.ActSaved, Values: map[string]string{"saved": "on"}})
		w.until(t, start.JobID, "the end", func(s jobState) bool { return s.Status == jobs.StatusDone })
	})
	t.Run("install error", func(t *testing.T) {
		w := newWorld(t, nil)
		w.runner.fail = true
		var start started
		w.ok(t, "install_server", map[string]any{"host": "203.0.113.9", "auth": "password", "domain": "hd.example.com"}, &start)
		w.confirmInstall(t, start.JobID)
		give(t, w, start.JobID)
		s := w.until(t, start.JobID, "the failure", func(s jobState) bool { return s.Status == jobs.StatusFailed })
		if s.Error == nil || s.Error.Code != "failed" || s.Error.Message != "ssh: disconnect from the peer: [hidden] [hidden]" {
			t.Fatalf("error %+v", s.Error)
		}
	})
	t.Run("reset output and error", func(t *testing.T) {
		w := newWorld(t, nil)
		w.runner.echo, w.runner.fail = true, true
		var start started
		w.ok(t, "reset_two_factor", map[string]any{"host": "203.0.113.9", "auth": "password", "account": "carol"}, &start)
		w.until(t, start.JobID, "the confirm", waitingOn(jobs.WaitConfirm))
		w.get(t, start.JobID).Act(flow.Input{Action: jobs.ActConfirm})
		give(t, w, start.JobID)
		s := w.until(t, start.JobID, "the failure", func(s jobState) bool { return s.Status == jobs.StatusFailed })
		if s.Error == nil || s.Error.Code != "ssh-auth" || s.Error.Message != "the server said: [hidden]" {
			t.Fatalf("error %+v", s.Error)
		}
		if log := strings.Join(s.Log, "\n"); !strings.Contains(log, "remote: ssh [hidden]") {
			t.Fatalf("log %q", log)
		}
	})
}

// An install with password auth runs to the reveal of its credentials and
// ends saved; the SSH password, the admin password and the join code reach
// the job and its window but no tool result, polled at every step.
func TestNoToolResultCarriesASecret(t *testing.T) {
	w := newWorld(t, nil)
	var start started
	w.ok(t, "install_server", map[string]any{"host": "203.0.113.9", "auth": "password", "domain": "hd.example.com"}, &start)
	w.confirmInstall(t, start.JobID)
	w.until(t, start.JobID, "the password wait", waitingOn(jobs.WaitPassword))
	j := w.get(t, start.JobID)
	if f := j.Target(); f.Host != "203.0.113.9" || f.Port != 22 || f.User != "root" || f.Auth != "password" {
		t.Fatalf("target %+v", f)
	}
	w.ok(t, "list_servers", nil, nil)
	w.ok(t, "show_job", map[string]any{"job_id": start.JobID}, nil)
	j.Act(flow.Input{Action: jobs.ActPassword, Values: map[string]string{"password": sshPW}})

	s := w.until(t, start.JobID, "the credentials", waitingOn(jobs.WaitCredentials))
	if s.Result["server"] != "https://hd.example.com" || s.Result["adminUser"] != "admin" {
		t.Fatalf("result %+v", s.Result)
	}
	screen, _ := json.Marshal(j.Screen())
	if !strings.Contains(string(screen), adminPW) || !strings.Contains(string(screen), joinSecret) {
		t.Fatalf("the window does not reveal the credentials: %s", screen)
	}
	w.ok(t, "list_servers", nil, nil)
	w.ok(t, "show_job", map[string]any{"job_id": start.JobID}, nil)
	w.refused(t, "answer_job", map[string]any{"job_id": start.JobID, "answer": "cancel"}, "answer-refused")
	w.refused(t, "answer_job", map[string]any{"job_id": start.JobID, "answer": adminPW}, "answer-refused")
	j.Act(flow.Input{Action: jobs.ActSaved, Values: map[string]string{"saved": "on"}})

	s = w.until(t, start.JobID, "the end", func(s jobState) bool { return s.Status == jobs.StatusDone })
	if s.Result["credentialsSaved"] != true || s.Waiting != "" {
		t.Fatalf("final %+v", s)
	}
	w.ok(t, "list_servers", nil, nil)
}

// A failed install and a cancelled one carry no secret in any result
// either: not the SSH password typed in the window, not the page token of
// the job's record, before or after the job ends.
func TestNoToolResultCarriesASecretWhenAnInstallFailsOrIsCancelled(t *testing.T) {
	w := newWorld(t, nil)
	var start started
	w.ok(t, "install_server", map[string]any{"host": "203.0.113.9", "auth": "password", "domain": "hd.example.com"}, &start)
	w.confirmInstall(t, start.JobID)
	w.until(t, start.JobID, "the password wait", waitingOn(jobs.WaitPassword))
	if len(w.recordTokens(t)) == 0 {
		t.Fatal("the waiting job has no record token to look for")
	}
	w.ok(t, "show_job", map[string]any{"job_id": start.JobID}, nil)
	w.launched(t)
	w.get(t, start.JobID).Act(flow.Input{Action: jobs.ActPassword, Values: map[string]string{"password": wrongPW}})
	s := w.until(t, start.JobID, "the failure", func(s jobState) bool { return s.Status == jobs.StatusFailed })
	if s.Error == nil {
		t.Fatalf("final %+v", s)
	}
	w.ok(t, "list_servers", nil, nil)

	w.ok(t, "install_server", map[string]any{"host": "203.0.113.10", "auth": "password", "domain": "hd.example.com"}, &start)
	w.confirmInstall(t, start.JobID)
	w.until(t, start.JobID, "the password wait", waitingOn(jobs.WaitPassword))
	w.ok(t, "show_job", map[string]any{"job_id": start.JobID}, nil)
	w.ok(t, "answer_job", map[string]any{"job_id": start.JobID, "answer": "cancel"}, nil)
	w.until(t, start.JobID, "the cancel", func(s jobState) bool { return s.Status == jobs.StatusCancelled })
	w.call(t, "show_job", map[string]any{"job_id": start.JobID})
	if n := len(w.recordTokens(t)); n < 3 {
		t.Fatalf("looked for %d page tokens, want every one the two jobs minted", n)
	}
}

// An install the agent starts waits in its window for the person's
// confirmation before it does anything, and no answer_job confirms it.
func TestTheAgentCannotConfirmItsOwnInstall(t *testing.T) {
	w := newWorld(t, nil)
	var start started
	w.ok(t, "install_server", map[string]any{"host": "box.example.com", "auth": "agent", "domain": "hd.example.com"}, &start)
	s := w.until(t, start.JobID, "the install's confirm", waitingOn(jobs.WaitConfirm))
	if s.Next != "Ask the person to confirm the install on box.example.com in the Server Management window." {
		t.Fatalf("next %q", s.Next)
	}
	if id := w.launched(t); id != start.JobID {
		t.Fatalf("launched %s", id)
	}
	for _, a := range []string{"approved", "confirm", "yes", "install", "box.example.com"} {
		e := w.refused(t, "answer_job", map[string]any{"job_id": start.JobID, "answer": a}, "answer-refused")
		if e.Message != "an install an agent starts is confirmed only by the person, in the Server Management window" {
			t.Fatalf("%s: refusal %q", a, e.Message)
		}
	}
	if n := w.runner.calls.Load(); n != 0 {
		t.Fatalf("the runner was called %d times before the confirmation", n)
	}
	w.ok(t, "answer_job", map[string]any{"job_id": start.JobID, "answer": "cancel"}, nil)
	w.until(t, start.JobID, "the cancel", func(s jobState) bool { return s.Status == jobs.StatusCancelled })
	if n := w.runner.calls.Load(); n != 0 {
		t.Fatalf("the runner was called %d times after a cancelled confirmation", n)
	}
}

// A start answers the job's id at once, while the job is still running.
func TestInstallAnswersAJobIDAtOnce(t *testing.T) {
	w := newWorld(t, nil)
	w.runner.provisioning = make(chan struct{})
	var start started
	w.ok(t, "install_server", map[string]any{"host": "box.example.com", "auth": "agent", "free_name": "my-server"}, &start)
	w.confirmInstall(t, start.JobID)
	if !jobIDShape.MatchString(start.JobID) || start.Window != "none" {
		t.Fatalf("start %+v", start)
	}
	s := w.until(t, start.JobID, "the install", func(s jobState) bool { return len(s.Steps) > 0 })
	if s.Status != jobs.StatusRunning || s.Kind != jobs.KindInstall || s.Host != "box.example.com" {
		t.Fatalf("state %+v", s)
	}
	// A running job needs nobody, so no window opens for it.
	w.noLaunch(t)
	// A second job for the same box is refused while this one runs.
	e := w.refused(t, "install_server", map[string]any{"host": "box.example.com", "auth": "agent", "free_name": "my-server"}, "job-running")
	if !strings.Contains(e.Message, start.JobID) {
		t.Fatalf("refusal %q does not name the running job", e.Message)
	}
	close(w.runner.provisioning)
	w.until(t, start.JobID, "the credentials", waitingOn(jobs.WaitCredentials))
	// The window launched for the confirmation is the job's one window.
	w.noLaunch(t)
	w.get(t, start.JobID).Cancel()
}

// install_server's auto_update reaches the install, and left out it is on.
func TestInstallCarriesTheAutomaticUpdateChoice(t *testing.T) {
	for _, c := range []struct {
		arg  any
		want bool
	}{{nil, true}, {true, true}, {false, false}} {
		on := c.want
		w := newWorld(t, nil)
		args := map[string]any{"host": "box.example.com", "auth": "agent", "domain": "hd.example.com"}
		if c.arg != nil {
			args["auto_update"] = c.arg
		}
		var start started
		w.ok(t, "install_server", args, &start)
		w.confirmInstall(t, start.JobID)
		w.until(t, start.JobID, "the credentials", waitingOn(jobs.WaitCredentials))
		if got := w.runner.autoUpdate.Load(); got != on {
			t.Errorf("auto_update %v reached the install as %v, want %v", c.arg, got, on)
		}
		w.get(t, start.JobID).Cancel()
	}
}

// A start refuses what it cannot run before any job exists.
func TestStartsRefuseBadInputBeforeAnyJob(t *testing.T) {
	w := newWorld(t, nil)
	for _, c := range []struct {
		name string
		args map[string]any
		code string
	}{
		{"install_server", map[string]any{"host": "b.example.com", "auth": "agent"}, "bad-params"},
		{"install_server", map[string]any{"host": "b.example.com", "auth": "agent", "domain": "d.example.com", "free_name": "my-server"}, "bad-params"},
		{"install_server", map[string]any{"host": "b.example.com", "auth": "agent", "free_name": "x"}, "bad-params"},
		{"install_server", map[string]any{"host": "", "auth": "agent", "domain": "d.example.com"}, "bad-target"},
		{"install_server", map[string]any{"host": "b.example.com", "auth": "key", "domain": "d.example.com"}, "bad-target"},
		{"install_server", map[string]any{"host": "b.example.com", "auth": "telepathy", "domain": "d.example.com"}, "bad-target"},
		{"install_server", map[string]any{"host": "b.example.com", "port": 70000, "auth": "agent", "domain": "d.example.com"}, "bad-target"},
		{"install_server", map[string]any{"host": "b.example.com", "auth": "agent", "host_key": "MD5:aa", "domain": "d.example.com"}, "bad-target"},
		{"reset_two_factor", map[string]any{"host": "b.example.com", "auth": "agent", "account": " "}, "bad-params"},
	} {
		w.refused(t, c.name, c.args, c.code)
	}
	w.noLaunch(t)
}

// get_job reports the wait and the window: none until a page connects, open
// while one is, closed after. A later wait with the window closed opens a
// new one with a fresh token.
func TestGetJobReportsTheWaitAndTheWindow(t *testing.T) {
	w := newWorld(t, nil)
	var start started
	w.ok(t, "install_server", map[string]any{"host": "203.0.113.9", "auth": "password", "domain": "hd.example.com"}, &start)
	w.confirmInstall(t, start.JobID)
	s := w.until(t, start.JobID, "the password wait", waitingOn(jobs.WaitPassword))
	if s.Window != "none" || !strings.Contains(s.Next, "Server Management window") || s.Agent != "claude-code 2.1" {
		t.Fatalf("state %+v", s)
	}
	// The window launched for the confirmation is the job's one window.
	w.noLaunch(t)
	r, err := jobs.ReadRecord(w.dir, start.JobID)
	if err != nil {
		t.Fatal(err)
	}
	closeIt := connect(t, r)
	w.until(t, start.JobID, "window open", func(s jobState) bool { return s.Window == "open" })
	closeIt()
	w.until(t, start.JobID, "window closed", func(s jobState) bool { return s.Window == "closed" })
	w.noLaunch(t)
	w.get(t, start.JobID).Cancel()
	s = w.until(t, start.JobID, "the end", func(s jobState) bool { return s.Status == jobs.StatusCancelled })
}

// A second wait finds the window the first one opened closed, and opens a
// new one whose token is fresh; with the window open, it opens none.
func TestALaterWaitReopensAClosedWindow(t *testing.T) {
	w := newWorld(t, nil)
	var start started
	w.ok(t, "remove_server", map[string]any{"host": "203.0.113.9", "auth": "password"}, &start)
	w.until(t, start.JobID, "the confirm", waitingOn(jobs.WaitConfirm))
	w.launched(t)
	first, _ := jobs.ReadRecord(w.dir, start.JobID)
	closeIt := connect(t, first)
	w.until(t, start.JobID, "window open", func(s jobState) bool { return s.Window == "open" })
	closeIt()
	w.until(t, start.JobID, "window closed", func(s jobState) bool { return s.Window == "closed" })

	j := w.get(t, start.JobID)
	j.Act(flow.Input{Action: jobs.ActConfirm, Values: map[string]string{"confirmHost": "203.0.113.9"}})
	w.until(t, start.JobID, "the password", waitingOn(jobs.WaitPassword))
	w.launched(t)
	second, _ := jobs.ReadRecord(w.dir, start.JobID)
	if second.Token == first.Token || second.Port != first.Port {
		t.Fatalf("relaunched with record %+v after %+v", second, first)
	}
	j.Act(flow.Input{Action: jobs.ActPassword, Values: map[string]string{"password": sshPW}})
	s := w.until(t, start.JobID, "the end", func(s jobState) bool { return s.Status == jobs.StatusDone })
	if s.Result["removed"] != true {
		t.Fatalf("final %+v", s)
	}
}

// connect opens r's page as a window does and answers how to close it.
func connect(t *testing.T, r jobs.Record) func() {
	t.Helper()
	base := "http://127.0.0.1:" + strconv.Itoa(r.Port)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	req, _ := http.NewRequest("POST", base+"/session", strings.NewReader(`{"token":"`+r.Token+`"}`))
	req.Header.Set("Origin", base)
	resp, err := c.Do(req)
	if err != nil || resp.StatusCode != 204 {
		t.Fatalf("session: %v %v", resp, err)
	}
	resp.Body.Close()
	resp, err = c.Get(base + "/events")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("events: %v %v", resp, err)
	}
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "data: ") {
		t.Fatalf("first screen %q %v", line, err)
	}
	return func() { resp.Body.Close() }
}

// A removal always waits on the person's confirmation, which no answer
// gives; the agent may still cancel it.
func TestAnswerJobCannotConfirmARemoval(t *testing.T) {
	w := newWorld(t, nil)
	var start started
	w.ok(t, "remove_server", map[string]any{"host": "box.example.com", "auth": "agent", "purge": true}, &start)
	w.until(t, start.JobID, "the confirm", waitingOn(jobs.WaitConfirm))
	for _, a := range []string{"approved", "reset", "box.example.com", "yes"} {
		e := w.refused(t, "answer_job", map[string]any{"job_id": start.JobID, "answer": a}, "answer-refused")
		if !strings.Contains(e.Message, "Server Management window") {
			t.Fatalf("refusal %q", e.Message)
		}
	}
	if s := w.job(t, start.JobID); s.Waiting != jobs.WaitConfirm {
		t.Fatalf("state %+v", s)
	}
	var s jobState
	w.ok(t, "answer_job", map[string]any{"job_id": start.JobID, "answer": "cancel"}, &s)
	w.until(t, start.JobID, "the end", func(s jobState) bool { return s.Status == jobs.StatusCancelled })
	w.refused(t, "answer_job", map[string]any{"job_id": "0123456789abcdef", "answer": "cancel"}, "no-such-job")
}

// A two-factor reset always waits on the person's confirmation in the
// window, naming the account and the host, before anything dials, even
// with an SSH login that needs no secret; no answer confirms it.
func TestAResetWaitsForThePersonsConfirmation(t *testing.T) {
	w := newWorld(t, nil)
	var start started
	w.ok(t, "reset_two_factor", map[string]any{"host": "box.example.com", "auth": "agent", "account": "carol"}, &start)
	s := w.until(t, start.JobID, "the confirm", waitingOn(jobs.WaitConfirm))
	if !strings.Contains(s.Next, "Server Management window") {
		t.Fatalf("next %q", s.Next)
	}
	w.launched(t)
	for _, a := range []string{"approved", "reset", "confirm", "carol", "box.example.com", "yes"} {
		e := w.refused(t, "answer_job", map[string]any{"job_id": start.JobID, "answer": a}, "answer-refused")
		if !strings.Contains(e.Message, "Server Management window") {
			t.Fatalf("refusal %q", e.Message)
		}
	}
	if n := w.runner.resets.Load(); n != 0 {
		t.Fatalf("reset ran %d times before the confirmation", n)
	}
	j := w.get(t, start.JobID)
	sc := j.Screen()
	page, _ := json.Marshal(sc)
	if !strings.Contains(string(page), "carol") || !strings.Contains(string(page), "box.example.com") {
		t.Fatalf("the confirmation does not name the account and the host: %s", page)
	}
	j.Act(flow.Input{Action: jobs.ActConfirm})
	w.until(t, start.JobID, "the end", func(s jobState) bool { return s.Status == jobs.StatusDone })
	if n := w.runner.resets.Load(); n != 1 {
		t.Fatalf("reset ran %d times", n)
	}
}

// An account rescue waits on the person in the window for the account, the
// choice, the new password and the confirmation, even with an SSH login
// that needs no secret; no answer gives any of them, the new password never
// reaches a tool result, and get_job answers what changed.
func TestARescueIsDecidedInTheWindow(t *testing.T) {
	w := newWorld(t, nil)
	w.runner.echo = true
	var start started
	w.ok(t, "rescue_account", map[string]any{"host": "box.example.com", "auth": "agent", "account": "carol",
		"reset_sign_in": true, "clear_two_factor": true}, &start)
	s := w.until(t, start.JobID, "the rescue's screens", waitingOn(jobs.WaitRescue))
	if !strings.Contains(s.Next, "Server Management window") {
		t.Fatalf("next %q", s.Next)
	}
	w.launched(t)
	for _, a := range []string{"approved", "reset", "confirm", "carol", "yes", rescueNewPW} {
		e := w.refused(t, "answer_job", map[string]any{"job_id": start.JobID, "answer": a}, "answer-refused")
		if !strings.Contains(e.Message, "Server Management window") {
			t.Fatalf("refusal %q", e.Message)
		}
	}
	j := w.get(t, start.JobID)
	if sc := j.Screen(); !strings.Contains(sc.Title, "box.example.com") {
		t.Fatalf("pick %+v", sc)
	}
	j.Act(flow.Input{Action: jobs.ActRescueNext, Values: map[string]string{"account": "carol"}})
	j.Act(flow.Input{Action: jobs.ActRescueNext, Values: map[string]string{"setPassword": "on", "newPassword": rescueNewPW,
		"newPasswordAgain": rescueNewPW, "clearTwoFactor": "on"}})
	for _, a := range []string{"confirm", "yes"} {
		w.refused(t, "answer_job", map[string]any{"job_id": start.JobID, "answer": a}, "answer-refused")
	}
	if n := w.runner.rescues.Load(); n != 0 {
		t.Fatalf("rescued %d times before the confirmation", n)
	}
	if sc := j.Screen(); !strings.Contains(sc.Title, "carol") || !strings.Contains(sc.Title, "box.example.com") {
		t.Fatalf("the confirmation does not name the account and the host: %+v", sc)
	}
	j.Act(flow.Input{Action: jobs.ActConfirm})
	s = w.until(t, start.JobID, "the end", func(s jobState) bool { return s.Status == jobs.StatusDone })
	if n := w.runner.rescues.Load(); n != 1 {
		t.Fatalf("rescued %d times", n)
	}
	if s.Result["account"] != "carol" || s.Result["passwordSet"] != true || s.Result["twoFactorCleared"] != true ||
		s.Result["serverVersion"] != "1.6.3" || s.Result["othersHidden"] != false {
		t.Fatalf("result %v", s.Result)
	}
	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), rescueNewPW) || !strings.Contains(strings.Join(s.Log, "\n"), "remote: new [hidden]") {
		t.Fatalf("state %s", raw)
	}
}

// The admin-exists question reaches the agent in the lowerCamel every
// other field uses, but only the person chooses a new admin password, in
// the window: answer_job refuses reset and reset-keep-domain.
func TestAnswerJobCannotChooseANewAdminPassword(t *testing.T) {
	w := newWorld(t, nil)
	var start started
	w.ok(t, "install_server", map[string]any{"host": "box.example.com", "auth": "agent", "domain": askDomain}, &start)
	w.confirmInstall(t, start.JobID)
	w.until(t, start.JobID, "the question", waitingOn(jobs.WaitQuestion))
	var q struct {
		Question map[string]any `json:"question"`
	}
	raw := w.ok(t, "get_job", map[string]any{"job_id": start.JobID}, &q)
	if len(q.Question) != 2 || q.Question["kind"] != "admin-exists" || fmt.Sprint(q.Question["admins"]) != "[admin]" {
		t.Fatalf("get_job %s", raw)
	}
	for _, a := range []string{"reset", "reset-keep-domain"} {
		e := w.refused(t, "answer_job", map[string]any{"job_id": start.JobID, "answer": a}, "answer-refused")
		if e.Message != "the person chooses this in Server Management's window" {
			t.Fatalf("refusal %q", e.Message)
		}
	}
	if s := w.job(t, start.JobID); s.Waiting != jobs.WaitQuestion {
		t.Fatalf("state %+v", s)
	}
	w.get(t, start.JobID).Act(flow.Input{Action: jobs.ActAnswerReset})
	w.until(t, start.JobID, "the credentials", waitingOn(jobs.WaitCredentials))
	w.get(t, start.JobID).Cancel()
}

// show_job opens the job's window again with a fresh token, and refuses a
// job that is unknown or has ended.
func TestShowJobReopensTheWindow(t *testing.T) {
	w := newWorld(t, nil)
	w.runner.provisioning = make(chan struct{})
	var start started
	w.ok(t, "install_server", map[string]any{"host": "box.example.com", "auth": "agent", "domain": "hd.example.com"}, &start)
	var shown struct {
		Window string `json:"window"`
	}
	w.ok(t, "show_job", map[string]any{"job_id": start.JobID}, &shown)
	if id := w.launched(t); id != start.JobID || shown.Window != "none" {
		t.Fatalf("launched %s, window %q", id, shown.Window)
	}
	first, _ := jobs.ReadRecord(w.dir, start.JobID)
	w.ok(t, "show_job", map[string]any{"job_id": start.JobID}, &shown)
	w.launched(t)
	second, _ := jobs.ReadRecord(w.dir, start.JobID)
	if second.Token == first.Token || second.Port != first.Port {
		t.Fatalf("show_job kept the token: %+v then %+v", first, second)
	}
	w.refused(t, "show_job", map[string]any{"job_id": "0123456789abcdef"}, "no-such-job")
	w.refused(t, "show_job", map[string]any{"job_id": "../x"}, "no-such-job")
	w.get(t, start.JobID).Cancel()
	w.until(t, start.JobID, "the end", func(s jobState) bool { return s.Status == jobs.StatusCancelled })
	w.refused(t, "show_job", map[string]any{"job_id": start.JobID}, "job-ended")
}

// list_servers answers every row with its live status; forget_server
// removes one row by host or id and nothing else.
func TestListServersAndNoToolForgetsOne(t *testing.T) {
	w := newWorld(t, nil)
	var empty struct {
		Servers []map[string]any `json:"servers"`
	}
	out := w.ok(t, "list_servers", nil, &empty)
	if empty.Servers == nil || len(empty.Servers) != 0 {
		t.Fatalf("empty list %s", out)
	}
	since := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	w.list.Update(func(rows []servers.Row) ([]servers.Row, error) {
		rows = servers.Upsert(rows, servers.Row{Host: "203.0.113.9", Port: 22, User: "root", Auth: "password", Domain: "a.example.com", Version: "4.1.0", State: "installed", Since: since})
		return servers.Upsert(rows, servers.Row{Host: "203.0.113.10", Port: 22, User: "root", Auth: "agent", State: "added", Since: since}), nil
	})
	w.actions.status = native.Status{State: "online", Version: "4.1.0", ServerID: "sid"}
	w.actions.latest = "4.2.0"
	var list struct {
		Servers []struct {
			ID          string    `json:"id"`
			Host        string    `json:"host"`
			Domain      string    `json:"domain"`
			Auth        string    `json:"auth"`
			Since       time.Time `json:"since"`
			Status      string    `json:"status"`
			LiveVersion string    `json:"liveVersion"`
			Latest      string    `json:"latest"`
		} `json:"servers"`
	}
	w.ok(t, "list_servers", nil, &list)
	if len(list.Servers) != 2 {
		t.Fatalf("list %+v", list)
	}
	first := list.Servers[0]
	if first.Host != "203.0.113.9" || first.Domain != "a.example.com" || first.Auth != "password" || !first.Since.Equal(since) ||
		first.Status != "online" || first.LiveVersion != "4.1.0" || first.Latest != "4.2.0" || first.ID == "" {
		t.Fatalf("row %+v", first)
	}
	// No tool forgets a row: the person forgets one in Server Management's list.
	res, err := w.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "forget_server",
		Arguments: map[string]any{"id_or_host": "203.0.113.9"}})
	if err == nil && !res.IsError {
		t.Fatal("forget_server ran")
	}
	if rows, _ := w.list.Load(); len(rows) != 2 {
		t.Fatalf("rows %+v", rows)
	}
}

func TestSSHKeysListsThePaths(t *testing.T) {
	w := newWorld(t, nil)
	var out struct {
		Keys []string `json:"keys"`
	}
	w.ok(t, "ssh_keys", nil, &out)
	if out.Keys == nil || len(out.Keys) != 0 {
		t.Fatalf("no keys %+v", out)
	}
	w.actions.keys = []string{"/home/u/.ssh/id_ed25519"}
	w.ok(t, "ssh_keys", nil, &out)
	if len(out.Keys) != 1 || out.Keys[0] != "/home/u/.ssh/id_ed25519" {
		t.Fatalf("keys %+v", out)
	}
}

// check_server takes key or agent auth only: a password has nowhere to go,
// so it points the agent at the job that asks for it in the window.
func TestCheckServerRefusesPasswordAuth(t *testing.T) {
	w := newWorld(t, nil)
	e := w.refused(t, "check_server", map[string]any{"host": "203.0.113.9", "auth": "password"}, "password-needed")
	for _, want := range []string{"install_server", "reset_two_factor", "remove_server", "Server Management window"} {
		if !strings.Contains(e.Message, want) {
			t.Fatalf("refusal %q does not name %q", e.Message, want)
		}
	}
	if len(w.actions.checks) != 0 {
		t.Fatalf("checked %+v", w.actions.checks)
	}
	w.actions.checkErr = fmt.Errorf("private key: %w", &ssh.PassphraseMissingError{})
	w.refused(t, "check_server", map[string]any{"host": "203.0.113.9", "auth": "key", "key_path": "~/.ssh/id"}, "passphrase-needed")
	w.actions.checkErr = &flow.CodedError{Code: "ssh-auth", Message: "refused"}
	w.refused(t, "check_server", map[string]any{"host": "203.0.113.9", "auth": "agent"}, "ssh-auth")
}

// check_server reports the server a box answers as, listed or not, and
// never writes the list, not even for a listed server that changed.
func TestCheckServerAnswersTheVerdictAndTheInstalledServer(t *testing.T) {
	w := newWorld(t, nil)
	w.actions.checkRes = flow.CheckResult{Uname: "Linux 6.1", Sudo: "ok"}
	w.actions.status = native.Status{State: "online", Version: "4.2.0", ServerID: "sid-new"}
	var out struct {
		Uname            string `json:"uname"`
		Sudo             string `json:"sudo"`
		InstalledVersion string `json:"installedVersion"`
		ServerID         string `json:"serverID"`
	}
	w.ok(t, "check_server", map[string]any{"host": "box.example.com", "user": "deploy", "auth": "key", "key_path": "~/.ssh/id", "host_key": "SHA256:abc"}, &out)
	if out.Uname != "Linux 6.1" || out.Sudo != "ok" || out.InstalledVersion != "4.2.0" || out.ServerID != "sid-new" {
		t.Fatalf("check %+v", out)
	}
	f := w.actions.checks[0]
	if f.Host != "box.example.com" || f.Port != 22 || f.User != "deploy" || f.Auth != "key" || f.KeyPath != "~/.ssh/id" || f.HostKey != "SHA256:abc" {
		t.Fatalf("form %+v", f)
	}
	if rows, _ := w.list.Load(); len(rows) != 0 {
		t.Fatalf("an unlisted check wrote %+v", rows)
	}

	w.list.Update(func(rows []servers.Row) ([]servers.Row, error) {
		return servers.Upsert(rows, servers.Row{Host: "203.0.113.9", Port: 2222, ServerID: "sid-old", Version: "4.1.0", State: "installed"}), nil
	})
	before, _ := w.list.Load()
	w.actions.status = native.Status{State: "changed", Version: "4.2.0", ServerID: "sid-new"}
	var changed struct {
		ServerID string `json:"serverID"`
		Changed  bool   `json:"changed"`
	}
	w.ok(t, "check_server", map[string]any{"host": "203.0.113.9", "port": 2222, "auth": "agent"}, &changed)
	rows, _ := w.list.Load()
	if changed.ServerID != "sid-new" || !changed.Changed || !slices.Equal(rows, before) {
		t.Fatalf("check %+v, rows %+v", changed, rows)
	}
	if p := w.actions.probed[len(w.actions.probed)-1]; p.ServerID != "sid-old" {
		t.Fatalf("probed %+v, want the listed row", p)
	}

	w.actions.status = native.Status{State: "unreachable"}
	out.InstalledVersion, out.ServerID = "", ""
	raw := w.ok(t, "check_server", map[string]any{"host": "198.51.100.7", "auth": "agent"}, &out)
	if strings.Contains(raw, "installedVersion") || strings.Contains(raw, "serverID") {
		t.Fatalf("a box with no server answered %s", raw)
	}
}

// confirm_server_identity runs the SSH check and then records a listed
// server's current identity, which check_server never does; it refuses an
// unlisted target before dialing, a password login, and a server that
// answers with no identity.
func TestConfirmServerIdentityRepinsAListedServer(t *testing.T) {
	w := newWorld(t, nil)
	w.actions.checkRes = flow.CheckResult{Uname: "Linux 6.1", Sudo: "root"}
	w.actions.status = native.Status{State: "changed", Version: "4.2.0", ServerID: "sid-new"}
	w.refused(t, "confirm_server_identity", map[string]any{"host": "203.0.113.9", "auth": "agent"}, "no-such-server")
	if len(w.actions.checks) != 0 {
		t.Fatalf("an unlisted target was dialed: %+v", w.actions.checks)
	}
	w.list.Update(func(rows []servers.Row) ([]servers.Row, error) {
		return servers.Upsert(rows, servers.Row{Host: "203.0.113.9", Port: 22, ServerID: "sid-old", Version: "4.1.0", State: "installed"}), nil
	})
	w.refused(t, "confirm_server_identity", map[string]any{"host": "203.0.113.9", "auth": "password"}, "password-needed")

	// A failed SSH check, the host key's included, records nothing.
	w.actions.checkErr = &flow.CodedError{Code: "host-key-mismatch", Message: "the host key is not the pinned one"}
	w.refused(t, "confirm_server_identity", map[string]any{"host": "203.0.113.9", "auth": "agent", "host_key": "SHA256:pinned"}, "host-key-mismatch")
	if rows, _ := w.list.Load(); rows[0].ServerID != "sid-old" {
		t.Fatalf("a failed check recorded %+v", rows[0])
	}
	w.actions.checkErr = nil

	var out struct {
		Uname            string `json:"uname"`
		InstalledVersion string `json:"installedVersion"`
		ServerID         string `json:"serverID"`
	}
	w.ok(t, "confirm_server_identity", map[string]any{"host": "203.0.113.9", "auth": "agent", "host_key": "SHA256:pinned"}, &out)
	rows, _ := w.list.Load()
	if out.ServerID != "sid-new" || out.InstalledVersion != "4.2.0" || out.Uname != "Linux 6.1" ||
		rows[0].ServerID != "sid-new" || rows[0].Version != "4.2.0" {
		t.Fatalf("confirm %+v, row %+v", out, rows[0])
	}
	if f := w.actions.checks[len(w.actions.checks)-1]; f.HostKey != "SHA256:pinned" || f.Auth != "agent" {
		t.Fatalf("checked %+v", f)
	}

	w.actions.status = native.Status{State: "unreachable"}
	w.refused(t, "confirm_server_identity", map[string]any{"host": "203.0.113.9", "auth": "agent"}, "no-identity")
}

// synology_guide answers the guide as data, with the two records a domain
// needs at the given or detected public IPv4.
func TestSynologyGuideReturnsTheRecords(t *testing.T) {
	w := newWorld(t, nil)
	type guide struct {
		PackagePage   string   `json:"packagePage"`
		PackageSource string   `json:"packageSource"`
		DSMNote       string   `json:"dsmNote"`
		Wizard        string   `json:"wizard"`
		HTTPPort      int      `json:"httpPort"`
		HTTPSPort     int      `json:"httpsPort"`
		Forwards      []string `json:"forwards"`
		PublicIP      string   `json:"publicIP"`
		Records       []flow.Record
		FolderHint    string `json:"folderHint"`
		ProxyPage     string `json:"reverseProxyPage"`
		InstallSteps  string `json:"installSteps"`
		Refused       string `json:"refused"`
	}
	var g guide
	w.ok(t, "synology_guide", map[string]any{"domain": "NAS.Example.com", "public_ip": "198.51.100.4"}, &g)
	if g.PackagePage != flow.SynologyDownloadURL || g.PackageSource != flow.SynologyPackageSource || g.DSMNote != flow.SynologyDSMNote ||
		g.FolderHint != flow.SynologyLinkedFolderHint || g.HTTPPort != 5080 || g.HTTPSPort != 5443 || len(g.Forwards) != 2 ||
		!strings.Contains(g.Wizard, "My own domain, Address: nas.example.com") || g.PublicIP != "198.51.100.4" {
		t.Fatalf("guide %+v", g)
	}
	if g.InstallSteps != "https://gethyperdrop.com/docs/synology/#install" || g.Refused != "https://gethyperdrop.com/docs/troubleshooting/#package-center-refuses" {
		t.Fatalf("guide %+v", g)
	}
	if g.ProxyPage != flow.SynologyReverseProxyURL ||
		!slices.Equal(g.Forwards, flow.SynologyForwardRules(5080, 5443, false)) {
		t.Fatalf("guide %+v", g)
	}
	want := flow.SynologyRecords("nas.example.com", "198.51.100.4")
	if !slices.Equal(g.Records, want) {
		t.Fatalf("records %+v, want %+v", g.Records, want)
	}

	w.actions.publicIP = "203.0.113.50"
	g = guide{}
	w.ok(t, "synology_guide", map[string]any{"domain": "nas.example.com"}, &g)
	if g.PublicIP != "203.0.113.50" || len(g.Records) != 2 || g.Records[1].Value != "203.0.113.50" {
		t.Fatalf("detected %+v", g)
	}

	g = guide{}
	w.ok(t, "synology_guide", map[string]any{"free_name": "My-Nas", "admin_user": "carol"}, &g)
	if len(g.Records) != 0 || !strings.Contains(g.Wizard, "Admin username: carol. ") || !strings.Contains(g.Wizard, "Free HyperDrop address, Address: my-nas") ||
		!slices.Equal(g.Forwards, flow.SynologyForwardRules(5080, 5443, true)) {
		t.Fatalf("free name %+v", g)
	}

	w.actions.publicIP, w.actions.ipErr = "", errors.New("offline")
	var undetected map[string]any
	w.ok(t, "synology_guide", map[string]any{"domain": "nas.example.com"}, &undetected)
	if _, has := undetected["records"]; has || undetected["publicIPNote"] == nil {
		t.Fatalf("undetected %+v", undetected)
	}

	w.refused(t, "synology_guide", map[string]any{"domain": "nas.example.com", "free_name": "my-nas"}, "bad-params")
	w.refused(t, "synology_guide", map[string]any{}, "bad-params")
	w.refused(t, "synology_guide", map[string]any{"domain": "nas.example.com", "public_ip": "::1"}, "bad-params")
	w.refused(t, "synology_guide", map[string]any{"domain": "not a domain"}, "bad-params")
	w.refused(t, "synology_guide", map[string]any{"domain": "nas.example.com", "admin_user": "x; id"}, "bad-params")
}

// The instructions name the workflow and the three rules.
func TestInstructionsNameTheWorkflowAndTheRules(t *testing.T) {
	w := newWorld(t, nil)
	in := w.cs.InitializeResult().Instructions
	for _, want := range []string{
		"check_server", "install_server", "get_job", "Server Management window",
		"Never ask the user for a password, code or passphrase in chat",
		"An install, a removal, an account rescue and a two-factor reset are always confirmed by the user in the window",
		"When a result carries update, relay its message once.",
		"No tool updates Server Management",
		"When get_job shows a job waiting with window none, call show_job",
		"No tool forgets a listed server: the person forgets one in Server Management's list",
		"never pass a fingerprint as host_key to get past it",
	} {
		if !strings.Contains(in, want) {
			t.Errorf("instructions lack %q: %s", want, in)
		}
	}
}

// A packaged copy is updated by its package manager, so its notice names that
// command and no control its window does not have.
func TestAPackagedCopysNoticeNamesItsCommand(t *testing.T) {
	for _, format := range []string{"deb", "rpm", "flatpak"} {
		command := servermanagement.UpgradeCommand(format)
		if got := UpdateMessage("0.4.0", command); !strings.Contains(got, "`"+command+"`") || strings.Contains(got, "Update now") {
			t.Errorf("%s: %q", format, got)
		}
	}
}

// Every result, an error's included, carries a newer Server Management's notice.
func TestEveryResultCarriesTheUpdateNotice(t *testing.T) {
	w := newWorld(t, nil)
	out := w.ok(t, "ssh_keys", nil, nil)
	if strings.Contains(out, "update") {
		t.Fatalf("a notice with no newer release: %s", out)
	}
	w.mu.Lock()
	w.notice = &UpdateNotice{Version: "0.4.0", Notes: []string{"Faster"}, URL: "https://gethyperdrop.com/downloads/server-management/"}
	w.mu.Unlock()
	var keys struct {
		Update *UpdateNotice `json:"update"`
	}
	w.ok(t, "ssh_keys", nil, &keys)
	if keys.Update == nil || keys.Update.Version != "0.4.0" ||
		keys.Update.Message != "Server Management 0.4.0 is available: ask the person to update it in Server Management (Update now, or its download link), then restart this MCP server." {
		t.Fatalf("ssh_keys %+v", keys)
	}
	var start started
	w.ok(t, "install_server", map[string]any{"host": "box.example.com", "auth": "agent", "domain": "hd.example.com"}, &start)
	w.confirmInstall(t, start.JobID)
	if s := w.job(t, start.JobID); s.Update == nil || s.Update.Version != "0.4.0" {
		t.Fatalf("get_job %+v", s)
	}
	if e := w.refused(t, "get_job", map[string]any{"job_id": "0123456789abcdef"}, "no-such-job"); e.Update == nil || e.Update.Message == "" {
		t.Fatalf("error %+v", e)
	}
	w.until(t, start.JobID, "the credentials", waitingOn(jobs.WaitCredentials))
	w.get(t, start.JobID).Cancel()
}

// The MCP client's name and version name the job; a client that sends no
// name leaves it to the window's "your AI agent".
func TestTheClientNamesTheJob(t *testing.T) {
	w := newWorld(t, &mcp.Implementation{Name: "zed\x07", Version: "0.200"})
	var start started
	w.ok(t, "remove_server", map[string]any{"host": "box.example.com", "auth": "agent"}, &start)
	if s := w.job(t, start.JobID); s.Agent != "zed 0.200" {
		t.Fatalf("agent %q", s.Agent)
	}
	w.get(t, start.JobID).Cancel()

	w = newWorld(t, &mcp.Implementation{})
	w.ok(t, "remove_server", map[string]any{"host": "box.example.com", "auth": "agent"}, &start)
	if s := w.job(t, start.JobID); s.Agent != "" {
		t.Fatalf("agent %q", s.Agent)
	}
	w.get(t, start.JobID).Cancel()
}

// WatchUpdate answers nil until the background check answers, then the
// newer release; the check reads the cache in the config directory and the
// manifest update.ManifestURL names.
func TestWatchUpdateAnswersOnceTheCheckDoes(t *testing.T) {
	t.Setenv(update.ManifestEnv, "https://rehearsal.example/ss/releases.json")
	answer := make(chan struct{})
	var gotPath, gotManifest string
	checkUpdate = func(ctx context.Context, _ *http.Client, cachePath, manifestURL, current string, build int, page string) (update.Notice, bool) {
		<-answer
		gotPath, gotManifest = cachePath, manifestURL
		return update.Notice{Version: "9.0.0", Notes: []string{"n"}, URL: page}, true
	}
	defer func() { checkUpdate = update.Cached }()
	dir := t.TempDir()
	notice := WatchUpdate(context.Background(), dir)
	if n := notice(); n != nil {
		t.Fatalf("a notice before the check answered: %+v", n)
	}
	close(answer)
	deadline := time.Now().Add(2 * time.Second)
	for notice() == nil {
		if time.Now().After(deadline) {
			t.Fatal("no notice")
		}
		time.Sleep(time.Millisecond)
	}
	if n := notice(); n.Version != "9.0.0" || gotPath != filepath.Join(dir, "update-check.json") || gotManifest != "https://rehearsal.example/ss/releases.json" {
		t.Fatalf("notice %+v from %q reading %q", n, gotPath, gotManifest)
	}
}

// A wait that finds the job's window open opens no other.
func TestAWaitWithTheWindowOpenOpensNoOther(t *testing.T) {
	w := newWorld(t, nil)
	var start started
	w.ok(t, "install_server", map[string]any{"host": "203.0.113.9", "auth": "password", "domain": "hd.example.com"}, &start)
	w.confirmInstall(t, start.JobID)
	w.until(t, start.JobID, "the password wait", waitingOn(jobs.WaitPassword))
	r, _ := jobs.ReadRecord(w.dir, start.JobID)
	closeIt := connect(t, r)
	defer closeIt()
	w.until(t, start.JobID, "window open", func(s jobState) bool { return s.Window == "open" })
	w.get(t, start.JobID).Act(flow.Input{Action: jobs.ActPassword, Values: map[string]string{"password": sshPW}})
	w.until(t, start.JobID, "the credentials", waitingOn(jobs.WaitCredentials))
	w.noLaunch(t)
	w.get(t, start.JobID).Cancel()
}

// A job refused for a changed server names the tool that confirms it.
func TestAChangedServerJobNamesConfirmServerIdentity(t *testing.T) {
	w := newWorld(t, nil)
	if err := w.list.Update(func([]servers.Row) ([]servers.Row, error) {
		return []servers.Row{{ID: "a1b2c3", Host: "203.0.113.9", Port: 22, User: "root", Auth: "agent", ServerID: "sid-old", State: "installed"}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	w.runner.identity = native.Status{State: "changed", ServerID: "sid-new"}
	var start started
	w.ok(t, "reset_two_factor", map[string]any{"host": "203.0.113.9", "auth": "agent", "account": "carol"}, &start)
	s := w.until(t, start.JobID, "the refusal", func(s jobState) bool { return s.Status == jobs.StatusFailed })
	if s.Error == nil || s.Error.Code != "server-changed" ||
		!strings.Contains(s.Error.Message, "call confirm_server_identity on 203.0.113.9") {
		t.Fatalf("final %+v", s.State)
	}
}

// On a machine where no window can open, install_server, reset_two_factor
// and remove_server refuse window-failed before any job starts: nothing
// dials and no window is launched.
func TestNoWindowRefusesEveryJobBeforeItStarts(t *testing.T) {
	w := newWorldWindow(t, nil, func() bool { return false })
	for _, c := range []struct {
		name string
		args map[string]any
	}{
		{"install_server", map[string]any{"host": "203.0.113.9", "auth": "agent", "domain": "hd.example.com"}},
		{"reset_two_factor", map[string]any{"host": "203.0.113.9", "auth": "agent", "account": "carol"}},
		{"rescue_account", map[string]any{"host": "203.0.113.9", "auth": "agent", "account": "carol", "clear_two_factor": true}},
		{"remove_server", map[string]any{"host": "203.0.113.9", "auth": "password"}},
	} {
		e := w.refused(t, c.name, c.args, "window-failed")
		if e.Message != "no Server Management window can open on this machine: run the job in a terminal with hyperdrop-server-management" {
			t.Fatalf("%s: message %q", c.name, e.Message)
		}
	}
	w.noLaunch(t)
	if n := w.runner.calls.Load(); n != 0 {
		t.Fatalf("the runner was called %d times", n)
	}
	if paths, _ := filepath.Glob(filepath.Join(w.dir, "jobs", "*")); len(paths) != 0 {
		t.Fatalf("a job left %v", paths)
	}
}

// Every session's client is recorded in the use record the agent rows read.
func TestTheClientsSessionIsRecorded(t *testing.T) {
	w := newWorld(t, &mcp.Implementation{Name: "codex-mcp-client", Version: "0.154.0"})
	usePath := filepath.Join(w.dir, "mcp-clients.json")
	deadline := time.Now().Add(2 * time.Second)
	for agents.ReadUse(usePath)["codex-mcp-client"].IsZero() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if agents.ReadUse(usePath)["codex-mcp-client"].IsZero() {
		t.Fatalf("no use recorded in %s", usePath)
	}
}

func TestCheckServerCarriesTheServerLog(t *testing.T) {
	w := newWorld(t, nil)
	w.actions.checkRes = flow.CheckResult{Uname: "Linux 6.1", Sudo: "ok", Log: "boot\n"}
	var out struct {
		Log string `json:"log"`
	}
	w.ok(t, "check_server", map[string]any{"host": "box.example.com", "auth": "agent"}, &out)
	if out.Log != "boot\n" {
		t.Fatalf("check %+v", out)
	}
}
