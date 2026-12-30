package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/native"
)

// fakeWindow is the Window a harness runs jobs through: it records every
// request and answers states, then final, through onState.
type fakeWindow struct {
	mu     sync.Mutex
	reqs   []JobRequest
	states []jobs.State
	final  jobs.State
	err    error
	// during runs while the job "runs", with the command's context.
	during func(ctx context.Context)
}

func (f *fakeWindow) run(ctx context.Context, req JobRequest, onState func(jobs.State)) (jobs.State, error) {
	f.mu.Lock()
	f.reqs = append(f.reqs, req)
	f.mu.Unlock()
	if f.err != nil {
		return jobs.State{}, f.err
	}
	for _, s := range f.states {
		onState(s)
	}
	if f.during != nil {
		f.during(ctx)
	}
	onState(f.final)
	return f.final, nil
}

// windowed gives h a fake window whose job ends as final.
func windowed(h *harness, final jobs.State) *fakeWindow {
	w := &fakeWindow{final: final}
	h.env.Window = w.run
	return w
}

// installedState is a finished install job's state: its non-secret result,
// with the credentials saved or not.
func installedState(saved bool) jobs.State {
	return jobs.State{ID: "0123456789abcdef", Kind: jobs.KindInstall, Host: "203.0.113.5", Status: jobs.StatusDone,
		Result: map[string]any{"server": "https://hd.example.com", "adminUser": "alice", "version": "4.2.0",
			"serverID": "sid-1", "dnsPending": false, "credentialsSaved": saved},
		Next: "Open in HyperDrop in the Server Management window signs you in to HyperDrop Desktop; on another computer, sign in with the address, login and password it shows. It asks you to turn on two-factor.",
	}
}

// noSecretKeys fails when an answer carries a secret-named field.
func noSecretKeys(t *testing.T, got map[string]any) {
	t.Helper()
	for _, k := range []string{"password", "joinCode", "joinLink"} {
		if _, ok := got[k]; ok {
			t.Fatalf("the answer carries %q: %v", k, got)
		}
	}
}

// Without a terminal on stdout and without --reveal, install runs as a
// job whose window takes the hand-back; the answer names the server and
// whether the credentials were saved, never the credentials.
func TestInstallWithoutATerminalRunsAJobInTheWindow(t *testing.T) {
	h := installHarness(t, "")
	w := windowed(h, installedState(true))
	code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com",
		"--admin-user", "alice", "--reset-admin", "--json")
	if code != 0 {
		t.Fatalf("exit = %d, stdout %q, stderr %q", code, h.stdout, h.stderr)
	}
	got := oneObject(t, h.stdout)
	want := map[string]any{"server": "https://hd.example.com", "adminUser": "alice", "version": "4.2.0",
		"serverID": "sid-1", "dnsPending": false, "credentialsSaved": true}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s = %v, want %v (answer %v)", k, got[k], v, got)
		}
	}
	noSecretKeys(t, got)
	if len(h.jobs.provisions) != 0 {
		t.Fatal("the command line provisioned itself instead of running the job")
	}
	if len(w.reqs) != 1 {
		t.Fatalf("requests = %d", len(w.reqs))
	}
	r := w.reqs[0]
	if r.Kind != jobs.KindInstall || r.Target.Host != "203.0.113.5" || r.Target.Auth != "agent" ||
		r.Params.Domain != "hd.example.com" || r.Params.FreeName != "" || r.Params.AdminUser != "alice" ||
		!r.Params.ResetAdmin || !r.Params.PersonStarted || r.Agent != "hyperdrop-server-management install" {
		t.Fatalf("request = %+v", r)
	}
}

func TestAFreeNameInstallJobCarriesTheName(t *testing.T) {
	h := installHarness(t, "")
	final := installedState(true)
	final.Result["server"] = "https://my-box.hyperdrop.link"
	final.Result["freeName"] = map[string]any{"fqdn": "my-box.hyperdrop.link", "claimed": true}
	w := windowed(h, final)
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--free-name", "My-Box", "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if p := w.reqs[0].Params; p.FreeName != "my-box" || p.Domain != "" {
		t.Fatalf("params = %+v", p)
	}
	got := oneObject(t, h.stdout)
	fn, _ := got["freeName"].(map[string]any)
	if fn["fqdn"] != "my-box.hyperdrop.link" || fn["claimed"] != true {
		t.Fatalf("answer = %v", got)
	}
}

// The human answer says where the credentials went and relays the job's
// next step, and prints no secret.
func TestAnInstallJobPrintsWhereTheCredentialsWent(t *testing.T) {
	h := installHarness(t, "")
	windowed(h, installedState(true))
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	out := h.stdout.String()
	for _, want := range []string{"HyperDrop Server is installed.", "https://hd.example.com", "alice",
		"The admin password and join code were shown in the Server Management window.",
		"Open in HyperDrop in the Server Management window signs you in to HyperDrop Desktop"} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout %q lacks %q", out, want)
		}
	}
	if strings.Contains(out, "Admin password:") {
		t.Fatalf("stdout = %q", out)
	}
}

// Password auth without a terminal and without --password-stdin runs the
// job with no password: the window asks. A terminal on stdout does not
// change that when nothing can supply the password.
func TestAPasswordWithoutATerminalIsAskedInTheWindow(t *testing.T) {
	for _, stdoutTTY := range []bool{false, true} {
		h := installHarness(t, "")
		h.env.StdoutTTY = stdoutTTY
		stdin := &countingReader{r: strings.NewReader("never read\n")}
		h.env.Stdin = stdin
		w := windowed(h, installedState(true))
		if code := h.run("install", "--host", "203.0.113.5", "--domain", "hd.example.com", "--json"); code != 0 {
			t.Fatalf("stdout tty %v: exit = %d, stdout %q", stdoutTTY, code, h.stdout)
		}
		r := w.reqs[0]
		if r.Target.Auth != "password" || r.Target.Password != "" {
			t.Fatalf("stdout tty %v: target = %+v", stdoutTTY, r.Target)
		}
		if stdin.reads != 0 {
			t.Fatalf("stdout tty %v: stdin was read", stdoutTTY)
		}
	}
}

// --password-stdin still reads the password, and the job gets it: the
// window then asks only for what nothing else supplied.
func TestAPasswordFromStdinReachesTheJob(t *testing.T) {
	h := installHarness(t, "ssh-password\n")
	w := windowed(h, installedState(true))
	if code := h.run("install", "--host", "203.0.113.5", "--password-stdin", "--domain", "hd.example.com", "--json"); code != 0 {
		t.Fatalf("exit = %d, stdout %q", code, h.stdout)
	}
	if got := w.reqs[0].Target.Password; got != "ssh-password" {
		t.Fatalf("password = %q", got)
	}
}

// An encrypted key without a terminal and without --key-pass-stdin runs
// the job, whose window asks for the passphrase.
func TestAKeyPassphraseWithoutATerminalIsAskedInTheWindow(t *testing.T) {
	h := installHarness(t, "")
	p := writeKey(t, t.TempDir(), "key-phrase")
	w := windowed(h, installedState(true))
	if code := h.run("install", "--host", "203.0.113.5", "--key", p, "--domain", "hd.example.com", "--json"); code != 0 {
		t.Fatalf("exit = %d, stdout %q", code, h.stdout)
	}
	if r := w.reqs[0].Target; r.Auth != "key" || r.KeyPath != p || r.KeyPassphrase != "" {
		t.Fatalf("target = %+v", r)
	}
}

// --reveal keeps the hand-back on stdout: no job runs, and a password
// nothing can supply is still refused, naming the window as the way out.
func TestRevealKeepsTheCommandLinesOwnHandBack(t *testing.T) {
	h := installHarness(t, "")
	w := windowed(h, installedState(true))
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--reveal", "--json"); code != 0 {
		t.Fatalf("exit = %d, stdout %q", code, h.stdout)
	}
	if got := oneObject(t, h.stdout); got["password"] != testPassword || got["joinCode"] != testJoinCode {
		t.Fatalf("answer = %v", got)
	}
	if len(w.reqs) != 0 {
		t.Fatal("--reveal ran a job")
	}

	h = installHarness(t, "")
	w = windowed(h, installedState(true))
	if code := h.run("install", "--host", "203.0.113.5", "--domain", "hd.example.com", "--reveal", "--json"); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	got := oneObject(t, h.stdout)
	if got["code"] != "password-needed" || !strings.Contains(got["message"].(string), "--reveal") {
		t.Fatalf("answer = %v", got)
	}
	if len(w.reqs) != 0 || len(h.jobs.provisions) != 0 {
		t.Fatal("ran without a password")
	}
}

// With a terminal on both streams nothing changes: the prompt asks, and
// the hand-back is printed.
func TestATerminalRunsNoJob(t *testing.T) {
	h := installHarness(t, "")
	h.onTerminal("tty-password")
	w := windowed(h, installedState(true))
	if code := h.run("install", "--host", "203.0.113.5", "--domain", "hd.example.com"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if len(w.reqs) != 0 || len(h.jobs.provisions) != 1 || h.jobs.provisions[0].Password != "tty-password" {
		t.Fatalf("requests %d, provisions %+v", len(w.reqs), h.jobs.provisions)
	}
}

// The job's outcome is the command's: a failure before the install is
// install-failed under the job's code, one after it still answers the
// server, credentials nobody saved fail credentials-not-saved, a cancel in
// the window is cancelled, and a refused start is refused under its code.
func TestAnInstallJobsOutcomeIsTheCommands(t *testing.T) {
	failed := jobs.State{Kind: jobs.KindInstall, Status: jobs.StatusFailed,
		Error: &flow.CodedError{Code: "ssh-auth", Message: "the box refused the SSH login"}}
	after := installedState(true)
	after.Status = jobs.StatusFailed
	after.Error = &flow.CodedError{Code: "name-taken", Message: "my-box.hyperdrop.link was taken by somebody else"}
	cancelled := jobs.State{Kind: jobs.KindInstall, Status: jobs.StatusCancelled}
	for _, tc := range []struct {
		name  string
		final jobs.State
		err   error
		exit  int
		code  string
		keys  []string
	}{
		{"failed", failed, nil, 1, "ssh-auth", nil},
		{"after the install", after, nil, 1, "name-taken", []string{"server", "credentialsSaved"}},
		{"unsaved", installedState(false), nil, 1, "credentials-not-saved", []string{"server", "credentialsSaved"}},
		{"cancelled", cancelled, nil, 1, "cancelled", nil},
		{"refused", jobs.State{}, &flow.CodedError{Code: "job-running", Message: "a job for 203.0.113.5 is already running"}, 1, "job-running", nil},
	} {
		h := installHarness(t, "")
		w := windowed(h, tc.final)
		w.err = tc.err
		if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--json"); code != tc.exit {
			t.Fatalf("%s: exit = %d, want %d", tc.name, code, tc.exit)
		}
		got := oneObject(t, h.stdout)
		if got["code"] != tc.code {
			t.Fatalf("%s: answer = %v", tc.name, got)
		}
		for _, k := range tc.keys {
			if _, ok := got[k]; !ok {
				t.Fatalf("%s: answer lacks %q: %v", tc.name, k, got)
			}
		}
		noSecretKeys(t, got)
	}
}

// Ctrl-C ends the command's context, which ends the job's Manager: an
// install that already put the server on the box drops its credentials,
// and the command says so on stderr before it exits.
func TestAnInterruptedInstallJobWarnsThatTheCredentialsAreGone(t *testing.T) {
	h := installHarness(t, "")
	final := installedState(false)
	final.Status = jobs.StatusCancelled
	delete(final.Result, "credentialsSaved")
	w := windowed(h, final)
	ctx, cancel := context.WithCancel(context.Background())
	w.during = func(context.Context) { cancel() }
	code := Run(ctx, h.jobs, h.list, h.env, []string{"install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--json"})
	if code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "interrupted" {
		t.Fatalf("answer = %v", got)
	}
	se := h.stderr.String()
	if !strings.Contains(se, "warning: ") || !strings.Contains(se, "https://hd.example.com") ||
		!strings.Contains(se, "--reset-admin") || !strings.Contains(se, "gone") {
		t.Fatalf("stderr = %q", se)
	}
}

// The job's progress reaches stderr: its steps, its log and what the
// window waits for, as plain lines or as JSON lines with --progress=json.
func TestAJobsProgressReachesStderr(t *testing.T) {
	states := []jobs.State{
		{Status: jobs.StatusRunning, Steps: []jobs.Step{{ID: "connect", Label: "Connecting", State: "running"}}},
		{Status: jobs.StatusWaiting, Waiting: jobs.WaitPassword, Steps: []jobs.Step{{ID: "connect", Label: "Connecting", State: "running"}}},
		{Status: jobs.StatusWaiting, Waiting: jobs.WaitPassword, Steps: []jobs.Step{{ID: "connect", Label: "Connecting", State: "running"}}},
		{Status: jobs.StatusRunning, Log: []string{"unpacking"}, Steps: []jobs.Step{
			{ID: "connect", Label: "Connecting", State: "done"}, {ID: "step-1", Label: "Preflight", State: "running"}}},
		{Status: jobs.StatusWaiting, Waiting: jobs.WaitCredentials, Log: []string{"unpacking", "installed"}, Steps: []jobs.Step{
			{ID: "connect", Label: "Connecting", State: "done"}, {ID: "step-1", Label: "Preflight", State: "done"}}},
	}
	h := installHarness(t, "")
	w := windowed(h, installedState(true))
	w.states = states
	if code := h.run("install", "--host", "203.0.113.5", "--domain", "hd.example.com", "--json"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	se := h.stderr.String()
	for _, want := range []string{"Connecting...", "The Server Management window asks for the SSH password.", "Preflight...",
		"    unpacking", "    installed", "The admin password and join code are in the Server Management window"} {
		if strings.Count(se, want) != 1 {
			t.Fatalf("stderr %q holds %q %d times, want once", se, want, strings.Count(se, want))
		}
	}

	h = installHarness(t, "")
	w = windowed(h, installedState(true))
	w.states = states
	if code := h.run("install", "--host", "203.0.113.5", "--domain", "hd.example.com", "--json", "--progress=json"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	var kinds []string
	for _, line := range strings.Split(strings.TrimSpace(h.stderr.String()), "\n") {
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("stderr line %q is not JSON: %v", line, err)
		}
		kinds = append(kinds, e["event"].(string))
	}
	want := "step waiting step output output waiting"
	if strings.Join(kinds, " ") != want {
		t.Fatalf("events %v, want %s", kinds, want)
	}
}

// reset-2fa and remove ask for the password in the window the same way,
// after the changed-server guard, and answer what the job did.
func TestResetAndRemoveAskForThePasswordInTheWindow(t *testing.T) {
	h := newHarness(t, "")
	w := windowed(h, jobs.State{Kind: jobs.KindResetTwoFactor, Status: jobs.StatusDone,
		Result: map[string]any{"account": "carol", "alreadyOff": false}})
	if code := h.run("reset-2fa", "--host", "h", "--account", "carol", "--json"); code != 0 {
		t.Fatalf("exit = %d, stdout %q", code, h.stdout)
	}
	if got := oneObject(t, h.stdout); got["account"] != "carol" || got["alreadyOff"] != false {
		t.Fatalf("answer = %v", got)
	}
	r := w.reqs[0]
	if r.Kind != jobs.KindResetTwoFactor || r.Params.Account != "carol" || r.Target.Auth != "password" ||
		r.Target.Password != "" || r.Agent != "hyperdrop-server-management reset-2fa" {
		t.Fatalf("request = %+v", r)
	}
	if len(h.jobs.resets) != 0 {
		t.Fatal("reset without the job")
	}

	h = newHarness(t, "")
	w = windowed(h, jobs.State{Kind: jobs.KindRemove, Status: jobs.StatusDone,
		Result: map[string]any{"removed": true, "purged": true}})
	if code := h.run("remove", "--host", "h", "--confirm", "h", "--purge"); code != 0 {
		t.Fatalf("exit = %d, stdout %q", code, h.stdout)
	}
	if got := h.stdout.String(); !strings.Contains(got, "HyperDrop is removed from h. Its data directory and service user are deleted.") {
		t.Fatalf("stdout = %q", got)
	}
	if r := w.reqs[0]; r.Kind != jobs.KindRemove || !r.Params.Purge || r.Target.Host != "h" {
		t.Fatalf("request = %+v", r)
	}

	h = newHarness(t, "")
	windowed(h, jobs.State{Kind: jobs.KindRemove, Status: jobs.StatusFailed,
		Error: &flow.CodedError{Code: "ssh-auth", Message: "refused"}})
	if code := h.run("remove", "--host", "h", "--confirm", "h", "--json"); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "ssh-auth" {
		t.Fatalf("answer = %v", got)
	}
}

// A changed listed server is refused in the command line's own words
// before any job starts, and a mismatched --confirm before that.
func TestTheGatesRunBeforeAnyJob(t *testing.T) {
	h := newHarness(t, "")
	seed(t, h, listed)
	h.jobs.status = native.Status{State: "changed", ServerID: "new-sid", Version: "4.2.0"}
	w := windowed(h, jobs.State{Status: jobs.StatusDone})
	if code := h.run("reset-2fa", "--host", "203.0.113.9", "--account", "carol", "--json"); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	got := oneObject(t, h.stdout)
	if got["code"] != "server-changed" || !strings.Contains(got["message"].(string), "hyperdrop-server-management check") {
		t.Fatalf("answer = %v", got)
	}
	h = newHarness(t, "")
	w2 := windowed(h, jobs.State{Status: jobs.StatusDone})
	if code := h.run("remove", "--host", "h", "--confirm", "x", "--json"); code != 2 {
		t.Fatalf("exit = %d", code)
	}
	if len(w.reqs)+len(w2.reqs) != 0 {
		t.Fatal("a job started past a gate")
	}
}

// The help of each command that runs as a job without a terminal says so;
// check's does not.
func TestHelpSaysWhenTheWindowAsks(t *testing.T) {
	for _, tc := range []struct {
		cmd  string
		want []string
	}{
		{"install", []string{"Server Management window asks for the SSH password", "shows the admin password and join code", "--reveal"}},
		{"reset-2fa", []string{"Server Management window asks for the SSH password"}},
		{"remove", []string{"Server Management window asks for the SSH password", "confirm"}},
	} {
		h := newHarness(t, "")
		h.run(tc.cmd, "--help")
		for _, w := range tc.want {
			if !strings.Contains(h.stdout.String(), w) {
				t.Fatalf("%s --help lacks %q: %q", tc.cmd, w, h.stdout)
			}
		}
	}
	h := newHarness(t, "")
	h.run("check", "--help")
	if strings.Contains(h.stdout.String(), "Server Management window") {
		t.Fatalf("check --help names the window: %q", h.stdout)
	}
}

// ---- the real window: a jobs.Manager over the same runners the MCP
// server uses ----

// realWindow is a JobWindow over h's fake actions whose launches are
// recorded and whose started job is handed to the test.
func realWindow(t *testing.T, h *harness) (*jobWindow, chan *jobs.Job, func() []string) {
	t.Helper()
	started := make(chan *jobs.Job, 1)
	var mu sync.Mutex
	var launched []string
	w := &jobWindow{
		configDir: h.env.ConfigDir,
		deps:      jobs.Deps{Actions: h.jobs, Servers: h.list, Home: h.env.Home},
		launch: func(configDir, id string) error {
			mu.Lock()
			defer mu.Unlock()
			if _, err := jobs.ReadRecord(configDir, id); err != nil {
				return err
			}
			launched = append(launched, id)
			return nil
		},
		poll:    5 * time.Millisecond,
		started: func(j *jobs.Job) { started <- j },
	}
	h.env.Window = w.run
	return w, started, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), launched...)
	}
}

// startedJob is the job the command started, failing the test when the
// command ends first or nothing starts within three seconds.
func startedJob(t *testing.T, started <-chan *jobs.Job, done <-chan int) *jobs.Job {
	t.Helper()
	select {
	case j := <-started:
		return j
	case code := <-done:
		t.Fatalf("the command ended (exit %d) without starting a job", code)
	case <-time.After(3 * time.Second):
		t.Fatal("no job started")
	}
	return nil
}

func waitState(t *testing.T, j *jobs.Job, cond func(jobs.State) bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond(j.State()) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out; state %+v", j.State())
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// A real install job asks for the password in its window, installs with
// it, reveals the credentials there and ends once they are saved; the
// command answers with credentialsSaved and no secret reaches its output.
func TestTheRealWindowRunsTheInstallRunner(t *testing.T) {
	h := installHarness(t, "")
	_, started, launched := realWindow(t, h)
	done := make(chan int, 1)
	go func() {
		done <- h.run("install", "--host", "203.0.113.5", "--domain", "hd.example.com", "--json")
	}()
	j := startedJob(t, started, done)
	waitState(t, j, func(s jobs.State) bool { return s.Waiting == jobs.WaitPassword })
	j.Act(flow.Input{Action: jobs.ActPassword, Values: map[string]string{"password": "window-password"}})
	waitState(t, j, func(s jobs.State) bool { return s.Waiting == jobs.WaitCredentials })
	j.Act(flow.Input{Action: jobs.ActSaved, Values: map[string]string{"saved": "on"}})
	var code int
	select {
	case code = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the command did not end with the job")
	}
	if code != 0 {
		t.Fatalf("exit = %d, stdout %q, stderr %q", code, h.stdout, h.stderr)
	}
	got := oneObject(t, h.stdout)
	if got["credentialsSaved"] != true || got["server"] != "https://hd.example.com" {
		t.Fatalf("answer = %v", got)
	}
	if f := h.jobs.provisions[0]; f.Password != "window-password" {
		t.Fatalf("form = %+v", f)
	}
	if l := launched(); len(l) != 1 || l[0] != j.ID() {
		t.Fatalf("launched = %v", l)
	}
	all := h.stdout.String() + h.stderr.String()
	for _, s := range []string{"window-password", testPassword, testJoinCode} {
		if strings.Contains(all, s) {
			t.Fatalf("the output carries %q: %q", s, all)
		}
	}
}

// A window that cannot open cancels the job, and the command fails
// window-failed rather than waiting for nobody.
func TestTheRealWindowFailsWhenTheWindowCannotOpen(t *testing.T) {
	h := installHarness(t, "")
	w, _, _ := realWindow(t, h)
	w.launch = func(string, string) error { return errors.New("no display") }
	w.started = nil
	done := make(chan int, 1)
	go func() { done <- h.run("install", "--host", "203.0.113.5", "--domain", "hd.example.com", "--json") }()
	select {
	case code := <-done:
		if code != 1 {
			t.Fatalf("exit = %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the command waited for a window that never opened")
	}
	got := oneObject(t, h.stdout)
	if got["code"] != "window-failed" || !strings.Contains(got["message"].(string), "no display") {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.provisions) != 0 {
		t.Fatal("provisioned with no password")
	}
}

// Ending the command's context cancels the job at its wait; the job ends
// cleaned up and the command answers interrupted.
func TestTheRealWindowEndsWithTheCommandsContext(t *testing.T) {
	h := installHarness(t, "")
	w, started, _ := realWindow(t, h)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() {
		done <- Run(ctx, h.jobs, h.list, h.env, []string{"install", "--host", "203.0.113.5", "--domain", "hd.example.com", "--json"})
	}()
	j := startedJob(t, started, done)
	waitState(t, j, func(s jobs.State) bool { return s.Waiting == jobs.WaitPassword })
	cancel()
	select {
	case code := <-done:
		if code != 1 {
			t.Fatalf("exit = %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the command did not end")
	}
	if s := j.State(); s.Status != jobs.StatusCancelled {
		t.Fatalf("final %+v", s)
	}
	if got := oneObject(t, h.stdout); got["code"] != "interrupted" {
		t.Fatalf("answer = %v", got)
	}
	if _, err := jobs.ReadRecord(w.configDir, j.ID()); err == nil {
		t.Fatal("the job's record outlived it")
	}
}

// connectPage connects to the job's page the way its script does (the
// record's one-time token for a session, then the screen stream) and
// answers a func that closes it, as a person closing the window does.
func connectPage(t *testing.T, configDir, id string) (closeIt func()) {
	t.Helper()
	r, err := jobs.ReadRecord(configDir, id)
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("http://127.0.0.1:%d", r.Port)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	req, _ := http.NewRequest("POST", base+"/session", strings.NewReader(`{"token":"`+r.Token+`"}`))
	req.Header.Set("Origin", base)
	resp, err := c.Do(req)
	if err != nil || resp.StatusCode/100 != 2 {
		t.Fatalf("session: %v %v", resp, err)
	}
	resp.Body.Close()
	ev, err := c.Get(base + "/events")
	if err != nil || ev.StatusCode != 200 {
		t.Fatalf("events: %v %v", ev, err)
	}
	line, _ := bufio.NewReader(ev.Body).ReadString('\n')
	if line == "" {
		t.Fatal("the page sent no screen")
	}
	return func() { ev.Body.Close() }
}

// A window the person closes while the job waits is opened again once
// per close, on a fresh token, and the job then goes on as usual.
func TestAWindowClosedMidWaitIsRelaunchedOncePerClose(t *testing.T) {
	h := installHarness(t, "")
	w, started, launched := realWindow(t, h)
	done := make(chan int, 1)
	go func() { done <- h.run("install", "--host", "203.0.113.5", "--domain", "hd.example.com", "--json") }()
	j := startedJob(t, started, done)
	waitState(t, j, func(s jobs.State) bool { return s.Waiting == jobs.WaitPassword })
	waitLaunches := func(n int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for len(launched()) < n {
			if time.Now().After(deadline) {
				t.Fatalf("launches = %d, want %d", len(launched()), n)
			}
			time.Sleep(2 * time.Millisecond)
		}
		time.Sleep(60 * time.Millisecond)
		if got := len(launched()); got != n {
			t.Fatalf("launches = %d, want exactly %d", got, n)
		}
	}
	waitLaunches(1)
	for n := 2; n <= 3; n++ {
		closeIt := connectPage(t, w.configDir, j.ID())
		waitState(t, j, func(s jobs.State) bool { return s.Window == "open" })
		time.Sleep(20 * time.Millisecond)
		closeIt()
		waitLaunches(n)
	}
	j.Act(flow.Input{Action: jobs.ActPassword, Values: map[string]string{"password": "window-password"}})
	waitState(t, j, func(s jobs.State) bool { return s.Waiting == jobs.WaitCredentials })
	j.Act(flow.Input{Action: jobs.ActSaved, Values: map[string]string{"saved": "on"}})
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit = %d, stdout %q", code, h.stdout)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the command did not end")
	}
}

// A window that is launched but never connects fails the command
// window-failed once the bound passes, cancelling the job, instead of
// waiting for nobody.
func TestAWindowThatNeverConnectsFailsAfterTheBound(t *testing.T) {
	h := installHarness(t, "")
	w, started, _ := realWindow(t, h)
	w.connectWait = 50 * time.Millisecond
	done := make(chan int, 1)
	go func() { done <- h.run("install", "--host", "203.0.113.5", "--domain", "hd.example.com", "--json") }()
	j := startedJob(t, started, done)
	select {
	case code := <-done:
		if code != 1 {
			t.Fatalf("exit = %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the command waited for a window that never connected")
	}
	got := oneObject(t, h.stdout)
	if got["code"] != "window-failed" ||
		got["message"] != "the Server Management window did not connect: run this in a desktop session, or pass --password-stdin / --reveal" {
		t.Fatalf("answer = %v", got)
	}
	if s := j.State(); s.Status != jobs.StatusCancelled {
		t.Fatalf("final %+v", s)
	}
	if len(h.jobs.provisions) != 0 {
		t.Fatal("provisioned with no password")
	}
}

// A box that changes between the command's own guard and the job's is
// refused by the job in the command line's words: it names check, never
// an MCP tool.
func TestAJobsChangedServerRefusalNamesCheck(t *testing.T) {
	for _, cmd := range [][]string{
		{"reset-2fa", "--account", "carol"},
		{"remove", "--confirm", "203.0.113.9"},
	} {
		h := newHarness(t, "")
		seed(t, h, listed)
		h.jobs.statusSeq = []native.Status{
			{State: "online", ServerID: "old-sid", Version: "4.1.0"},
			{State: "changed", ServerID: "new-sid", Version: "4.2.0"},
		}
		realWindow(t, h)
		args := append(append([]string{}, cmd...), "--host", "203.0.113.9", "--json")
		if code := h.run(args...); code != 1 {
			t.Fatalf("%v: exit = %d, stdout %q", cmd, code, h.stdout)
		}
		got := oneObject(t, h.stdout)
		msg, _ := got["message"].(string)
		if got["code"] != "server-changed" || !strings.Contains(msg, "run `hyperdrop-server-management check --host 203.0.113.9 ...`") ||
			strings.Contains(msg, "confirm_server_identity") {
			t.Fatalf("%v: answer = %v", cmd, got)
		}
		if len(h.jobs.resets)+len(h.jobs.uninstalls) != 0 {
			t.Fatalf("%v: dialed a changed server", cmd)
		}
	}
}

// errNoWindowMessage is the refusal of a command that would run as a job
// on a machine where no window can open.
const errNoWindowMessage = "no Server Management window can open here: run this in a desktop session, or pass --password-stdin / --reveal"

// On a machine where no window can open, each command that would run as a
// job refuses window-failed before it dials, starts a job or launches
// anything: an install whose only wait is the hand-back (key auth), and a
// secret nothing on the command line can supply.
func TestNoWindowRefusesBeforeAnyDial(t *testing.T) {
	for _, args := range [][]string{
		{"install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--json"},
		{"install", "--host", "203.0.113.5", "--domain", "hd.example.com", "--json"},
		{"reset-2fa", "--host", "203.0.113.5", "--account", "carol", "--json"},
		{"remove", "--host", "203.0.113.5", "--confirm", "203.0.113.5", "--json"},
	} {
		h := installHarness(t, "")
		w, started, launched := realWindow(t, h)
		w.canOpen = func() bool { return false }
		if code := h.run(args...); code != 1 {
			t.Fatalf("%v: exit = %d, stdout %q, stderr %q", args, code, h.stdout, h.stderr)
		}
		if got := oneObject(t, h.stdout); got["code"] != "window-failed" || got["message"] != errNoWindowMessage {
			t.Fatalf("%v: answer = %v", args, got)
		}
		h.jobs.mu.Lock()
		dialed := len(h.jobs.calls) + len(h.jobs.checks) + len(h.jobs.provisions) + len(h.jobs.resets) + len(h.jobs.uninstalls)
		h.jobs.mu.Unlock()
		if dialed != 0 {
			t.Fatalf("%v: the fake actions were called", args)
		}
		select {
		case j := <-started:
			t.Fatalf("%v: started job %s", args, j.ID())
		default:
		}
		if l := launched(); len(l) != 0 {
			t.Fatalf("%v: launched %v", args, l)
		}
	}
}

// holdTarget takes the target's lock in h's config directory as another
// job would, released when the test ends.
func holdTarget(t *testing.T, h *harness, host string) {
	t.Helper()
	unlock, err := jobs.LockTarget(h.env.ConfigDir, flow.ConnectForm{Host: host, Port: 22}, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(unlock)
}

// While another job holds the target, install, reset-2fa and remove on a
// terminal refuse job-running before they dial.
func TestAHeldTargetRefusesTheCommandLineBeforeAnyDial(t *testing.T) {
	for _, args := range [][]string{
		{"install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--json"},
		{"reset-2fa", "--host", "203.0.113.5", "--ssh-agent", "--account", "carol", "--json"},
		{"remove", "--host", "203.0.113.5", "--ssh-agent", "--confirm", "203.0.113.5", "--json"},
	} {
		h := installHarness(t, "")
		h.onTerminal("")
		holdTarget(t, h, "203.0.113.5")
		if code := h.run(args...); code != 1 {
			t.Fatalf("%v: exit = %d, stdout %q, stderr %q", args, code, h.stdout, h.stderr)
		}
		if got := oneObject(t, h.stdout); got["code"] != "job-running" {
			t.Fatalf("%v: answer = %v", args, got)
		}
		if n := len(h.jobs.calls) + len(h.jobs.provisions) + len(h.jobs.resets) + len(h.jobs.uninstalls); n != 0 {
			t.Fatalf("%v: dialed a held target", args)
		}
	}
}

// A terminal install holds its target's lock while it runs and releases
// it when it ends.
func TestATerminalInstallHoldsItsTarget(t *testing.T) {
	h := installHarness(t, "")
	h.onTerminal("")
	var heldDuring bool
	h.jobs.provision = func(flow.InstallForm, func(flow.Event), func(flow.Question) flow.Answer) (flow.Installed, error) {
		unlock, err := jobs.LockTarget(h.env.ConfigDir, flow.ConnectForm{Host: "203.0.113.5"}, "")
		if err == nil {
			unlock()
		}
		heldDuring = err != nil
		return installedOn("https://hd.example.com"), nil
	}
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if !heldDuring {
		t.Fatal("the install ran without its target's lock")
	}
	holdTarget(t, h, "203.0.113.5")
}

// A command run as a job takes its target's lock once, through its job:
// a windowed install in the same config directory is not refused by
// itself.
func TestAWindowedCommandTakesItsTargetOnce(t *testing.T) {
	h := installHarness(t, "")
	_, started, _ := realWindow(t, h)
	done := make(chan int, 1)
	go func() { done <- h.run("install", "--host", "203.0.113.5", "--domain", "hd.example.com", "--json") }()
	j := startedJob(t, started, done)
	waitState(t, j, func(s jobs.State) bool { return s.Waiting == jobs.WaitPassword })
	j.Cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the command did not end")
	}
	holdTarget(t, h, "203.0.113.5")
}
