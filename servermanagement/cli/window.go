package cli

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
)

// JobRequest is one command run as a job: its kind, its SSH target (with
// whatever secret the command line could read, else none, which the
// window asks for), its parameters and the name the window says asked.
type JobRequest struct {
	Kind   jobs.Kind
	Target flow.ConnectForm
	Params jobs.Params
	Agent  string
}

// Windowed runs req as a job whose Server Management window asks the person for
// every secret the command line has no terminal for and shows an install's
// credentials, reporting each state it reads through onState, and answers
// the job's final state once it has ended. Its error is a job that could
// not start (the Manager's refusal) or a window that could not open
// (window-failed, the job cancelled); the job ends when ctx does.
type Windowed func(ctx context.Context, req JobRequest, onState func(jobs.State)) (jobs.State, error)

// jobPoll is how often a command reads its job's state for progress.
const jobPoll = 200 * time.Millisecond

// connectWait bounds how long a waiting job's window may take to connect
// after it is launched before the command gives up on it.
const connectWait = 3 * time.Minute

// errNoConnect is the failure of a command whose window was launched but
// never connected within connectWait.
var errNoConnect = &flow.CodedError{Code: "window-failed",
	Message: "the Server Management window did not connect: run this in a desktop session, or pass --password-stdin / --reveal"}

// errNoWindow is the refusal of a command that would run as a job on a
// machine where no Server Management window can open (jobs.CanOpenWindow).
var errNoWindow = &flow.CodedError{Code: "window-failed",
	Message: "no Server Management window can open here: run this in a desktop session, or pass --password-stdin / --reveal"}

// JobWindow is the Windowed that runs each request as a job of a
// jobs.Manager of its own over configDir, with the runners over deps (the
// ones the MCP server runs), whose changed-server refusal names check.
// The Manager's context is the command's, so a cancelled command (Ctrl-C)
// cancels the job at any wait, the credentials reveal included, and drops
// every secret it held. openLink and appInstalled are the Manager's
// OpenLink and AppInstalled. canOpen reports whether a window can open on
// this machine (jobs.CanOpenWindow); when it cannot, every request is
// refused window-failed before its job starts.
func JobWindow(configDir string, deps jobs.Deps, openLink func(string) error, appInstalled bool, canOpen func() bool) Windowed {
	w := &jobWindow{configDir: configDir, deps: deps, openLink: openLink, appInstalled: appInstalled,
		launch: jobs.Launch, poll: jobPoll, connectWait: connectWait, canOpen: canOpen}
	return w.run
}

// jobWindow is JobWindow's state; launch opens a job's window (jobs.Launch),
// started, when set, is handed the job once it runs, connectWait (0
// is the constant) bounds a launched window's connection, and canOpen,
// when set, says whether a window can open at all.
type jobWindow struct {
	configDir    string
	deps         jobs.Deps
	openLink     func(string) error
	appInstalled bool
	launch       func(configDir, id string) error
	poll         time.Duration
	started      func(*jobs.Job)
	connectWait  time.Duration
	canOpen      func() bool
}

// windowWatch is what a run knows about its job's window: when the last
// window was launched, whether it has connected since, and why the run
// gave up on the window, if it did.
type windowWatch struct {
	mu        sync.Mutex
	launched  time.Time
	connected bool
	failure   error
}

// fail records the first reason the window failed and cancels j.
func (ww *windowWatch) fail(j *jobs.Job, err error, log string) {
	ww.mu.Lock()
	if ww.failure == nil {
		ww.failure = err
	}
	ww.mu.Unlock()
	j.AddLog(log)
	j.Cancel()
}

// run starts req's job and polls it until it ends, refusing errNoWindow
// first, before any job or dial, when no window can open. The window
// opens on each wait (OnWait, through jobs.Windows). While the job waits, a window
// that connected and was then closed is launched again once, on a fresh
// token, and a launched window that has not connected within connectWait
// cancels the job and fails the run window-failed, as a launch that fails
// does.
func (w *jobWindow) run(ctx context.Context, req JobRequest, onState func(jobs.State)) (jobs.State, error) {
	if w.canOpen != nil && !w.canOpen() {
		return jobs.State{}, errNoWindow
	}
	mctx, cancel := context.WithCancel(ctx)
	defer cancel()
	m := jobs.NewManager(mctx, w.configDir, nil)
	deps := w.deps
	deps.Confirm = confirmByCheck
	m.SetRunners(jobs.Runners(deps))
	m.OpenLink, m.AppInstalled = w.openLink, w.appInstalled
	bound := w.connectWait
	if bound <= 0 {
		bound = connectWait
	}
	ww := &windowWatch{}
	windows := &jobs.Windows{Launch: func(configDir, id string) error {
		if err := w.launch(configDir, id); err != nil {
			return err
		}
		ww.mu.Lock()
		ww.launched, ww.connected = time.Now(), false
		ww.mu.Unlock()
		return nil
	}}
	show := func(j *jobs.Job) {
		err := windows.Show(j, false)
		if err == nil || errors.Is(err, jobs.ErrJobEnded) {
			return
		}
		ww.fail(j, &flow.CodedError{Code: "window-failed",
			Message: "the Server Management window did not open: " + err.Error() +
				"; run in a terminal, or pass --password-stdin (or --key-pass-stdin), and --reveal for an install"},
			"The Server Management window did not open: "+err.Error())
	}
	m.OnWait = show
	j, err := m.Start(req.Kind, req.Target, req.Params, req.Agent)
	if err != nil {
		return jobs.State{}, err
	}
	if w.started != nil {
		w.started(j)
	}
	tick := time.NewTicker(w.poll)
	defer tick.Stop()
	for {
		s := j.State()
		onState(s)
		w.watch(j, s, ww, bound, show)
		select {
		case <-j.Done():
			final := j.State()
			onState(final)
			ww.mu.Lock()
			defer ww.mu.Unlock()
			return final, ww.failure
		case <-tick.C:
		}
	}
}

// watch applies the window rules to one polled state s of j: an open
// window marks the last launch connected; while j waits, a closed window
// whose last launch had connected is relaunched (show), and a last launch
// still unconnected after bound fails the run.
func (w *jobWindow) watch(j *jobs.Job, s jobs.State, ww *windowWatch, bound time.Duration, show func(*jobs.Job)) {
	ww.mu.Lock()
	if s.Window == "open" {
		ww.connected = true
	}
	launched, connected := ww.launched, ww.connected
	ww.mu.Unlock()
	if s.Waiting == "" || jobs.Ended(s) || launched.IsZero() {
		return
	}
	switch {
	case s.Window == "closed" && connected:
		show(j)
	case !connected && time.Since(launched) >= bound:
		ww.fail(j, errNoConnect, "The Server Management window did not connect.")
	}
}

// jobReporter writes a job's progress on stderr from the states it reads:
// each step as it starts or fails, each new log line, and what the window
// waits for, as plain lines or, with mode "json", JSON lines.
type jobReporter struct {
	env  Env
	mode string
	// auth is the target's auth kind, which names the secret a password
	// wait asks for.
	auth string
	host string

	steps   map[string]string
	log     []string
	waiting string
}

func (r *jobReporter) state(s jobs.State) {
	for _, st := range s.Steps {
		if r.steps == nil {
			r.steps = map[string]string{}
		}
		if r.steps[st.ID] == st.State {
			continue
		}
		r.steps[st.ID] = st.State
		switch st.State {
		case "running":
			r.write(eventJSON{Event: "step", Label: st.Label}, st.Label+"...")
		case "failed":
			r.write(eventJSON{Event: "step-failed", Label: st.Label}, st.Label+" failed")
		}
	}
	for _, line := range newLines(r.log, s.Log) {
		r.write(eventJSON{Event: "output", Line: line}, "    "+line)
	}
	r.log = s.Log
	w := string(s.Waiting)
	if s.Waiting == jobs.WaitQuestion && s.Question == nil {
		w += ":totp"
	}
	if w != r.waiting {
		r.waiting = w
		if s.Waiting != "" {
			text := r.waitText(s)
			r.write(eventJSON{Event: "waiting", Label: string(s.Waiting), Line: text}, text)
		}
	}
}

func (r *jobReporter) write(e eventJSON, line string) {
	if r.mode == "json" {
		writeJSON(r.env.Stderr, e)
		return
	}
	fmt.Fprintln(r.env.Stderr, line)
}

// waitText is what the person does in the window for s's wait.
func (r *jobReporter) waitText(s jobs.State) string {
	switch s.Waiting {
	case jobs.WaitPassword:
		if r.auth == "key" {
			return "The Server Management window asks for the SSH key's passphrase."
		}
		return "The Server Management window asks for the SSH password."
	case jobs.WaitConfirm:
		if s.Kind == jobs.KindResetTwoFactor {
			return "Confirm turning two-factor off in the Server Management window."
		}
		return "Confirm the removal in the Server Management window by typing " + r.host + "."
	case jobs.WaitQuestion:
		if s.Question != nil {
			return "The server already has an admin account: choose what to do in the Server Management window."
		}
		return "The Server Management window asks for the authenticator code."
	case jobs.WaitApproval:
		return "Approve this server at the link shown in the Server Management window."
	case jobs.WaitRescue:
		return "Pick the account, choose what to change and confirm in the Server Management window."
	case jobs.WaitCredentials:
		return "The admin password and join code are in the Server Management window: save them there, tick that you have saved them and press Done. They stay there until you do, or until you cancel."
	}
	return "The Server Management window needs you."
}

// newLines is what cur, a log keeping its last lines, holds beyond prev:
// the lines after the longest end of prev that cur starts with.
func newLines(prev, cur []string) []string {
	for k := min(len(prev), len(cur)); k > 0; k-- {
		if equalLines(prev[len(prev)-k:], cur[:k]) {
			return cur[k:]
		}
	}
	return cur
}

func equalLines(a, b []string) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// runJob runs req through env.Window, reporting its progress on stderr
// with mode, and answers its final state. interrupted is whether the
// command's context ended while it ran.
func runJob(ctx context.Context, env Env, mode string, req JobRequest) (final jobs.State, interrupted bool, err error) {
	r := &jobReporter{env: env, mode: mode, auth: req.Target.Auth, host: req.Target.Host}
	final, err = env.Window(ctx, req, r.state)
	return final, ctx.Err() != nil, err
}

// jobFailure is the coded error a job that did not end done carries: its
// own, a cancel, or an interruption.
func jobFailure(s jobs.State, interrupted bool, code string) error {
	switch {
	case interrupted:
		return &flow.CodedError{Code: "interrupted", Message: "interrupted: the job was cancelled"}
	case s.Status == jobs.StatusCancelled:
		return &flow.CodedError{Code: "cancelled", Message: "the job was cancelled in the Server Management window"}
	case s.Error != nil:
		return s.Error
	}
	return &flow.CodedError{Code: code, Message: "the job ended " + s.Status}
}

// agentFor is the name a command's job window says asked for it.
func agentFor(command string) string { return "hyperdrop-server-management " + command }

// windowAvailable reports whether err is a refusal the window can answer
// instead (nothing on this command line can supply a secret) and env can
// open one.
func windowAvailable(env Env, err error) bool {
	var ns noSource
	return env.Window != nil && errors.As(err, &ns)
}
