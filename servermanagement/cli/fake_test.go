package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/native"
	"hyperdrop/servermanagement/servers"
)

// fakeJobs records every call and answers what its fields say.
type fakeJobs struct {
	mu sync.Mutex

	checks   []flow.ConnectForm
	checkRes flow.CheckResult
	checkErr error

	statuses []servers.Row // the rows Identity probed
	status   native.Status
	// statusByID answers Status by the probed row's ID when set, ahead of
	// status and statusSeq, so a parallel probe of several rows can be
	// scripted with one answer per row regardless of call order.
	statusByID map[string]native.Status
	// statusSeq are Status's answers in call order, the last one repeating,
	// checked ahead of status but behind statusByID; it scripts a single
	// row's probe changing between two sequential commands (a guard refusal,
	// then a repin).
	statusSeq []native.Status

	// latest is LatestRelease's answer; latestCalls counts the lookups.
	latest      string
	latestCalls int

	provisions []flow.InstallForm
	// provision answers Provision when set; otherwise installed and
	// provisionErr do.
	provision    func(form flow.InstallForm, onEvent func(flow.Event), ask func(flow.Question) flow.Answer) (flow.Installed, error)
	installed    flow.Installed
	provisionErr error

	// claims are ClaimName's answers in order, the last one repeating.
	claims     []flow.Claim
	claimErr   error
	claimNames []string
	// claimFn, when set, answers every claim from the code it carries.
	claimFn    func(code string) (flow.Claim, error)
	claimCodes []string

	joins    [][3]string
	joinCode string
	joinErr  error

	signOuts   []flow.Installed
	signOutErr error
	// signOutCtxErrs are the context errors SignOut was called with.
	signOutCtxErrs []error

	// calls names Provision, ClaimName, JoinCode and SignOut in call order.
	calls []string

	resets          []flow.ConnectForm
	resetAlreadyOff bool
	// accountList answers ListAccounts; rescues records every RescueAccount
	// request, which rescueRes answers.
	accountList flow.AccountList
	listForms   []flow.ConnectForm
	rescues     []flow.RescueRequest
	rescueRes   flow.RescueResult
	uninstalls  []flow.ConnectForm
	adds        []flow.ConnectForm
	// autoOn is the box's automatic-update switch, autoSets every value
	// AutoUpdateOverSSH was asked to set, and autoForms its forms.
	autoOn    bool
	autoSets  []bool
	autoForms []flow.ConnectForm
}

func (f *fakeJobs) Check(_ context.Context, form flow.ConnectForm) (flow.CheckResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checks = append(f.checks, form)
	if f.checkErr != nil {
		return flow.CheckResult{}, f.checkErr
	}
	return f.checkRes, nil
}

func (f *fakeJobs) Provision(_ context.Context, form flow.InstallForm, onEvent func(flow.Event), ask func(flow.Question) flow.Answer) (flow.Installed, error) {
	f.mu.Lock()
	f.provisions = append(f.provisions, form)
	f.calls = append(f.calls, "provision")
	run := f.provision
	f.mu.Unlock()
	if run != nil {
		return run(form, onEvent, ask)
	}
	return f.installed, f.provisionErr
}

func (f *fakeJobs) ClaimName(_ context.Context, name string, _ flow.Installed, code string) (flow.Claim, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "claim")
	f.claimNames = append(f.claimNames, name)
	f.claimCodes = append(f.claimCodes, code)
	if f.claimFn != nil {
		return f.claimFn(code)
	}
	if f.claimErr != nil {
		return flow.Claim{}, f.claimErr
	}
	if len(f.claims) == 0 {
		return flow.Claim{}, nil
	}
	c := f.claims[0]
	if len(f.claims) > 1 {
		f.claims = f.claims[1:]
	}
	return c, nil
}

func (f *fakeJobs) SignOut(ctx context.Context, in flow.Installed) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "signout")
	f.signOutCtxErrs = append(f.signOutCtxErrs, ctx.Err())
	f.signOuts = append(f.signOuts, in)
	return f.signOutErr
}

func (f *fakeJobs) JoinCode(_ context.Context, server, user, password string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "joincode")
	f.joins = append(f.joins, [3]string{server, user, password})
	if f.joinErr != nil {
		return "", "", f.joinErr
	}
	return f.joinCode, "hyperdrop://join?c=" + f.joinCode, nil
}

func (f *fakeJobs) ResetSecondFactor(_ context.Context, form flow.ConnectForm, account string, _ func(flow.Event)) (flow.ResetResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resets = append(f.resets, form)
	return flow.ResetResult{Account: account, AlreadyOff: f.resetAlreadyOff}, nil
}

func (f *fakeJobs) ListAccounts(_ context.Context, form flow.ConnectForm, _ func(flow.Event)) (flow.AccountList, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listForms = append(f.listForms, form)
	return f.accountList, nil
}

func (f *fakeJobs) RescueAccount(_ context.Context, _ flow.ConnectForm, r flow.RescueRequest, _ func(flow.Event)) (flow.RescueResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rescues = append(f.rescues, r)
	return f.rescueRes, nil
}

func (f *fakeJobs) AutoUpdateOverSSH(_ context.Context, form flow.ConnectForm, set *bool, _ func(flow.Event)) (flow.AutoUpdateState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.autoForms = append(f.autoForms, form)
	if set != nil {
		f.autoSets = append(f.autoSets, *set)
		f.autoOn = *set
	}
	return flow.AutoUpdateState{On: f.autoOn, Version: "1.1.1"}, nil
}

func (f *fakeJobs) Uninstall(_ context.Context, form flow.ConnectForm, _ bool, _ func(flow.Event)) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uninstalls = append(f.uninstalls, form)
	return nil
}

func (f *fakeJobs) LatestRelease(context.Context) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.latestCalls++
	return f.latest
}

func (f *fakeJobs) Identity(_ context.Context, r servers.Row) native.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statuses = append(f.statuses, r)
	if st, ok := f.statusByID[r.ID]; ok {
		return st
	}
	if len(f.statusSeq) > 0 {
		st := f.statusSeq[0]
		if len(f.statusSeq) > 1 {
			f.statusSeq = f.statusSeq[1:]
		}
		return st
	}
	return f.status
}

func (f *fakeJobs) AddExisting(_ context.Context, form flow.ConnectForm) (servers.Row, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.adds = append(f.adds, form)
	return servers.Row{Host: form.Host, Port: form.Port}, nil
}

// harness is one command run's world: a fake Jobs, a temp server list and
// an Env over buffers.
type harness struct {
	jobs   *fakeJobs
	list   servers.Store
	env    Env
	stdout *bytes.Buffer
	stderr *bytes.Buffer
	// prompts are what ReadSecret was asked, in order.
	prompts []string
}

// newHarness is a harness whose stdin holds stdin and whose streams are not
// terminals.
func newHarness(t *testing.T, stdin string) *harness {
	t.Helper()
	configDir := t.TempDir()
	h := &harness{
		jobs:   &fakeJobs{checkRes: flow.CheckResult{Uname: "Linux 6.1.0", Sudo: "root"}},
		list:   servers.Store{Path: filepath.Join(configDir, "servers.json")},
		stdout: &bytes.Buffer{},
		stderr: &bytes.Buffer{},
	}
	h.env = Env{
		ConfigDir: configDir,
		Stdin:     strings.NewReader(stdin),
		Stdout:    h.stdout,
		Stderr:    h.stderr,
		Home:      t.TempDir(),
		Now:       func() time.Time { return time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC) },
	}
	return h
}

// onTerminal makes stdin and stdout terminals whose no-echo prompt answers
// secret.
func (h *harness) onTerminal(secret string) {
	h.env.StdinTTY = true
	h.env.StdoutTTY = true
	h.env.ReadSecret = func(prompt string) (string, error) {
		h.prompts = append(h.prompts, prompt)
		return secret, nil
	}
}

func (h *harness) run(args ...string) int {
	return Run(context.Background(), h.jobs, h.list, h.env, args)
}
