package jobs

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"hyperdrop/core/accountrule"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/native"
	"hyperdrop/servermanagement/servers"
)

// The secrets a runner test hands a job or has the fake answer; none may
// ever appear in the job's State.
const (
	sshPW      = "ssh-Pa55-Q7x"
	phrase     = "key-phrase-3Lm"
	adminPW    = "admin-Pa55-9Kz"
	joinSecret = "HDJOIN-9f8e7d6c5b4a"
	totpCode   = "734291"
	sessionTok = "hd-session-tok-5Rv"
	rescuePW   = "rescue-Pa55-4Wn"
)

var runnerSecrets = []string{sshPW, phrase, adminPW, joinSecret, totpCode, sessionTok, rescuePW}

// fakeRunner is the Runner the job runners call; it records every call and
// answers what its fields say.
type fakeRunner struct {
	mu sync.Mutex

	// provision answers Provision when set; otherwise installed and
	// provisionErr do.
	provision    func(ctx context.Context, f flow.InstallForm, onEvent func(flow.Event), ask func(flow.Question) flow.Answer) (flow.Installed, error)
	installed    flow.Installed
	provisionErr error
	provisions   []flow.InstallForm

	// claims are ClaimName's answers in order, the last one repeating;
	// claimFn, when set, answers instead from the code a claim carries.
	claims     []flow.Claim
	claimErr   error
	claimNames []string
	claimFn    func(code string) (flow.Claim, error)
	claimCodes []string

	joinErr error
	joins   [][3]string

	signOuts       []flow.Installed
	signOutCtxErrs []error
	signOutErr     error

	reset    flow.ResetResult
	resetErr error
	// resetEcho, when set, is output lines ResetSecondFactor reports.
	resetEcho     func(form flow.ConnectForm) []string
	resets        []flow.ConnectForm
	resetAccounts []string

	uninstallErr error
	uninstalls   []flow.ConnectForm
	purges       []bool

	// accountList and listErr answer ListAccounts; rescueRes and rescueErr
	// answer RescueAccount, which records each request in rescues and,
	// with rescueEcho set, reports it as output lines.
	accountList flow.AccountList
	listErr     error
	rescueRes   flow.RescueResult
	rescueErr   error
	rescueEcho  bool
	rescues     []flow.RescueRequest

	status native.Status
	probed []servers.Row

	// checkFn answers Check when set; checks records every form it got.
	checkFn func(form flow.ConnectForm) (flow.CheckResult, error)
	checks  []flow.ConnectForm

	calls []string
}

func (f *fakeRunner) Check(_ context.Context, form flow.ConnectForm) (flow.CheckResult, error) {
	f.call("Check")
	f.mu.Lock()
	f.checks = append(f.checks, form)
	fn := f.checkFn
	f.mu.Unlock()
	if fn != nil {
		return fn(form)
	}
	return flow.CheckResult{Uname: "Linux 6.1.0", Sudo: "root"}, nil
}

func (f *fakeRunner) call(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, name)
}

func (f *fakeRunner) Provision(ctx context.Context, form flow.InstallForm, onEvent func(flow.Event), ask func(flow.Question) flow.Answer) (flow.Installed, error) {
	f.call("Provision")
	f.mu.Lock()
	f.provisions = append(f.provisions, form)
	fn, in, err := f.provision, f.installed, f.provisionErr
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, form, onEvent, ask)
	}
	return in, err
}

func (f *fakeRunner) ClaimName(_ context.Context, name string, _ flow.Installed, code string) (flow.Claim, error) {
	f.call("ClaimName")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claimNames = append(f.claimNames, name)
	f.claimCodes = append(f.claimCodes, code)
	if f.claimFn != nil {
		return f.claimFn(code)
	}
	if f.claimErr != nil {
		return flow.Claim{}, f.claimErr
	}
	c := f.claims[0]
	if len(f.claims) > 1 {
		f.claims = f.claims[1:]
	}
	return c, nil
}

func (f *fakeRunner) SignOut(ctx context.Context, in flow.Installed) error {
	f.call("SignOut")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signOuts = append(f.signOuts, in)
	f.signOutCtxErrs = append(f.signOutCtxErrs, ctx.Err())
	return f.signOutErr
}

func (f *fakeRunner) JoinCode(_ context.Context, server, user, password string) (string, string, error) {
	f.call("JoinCode")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.joins = append(f.joins, [3]string{server, user, password})
	if f.joinErr != nil {
		return "", "", f.joinErr
	}
	return joinSecret, "hyperdrop://join?c=" + joinSecret, nil
}

func (f *fakeRunner) ResetSecondFactor(_ context.Context, form flow.ConnectForm, account string, onEvent func(flow.Event)) (flow.ResetResult, error) {
	f.call("ResetSecondFactor")
	f.mu.Lock()
	f.resets = append(f.resets, form)
	f.resetAccounts = append(f.resetAccounts, account)
	res, err, echo := f.reset, f.resetErr, f.resetEcho
	f.mu.Unlock()
	onEvent(flow.Event{Kind: "step", N: 1, Of: 5, Label: "connect"})
	if echo != nil {
		for _, l := range echo(form) {
			onEvent(flow.Event{Kind: "output", Line: l})
		}
	}
	onEvent(flow.Event{Kind: "step", N: 3, Of: 5, Label: "edit"})
	return res, err
}

func (f *fakeRunner) ListAccounts(_ context.Context, form flow.ConnectForm, onEvent func(flow.Event)) (flow.AccountList, error) {
	f.call("ListAccounts")
	f.mu.Lock()
	list, err := f.accountList, f.listErr
	f.mu.Unlock()
	onEvent(flow.Event{Kind: "step", N: 1, Of: 2, Label: "connect"})
	onEvent(flow.Event{Kind: "step", N: 2, Of: 2, Label: "check"})
	return list, err
}

func (f *fakeRunner) RescueAccount(_ context.Context, form flow.ConnectForm, r flow.RescueRequest, onEvent func(flow.Event)) (flow.RescueResult, error) {
	f.call("RescueAccount")
	f.mu.Lock()
	f.rescues = append(f.rescues, r)
	res, err, echo := f.rescueRes, f.rescueErr, f.rescueEcho
	f.mu.Unlock()
	onEvent(flow.Event{Kind: "step", N: 1, Of: 6, Label: "connect"})
	if echo {
		onEvent(flow.Event{Kind: "output", Line: "the box said " + r.NewPassword})
	}
	onEvent(flow.Event{Kind: "step", N: 4, Of: 6, Label: "edit"})
	return res, err
}

func (f *fakeRunner) Uninstall(_ context.Context, form flow.ConnectForm, purge bool, onEvent func(flow.Event)) error {
	f.call("Uninstall")
	f.mu.Lock()
	f.uninstalls = append(f.uninstalls, form)
	f.purges = append(f.purges, purge)
	err := f.uninstallErr
	f.mu.Unlock()
	onEvent(flow.Event{Kind: "step", N: 1, Of: 2, Label: "connect"})
	onEvent(flow.Event{Kind: "step", N: 2, Of: 2, Label: "remove"})
	return err
}

func (f *fakeRunner) Identity(_ context.Context, r servers.Row) native.Status {
	f.call("Identity")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.probed = append(f.probed, r)
	return f.status
}

func (f *fakeRunner) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

var box = flow.ConnectForm{Host: "203.0.113.9", Port: 22, User: "root", Auth: "password"}

// installed is a finished install's answer.
func installed() flow.Installed {
	return flow.Installed{BaseURL: "https://share.example.com", APIBase: "https://203.0.113.9", Username: "admin",
		Password: adminPW, Token: sessionTok, ServerID: "sid-1", Version: "4.2.0"}
}

type runWorld struct {
	m     *Manager
	clock *fakeClock
	fake  *fakeRunner
	list  servers.Store
	home  string
}

// newRunWorld is a Manager whose runners are the native ones over a fake,
// with rows seeded into its server list.
func newRunWorld(t *testing.T, rows ...servers.Row) *runWorld {
	t.Helper()
	m, clock, dir := newManager(t)
	w := &runWorld{m: m, clock: clock, fake: &fakeRunner{}, list: servers.Store{Path: filepath.Join(dir, "servers.json")}, home: t.TempDir()}
	if len(rows) > 0 {
		if err := w.list.Update(func(existing []servers.Row) ([]servers.Row, error) {
			for _, r := range rows {
				existing = servers.Upsert(existing, r)
			}
			return existing, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	m.SetRunners(Runners(Deps{Actions: w.fake, Servers: w.list, Home: w.home}))
	return w
}

// start starts a job and watches its State for a secret until it ends. An
// install an agent started is confirmed on the page at once, as its first
// wait.
func (w *runWorld) start(t *testing.T, kind Kind, tg flow.ConnectForm, p Params) *Job {
	t.Helper()
	j := w.begin(t, kind, tg, p)
	if kind == KindInstall && !p.PersonStarted {
		confirmInstall(t, j)
	}
	return j
}

// confirmInstall presses the confirmation an agent's install waits for.
func confirmInstall(t *testing.T, j *Job) {
	t.Helper()
	waitFor(t, j, "the install's confirm", waiting(WaitConfirm))
	j.Act(flow.Input{Action: ActConfirm})
}

// begin is start without the install's confirmation.
func (w *runWorld) begin(t *testing.T, kind Kind, tg flow.ConnectForm, p Params) *Job {
	t.Helper()
	j, err := w.m.Start(kind, tg, p, "claude-code 2.1")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	watchSecrets(t, j)
	t.Cleanup(func() {
		j.Cancel()
		select {
		case <-j.Done():
		case <-time.After(5 * time.Second):
			t.Errorf("the job did not end after a cancel; state %+v", j.State())
		}
	})
	return j
}

// watchSecrets polls j's State as a tool result carries it, and j's page
// screen with its reveal left out, from start to end, failing the test if
// any runner secret appears in either.
func watchSecrets(t *testing.T, j *Job) {
	t.Helper()
	stopped := make(chan struct{})
	var leak string
	go func() {
		defer close(stopped)
		deadline := time.After(10 * time.Second)
		for {
			b, _ := json.Marshal(j.State())
			sc := j.Screen()
			sc.Reveal, sc.JoinCode, sc.JoinLink = nil, "", ""
			page, _ := json.Marshal(sc)
			for _, s := range runnerSecrets {
				if strings.Contains(string(b), s) {
					leak = string(b)
					return
				}
				if strings.Contains(string(page), s) {
					leak = "the page outside the reveal: " + string(page)
					return
				}
			}
			select {
			case <-j.Done():
				b, _ := json.Marshal(j.State())
				for _, s := range runnerSecrets {
					if strings.Contains(string(b), s) {
						leak = string(b)
					}
				}
				return
			case <-deadline:
				return
			case <-time.After(200 * time.Microsecond):
			}
		}
	}()
	t.Cleanup(func() {
		<-stopped
		if leak != "" {
			t.Errorf("a secret reached the job's State: %s", leak)
		}
	})
}

func givePassword(t *testing.T, j *Job) {
	t.Helper()
	waitFor(t, j, "the password wait", waiting(WaitPassword))
	j.Act(flow.Input{Action: ActPassword, Values: map[string]string{"password": sshPW}})
}

func save(t *testing.T, j *Job) {
	t.Helper()
	waitFor(t, j, "the credentials wait", waiting(WaitCredentials))
	j.Act(flow.Input{Action: ActSaved, Values: map[string]string{"saved": "on"}})
}

func stepLabels(s State) []string {
	var out []string
	for _, st := range s.Steps {
		out = append(out, st.Label+":"+st.State)
	}
	return out
}

func sameCalls(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("calls %v, want %v", got, want)
	}
}

const wantNextJoin = "Open in HyperDrop in the Server Management window signs you in to HyperDrop Desktop; on another computer, sign in with the address, login and password it shows. It asks you to turn on two-factor."

// ---- install ----

func TestInstallWaitsForThePasswordThenInstallsAndRevealsTheCredentials(t *testing.T) {
	w := newRunWorld(t)
	w.fake.provision = func(_ context.Context, f flow.InstallForm, onEvent func(flow.Event), _ func(flow.Question) flow.Answer) (flow.Installed, error) {
		onEvent(flow.Event{Kind: "phase", Label: "dns-record"})
		onEvent(flow.Event{Kind: "record", Record: &flow.Record{Type: "A", Host: "share", Value: "203.0.113.9"}})
		onEvent(flow.Event{Kind: "phase", Label: "connect"})
		onEvent(flow.Event{Kind: "hostkey", Line: "SHA256:learned"})
		onEvent(flow.Event{Kind: "step", N: 1, Of: 5, Label: "preflight"})
		onEvent(flow.Event{Kind: "output", Line: "checking systemd"})
		onEvent(flow.Event{Kind: "done"})
		in := installed()
		in.DNSPending = true
		kept := false
		in.AuditLog = &kept
		return in, nil
	}
	j := w.start(t, KindInstall, box, Params{Domain: "share.example.com", AdminUser: "admin", ResetAdmin: true})
	givePassword(t, j)

	s := waitFor(t, j, "the credentials wait", waiting(WaitCredentials))
	c := j.credentials()
	if c.Password != adminPW || c.JoinCode != joinSecret || c.Server != "https://share.example.com" || c.AdminUser != "admin" ||
		c.JoinLink != "hyperdrop://join?c="+joinSecret {
		t.Fatalf("revealed %+v", c)
	}
	f := w.fake.provisions[0]
	if f.Password != sshPW || f.Domain != "share.example.com" || f.FreeName || f.AdminUser != "admin" || !f.ResetAdmin || f.Host != box.Host {
		t.Fatalf("provisioned %+v", f)
	}
	// The run signs out right after the join code is made, before the reveal.
	sameCalls(t, w.fake.callList(), "Provision", "JoinCode", "SignOut")
	if w.fake.signOuts[0].Token != sessionTok {
		t.Fatalf("signed out %+v", w.fake.signOuts[0])
	}
	if s.Result["server"] != "https://share.example.com" || s.Result["adminUser"] != "admin" || s.Result["version"] != "4.2.0" ||
		s.Result["serverID"] != "sid-1" || s.Result["dnsPending"] != true || s.Result["auditLog"] != false {
		t.Fatalf("result %+v", s.Result)
	}
	if _, ok := s.Result["freeName"]; ok {
		t.Fatalf("a domain install reports a free name: %+v", s.Result)
	}
	j.mu.Lock()
	hostKey := j.hostKey
	j.mu.Unlock()
	if hostKey != "SHA256:learned" {
		t.Fatalf("host key %q", hostKey)
	}
	labels := strings.Join(stepLabels(s), "|")
	if !strings.Contains(labels, "DNS records:done") || !strings.Contains(labels, "Checking the box:done") ||
		!strings.HasSuffix(labels, "Save your credentials:running") {
		t.Fatalf("steps %v", labels)
	}
	if log := strings.Join(s.Log, "|"); !strings.Contains(log, "checking systemd") || !strings.Contains(log, "A share 203.0.113.9") {
		t.Fatalf("log %v", s.Log)
	}

	j.Act(flow.Input{Action: ActSaved, Values: map[string]string{"saved": "on"}})
	s = ended(t, j)
	if s.Status != StatusDone || s.Error != nil || s.Result["credentialsSaved"] != true || !strings.HasPrefix(s.Next, wantNextJoin) {
		t.Fatalf("final %+v", s)
	}
	if labels := strings.Join(stepLabels(s), "|"); !strings.HasSuffix(labels, "Save your credentials:done") {
		t.Fatalf("final steps %v", labels)
	}
	if c := j.credentials(); c != (Credentials{}) {
		t.Fatalf("credentials kept: %+v", c)
	}
}

// An install an agent starts waits for the person's one click on the page
// before it asks for a password, dials or downloads anything; the agent
// cannot answer that wait.
func TestAnAgentsInstallWaitsForTheConfirmationBeforeAnythingElse(t *testing.T) {
	for _, c := range []struct {
		auth, keyPath, login string
	}{
		{"agent", "", "Signs in as root with your SSH agent."},
		{"key", "/home/me/.ssh/id_ed25519", "Signs in as root with the key /home/me/.ssh/id_ed25519."},
		{"password", "", "Signs in as root with a password you type next."},
	} {
		t.Run(c.auth, func(t *testing.T) {
			w := newRunWorld(t)
			w.fake.installed = installed()
			tg := box
			tg.Auth, tg.KeyPath = c.auth, c.keyPath
			j := w.begin(t, KindInstall, tg, Params{Domain: "share.example.com"})
			s := waitFor(t, j, "the install's confirm", waiting(WaitConfirm))
			if s.Next != "Ask the person to confirm the install on "+box.Host+" in the Server Management window." {
				t.Fatalf("next %q", s.Next)
			}
			sc := j.Screen()
			if sc.Screen != "job-confirm" || sc.Title != "Install HyperDrop on "+box.Host+"?" ||
				sc.Sub != "claude-code 2.1 asks to install HyperDrop on "+box.Host+"." {
				t.Fatalf("screen %q %q %q", sc.Screen, sc.Title, sc.Sub)
			}
			var notes []string
			for _, f := range sc.Fields {
				if f.ID == FieldAuditLog {
					if f.Kind != flow.KindToggle || f.Value != "on" || f.Label != "Audit log" ||
						f.Help != "The audit log records who opens each share, including visitors' IP addresses." {
						t.Fatalf("the audit log's toggle %+v, want ticked with the sentence", f)
					}
					continue
				}
				if f.Kind != flow.KindNote {
					t.Fatalf("a confirmation field that is not a note: %+v", f)
				}
				notes = append(notes, f.Value)
			}
			want := []string{
				c.login,
				"This installs on " + box.Host + ": the HyperDrop server and its service, which serves share.example.com on ports 80 and 443, a service user and its data folder, and a swap file when the box has none.",
				"Nothing is installed until you confirm.",
			}
			if strings.Join(notes, "\n") != strings.Join(want, "\n") {
				t.Fatalf("notes\n%s\nwant\n%s", strings.Join(notes, "\n"), strings.Join(want, "\n"))
			}
			if len(sc.Actions) != 1 || sc.Actions[0].ID != ActConfirm || sc.Actions[0].Label != "Install HyperDrop" || !sc.Actions[0].Primary {
				t.Fatalf("actions %+v", sc.Actions)
			}
			for _, a := range []string{"approved", "confirm", "install", box.Host} {
				refused(t, j.Answer(a), "answer-refused")
			}
			sameCalls(t, w.fake.callList())

			j.Act(flow.Input{Action: ActConfirm})
			if c.auth == "password" {
				givePassword(t, j)
			}
			save(t, j)
			if s := ended(t, j); s.Status != StatusDone {
				t.Fatalf("final %+v", s)
			}
			sameCalls(t, w.fake.callList(), "Provision", "JoinCode", "SignOut")
			if p := w.fake.provisions; len(p) != 1 || !p[0].AuditLog {
				t.Fatalf("an install confirmed with the toggle as shown provisioned %+v, want the audit log on", p)
			}
		})
	}
}

// An agent's install keeps an audit log unless the person unticks it on the
// confirmation; the agent has no say.
func TestAnAgentsInstallTakesTheAuditLogFromTheConfirmation(t *testing.T) {
	for _, c := range []struct {
		values map[string]string
		want   bool
	}{
		{nil, true},
		{map[string]string{FieldAuditLog: "on"}, true},
		{map[string]string{FieldAuditLog: ""}, false},
	} {
		w := newRunWorld(t)
		w.fake.installed = installed()
		tg := box
		tg.Auth = "agent"
		j := w.begin(t, KindInstall, tg, Params{Domain: "share.example.com"})
		waitFor(t, j, "the install's confirm", waiting(WaitConfirm))
		j.Act(flow.Input{Action: ActConfirm, Values: c.values})
		save(t, j)
		if s := ended(t, j); s.Status != StatusDone {
			t.Fatalf("final %+v", s)
		}
		if p := w.fake.provisions; len(p) != 1 || p[0].AuditLog != c.want {
			t.Fatalf("confirmed with %v: provisioned %+v, want AuditLog %v", c.values, p, c.want)
		}
	}
}

// formData is what the page posts for screen: every input field's value as
// the screen carries it, then the person's changes.
func formData(screen flow.Screen, changes map[string]string) map[string]string {
	values := map[string]string{}
	for _, f := range screen.Fields {
		switch f.Kind {
		case flow.KindText, flow.KindSecret, flow.KindPath, flow.KindChoice, flow.KindToggle:
			values[f.ID] = f.Value
		}
	}
	for k, v := range changes {
		values[k] = v
	}
	return values
}

// The person confirms an agent's install with the confirmation's form as
// the page posts it: the Audit log toggle, ticked, either left ticked or
// unticked. A screen sent again while the confirmation waits (here, after
// an input the wait does not take) carries the same proposal and never a
// value of its own, so the page keeps the person's change (app.js keeps a
// field the person changed while the screen carries the value it carried
// before), and the posted form decides.
func TestTheInstallConfirmationsFormCarriesTheAuditLogToggle(t *testing.T) {
	for _, c := range []struct {
		name    string
		changes map[string]string
		want    bool
	}{
		{"left ticked", nil, true},
		{"unticked", map[string]string{FieldAuditLog: ""}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newRunWorld(t)
			w.fake.installed = installed()
			tg := box
			tg.Auth = "agent"
			j := w.begin(t, KindInstall, tg, Params{Domain: "share.example.com"})
			waitFor(t, j, "the install's confirm", waiting(WaitConfirm))
			first := j.Screen()
			var toggle *flow.Field
			for i, f := range first.Fields {
				if f.ID == FieldAuditLog {
					toggle = &first.Fields[i]
				}
			}
			if toggle == nil || toggle.Kind != flow.KindToggle || toggle.Value != "on" || toggle.Help != accountrule.AuditConfirm {
				t.Fatalf("the confirmation's toggle is %+v", toggle)
			}
			j.Act(flow.Input{Action: ActApproved})
			again := j.Screen()
			if again.Screen != first.Screen {
				t.Fatalf("the confirmation became %q", again.Screen)
			}
			for _, f := range again.Fields {
				if f.ID == FieldAuditLog && f.Value != toggle.Value {
					t.Fatalf("the screen sent again carries the toggle as %q, first %q", f.Value, toggle.Value)
				}
			}
			j.Act(flow.Input{Action: ActConfirm, Values: formData(again, c.changes)})
			save(t, j)
			if s := ended(t, j); s.Status != StatusDone {
				t.Fatalf("final %+v", s)
			}
			if p := w.fake.provisions; len(p) != 1 || p[0].AuditLog != c.want {
				t.Fatalf("provisioned %+v, want AuditLog %v", p, c.want)
			}
		})
	}
}

// A free name is named on the confirmation as the address it becomes.
func TestAnAgentsFreeNameInstallNamesTheAddressOnTheConfirmation(t *testing.T) {
	w := newRunWorld(t)
	tg := box
	tg.Auth = "agent"
	j := w.begin(t, KindInstall, tg, Params{FreeName: " MyBox "})
	waitFor(t, j, "the install's confirm", waiting(WaitConfirm))
	var notes []string
	for _, f := range j.Screen().Fields {
		notes = append(notes, f.Value)
	}
	if got := strings.Join(notes, "\n"); !strings.Contains(got, "which serves mybox.hyperdrop.link on ports 80 and 443") {
		t.Fatalf("notes %s", got)
	}
}

// Cancelling an agent's install on its confirmation installs nothing.
func TestACancelledInstallConfirmationInstallsNothing(t *testing.T) {
	w := newRunWorld(t)
	tg := box
	tg.Auth = "agent"
	j := w.begin(t, KindInstall, tg, Params{Domain: "share.example.com"})
	waitFor(t, j, "the install's confirm", waiting(WaitConfirm))
	j.Act(flow.Input{Action: ActCancel})
	if s := ended(t, j); s.Status != StatusCancelled {
		t.Fatalf("final %+v", s)
	}
	sameCalls(t, w.fake.callList())
}

// An install the person started at the command line asks no confirmation:
// typing the command was it.
func TestAPersonsInstallAsksNoConfirmation(t *testing.T) {
	w := newRunWorld(t)
	w.fake.installed = installed()
	tg := box
	tg.Auth = "agent"
	j := w.begin(t, KindInstall, tg, Params{Domain: "share.example.com", PersonStarted: true})
	save(t, j)
	if s := ended(t, j); s.Status != StatusDone {
		t.Fatalf("final %+v", s)
	}
	sameCalls(t, w.fake.callList(), "Provision", "JoinCode", "SignOut")
}

// An install job's parameters carry the new server's choices into the form
// Provision runs.
func TestAnInstallJobCarriesTheChoicesIntoTheForm(t *testing.T) {
	for _, on := range []bool{true, false} {
		form, _, err := installForm(Params{Domain: "share.example.com", AuditLogOff: !on, AutoUpdateOff: on})
		if err != nil || form.AuditLog != on || form.AutoUpdate != !on {
			t.Fatalf("AuditLogOff %v, AutoUpdateOff %v: form %+v, %v", !on, on, form, err)
		}
	}
	// Parameters that say nothing, an agent's, keep the audit log and
	// install updates automatically.
	if form, _, err := installForm(Params{Domain: "share.example.com"}); err != nil || !form.AuditLog || !form.AutoUpdate {
		t.Fatalf("no choice: form %+v, %v; want the audit log and automatic updates on", form, err)
	}
}

func TestInstallNextIsTheJoinCodeSentence(t *testing.T) {
	w := newRunWorld(t)
	w.fake.installed = installed()
	j := w.start(t, KindInstall, flow.ConnectForm{Host: box.Host, Auth: "agent"}, Params{Domain: "share.example.com"})
	save(t, j)
	if s := ended(t, j); s.Next != wantNextJoin || s.Status != StatusDone {
		t.Fatalf("final %+v", s)
	}
}

// A pinned host key is on the password screen before the password is given.
func TestInstallShowsAPinnedHostKeyWithThePassword(t *testing.T) {
	w := newRunWorld(t)
	w.fake.installed = installed()
	tg := box
	tg.HostKey = "SHA256:pinned"
	j := w.start(t, KindInstall, tg, Params{Domain: "share.example.com"})
	waitFor(t, j, "the password wait", waiting(WaitPassword))
	if sc := j.Screen(); sc.Sub != "for root@203.0.113.9, which must present host key SHA256:pinned" {
		t.Fatalf("screen %+v", sc)
	}
	givePassword(t, j)
	save(t, j)
	ended(t, j)
	if w.fake.provisions[0].HostKey != "SHA256:pinned" {
		t.Fatalf("provisioned %+v", w.fake.provisions[0])
	}
}

// A listed row's host key is the one the password screen names when the
// job's target pins none: it is the key the dial requires.
func TestThePasswordScreenNamesTheListedRowsHostKey(t *testing.T) {
	row := listedBox
	row.HostKey = "SHA256:saved"
	w := newRunWorld(t, row)
	w.fake.status = native.Status{State: "online", ServerID: "sid-old"}
	j := w.start(t, KindRemove, box, Params{})
	waitFor(t, j, "the confirm", waiting(WaitConfirm))
	j.Act(flow.Input{Action: ActConfirm, Values: map[string]string{"confirmHost": box.Host}})
	waitFor(t, j, "the password wait", waiting(WaitPassword))
	if sc := j.Screen(); sc.Sub != "for root@203.0.113.9, which must present host key SHA256:saved" {
		t.Fatalf("screen %+v", sc)
	}
}

// writeKey writes an ed25519 private key, encrypted when passphrase is set,
// and answers its path.
func writeKey(t *testing.T, dir, passphrase string) string {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(k, "", []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(k, "")
	}
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "id_test")
	if err := os.WriteFile(p, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAnEncryptedKeyWaitsForItsPassphrase(t *testing.T) {
	w := newRunWorld(t)
	w.fake.installed = installed()
	writeKey(t, filepath.Join(w.home), phrase)
	j := w.start(t, KindInstall, flow.ConnectForm{Host: box.Host, User: "root", Auth: "key", KeyPath: "~/id_test"}, Params{Domain: "share.example.com"})
	waitFor(t, j, "the passphrase wait", waiting(WaitPassword))
	if _, ok := field(j.Screen(), "keyPassphrase"); !ok {
		t.Fatalf("screen %+v", j.Screen())
	}
	j.Act(flow.Input{Action: ActPassword, Values: map[string]string{"keyPassphrase": phrase}})
	save(t, j)
	ended(t, j)
	if f := w.fake.provisions[0]; f.KeyPassphrase != phrase || f.Password != "" || f.KeyPath != "~/id_test" {
		t.Fatalf("provisioned %+v", f)
	}
}

func TestAKeyWithoutAPassphraseOrTheAgentWaitsForNothing(t *testing.T) {
	w := newRunWorld(t)
	w.fake.installed = installed()
	key := writeKey(t, w.home, "")
	for _, tg := range []flow.ConnectForm{
		{Host: box.Host, Auth: "key", KeyPath: key},
		{Host: "203.0.113.10", Auth: "agent"},
	} {
		j := w.start(t, KindInstall, tg, Params{Domain: "share.example.com"})
		save(t, j)
		ended(t, j)
	}
	for _, f := range w.fake.provisions {
		if f.Password != "" || f.KeyPassphrase != "" {
			t.Fatalf("provisioned %+v", f)
		}
	}
}

// Bad params are refused before the person is asked to confirm anything.
func TestInstallRefusesBadParams(t *testing.T) {
	for name, p := range map[string]Params{
		"neither":  {},
		"both":     {Domain: "share.example.com", FreeName: "mybox"},
		"bad name": {FreeName: "not a name!"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newRunWorld(t)
			j := w.begin(t, KindInstall, flow.ConnectForm{Host: box.Host, Auth: "agent"}, p)
			s := ended(t, j)
			if s.Status != StatusFailed || s.Error == nil || s.Error.Code != "bad-params" {
				t.Fatalf("final %+v", s)
			}
			if len(w.fake.callList()) != 0 {
				t.Fatalf("calls %v", w.fake.callList())
			}
		})
	}
}

func freeInstalled() flow.Installed {
	in := installed()
	in.BaseURL = "https://203.0.113.9"
	return in
}

func TestAFreeNameInstallClaimsTheName(t *testing.T) {
	w := newRunWorld(t)
	w.fake.installed = freeInstalled()
	w.fake.claims = []flow.Claim{{Configured: true, FQDN: "mybox.hyperdrop.link"}}
	j := w.start(t, KindInstall, flow.ConnectForm{Host: box.Host, Auth: "agent"}, Params{FreeName: " MyBox "})
	s := waitFor(t, j, "the credentials wait", waiting(WaitCredentials))
	if f := w.fake.provisions[0]; f.Domain != "mybox.hyperdrop.link" || !f.FreeName {
		t.Fatalf("provisioned %+v", f)
	}
	if w.fake.claimNames[0] != "mybox" {
		t.Fatalf("claimed %v", w.fake.claimNames)
	}
	fn, _ := s.Result["freeName"].(map[string]any)
	if fn["fqdn"] != "mybox.hyperdrop.link" || fn["claimed"] != true || s.Result["server"] != "https://mybox.hyperdrop.link" {
		t.Fatalf("result %+v", s.Result)
	}
	if c := j.credentials(); c.Server != "https://mybox.hyperdrop.link" || w.fake.joins[0][0] != "https://mybox.hyperdrop.link" {
		t.Fatalf("revealed %+v, joined %v", c, w.fake.joins)
	}
	sameCalls(t, w.fake.callList(), "Provision", "ClaimName", "JoinCode", "SignOut")
	save(t, j)
	if s := ended(t, j); s.Status != StatusDone || s.Next != wantNextJoin {
		t.Fatalf("final %+v", s)
	}
}

func TestAFreeNameAwaitingApprovalIsClaimedOnceApproved(t *testing.T) {
	for _, how := range []string{"agent", "page"} {
		t.Run(how, func(t *testing.T) {
			w := newRunWorld(t)
			w.fake.installed = freeInstalled()
			w.fake.claims = []flow.Claim{{ApprovalURL: "https://gethyperdrop.com/approve/abc"}, {Configured: true, FQDN: "mybox.hyperdrop.link"}}
			j := w.start(t, KindInstall, flow.ConnectForm{Host: box.Host, Auth: "agent"}, Params{FreeName: "mybox"})
			waitFor(t, j, "the approval wait", waiting(WaitApproval))
			if f, _ := field(j.Screen(), "approval"); f.Help != "https://gethyperdrop.com/approve/abc" {
				t.Fatalf("screen %+v", j.Screen())
			}
			if how == "agent" {
				if err := j.Answer("approved"); err != nil {
					t.Fatal(err)
				}
			} else {
				j.Act(flow.Input{Action: ActApproved})
			}
			s := waitFor(t, j, "the credentials wait", waiting(WaitCredentials))
			if fn, _ := s.Result["freeName"].(map[string]any); fn["claimed"] != true {
				t.Fatalf("result %+v", s.Result)
			}
			save(t, j)
			ended(t, j)
		})
	}
}

// An account whose claim needs a fresh authenticator code types it on the
// page, for the first claim and again for the claim once the owner
// approved, which first reads the server's state without a code; the agent
// can only cancel the question.
func TestAClaimsAuthenticatorCodeComesFromThePage(t *testing.T) {
	w := newRunWorld(t)
	w.fake.installed = freeInstalled()
	w.fake.claimFn = func(code string) (flow.Claim, error) {
		switch code {
		case "":
			return flow.Claim{}, &flow.CodedError{Code: "totp-required", Message: "Enter a new code from the authenticator app."}
		case "111111":
			return flow.Claim{ApprovalURL: "https://gethyperdrop.com/approve/abc"}, nil
		}
		return flow.Claim{Configured: true, FQDN: "mybox.hyperdrop.link"}, nil
	}
	j := w.start(t, KindInstall, flow.ConnectForm{Host: box.Host, Auth: "agent"}, Params{FreeName: "mybox"})
	waitFor(t, j, "the claim's code", waiting(WaitQuestion))
	if s := j.Screen(); s.Title != "Confirm with a new code" || !strings.Contains(s.Sub, "Claiming the free name") {
		t.Fatalf("screen %+v", s)
	}
	refused(t, j.Answer("111111"), "answer-refused")
	j.Act(flow.Input{Action: ActAnswerCode, Values: map[string]string{"code": "111111"}})
	waitFor(t, j, "the approval wait", waiting(WaitApproval))
	j.Act(flow.Input{Action: ActApproved})
	waitFor(t, j, "the retry's code", waiting(WaitQuestion))
	j.Act(flow.Input{Action: ActAnswerCode, Values: map[string]string{"code": "222222"}})
	s := waitFor(t, j, "the credentials wait", waiting(WaitCredentials))
	if fn, _ := s.Result["freeName"].(map[string]any); fn["claimed"] != true {
		t.Fatalf("result %+v", s.Result)
	}
	w.fake.mu.Lock()
	codes := append([]string(nil), w.fake.claimCodes...)
	w.fake.mu.Unlock()
	if !slices.Equal(codes, []string{"", "111111", "", "222222"}) {
		t.Fatalf("claim codes %q", codes)
	}
	save(t, j)
	ended(t, j)
}

// A name the server's own updater confirmed once the owner approved is
// finished by the retry's read, with no code asked.
func TestAClaimTheServerConfirmedAsksNoCodeAfterApproval(t *testing.T) {
	w := newRunWorld(t)
	w.fake.installed = freeInstalled()
	var approved atomic.Bool
	w.fake.claimFn = func(code string) (flow.Claim, error) {
		switch {
		case approved.Load():
			return flow.Claim{Configured: true, FQDN: "mybox.hyperdrop.link"}, nil
		case code == "":
			return flow.Claim{}, &flow.CodedError{Code: "totp-required", Message: "Enter a new code from the authenticator app."}
		}
		return flow.Claim{ApprovalURL: "https://gethyperdrop.com/approve/abc"}, nil
	}
	j := w.start(t, KindInstall, flow.ConnectForm{Host: box.Host, Auth: "agent"}, Params{FreeName: "mybox"})
	waitFor(t, j, "the claim's code", waiting(WaitQuestion))
	j.Act(flow.Input{Action: ActAnswerCode, Values: map[string]string{"code": "111111"}})
	waitFor(t, j, "the approval wait", waiting(WaitApproval))
	approved.Store(true)
	j.Act(flow.Input{Action: ActApproved})
	s := waitFor(t, j, "the credentials wait", waiting(WaitCredentials))
	if fn, _ := s.Result["freeName"].(map[string]any); fn["claimed"] != true {
		t.Fatalf("result %+v", s.Result)
	}
	w.fake.mu.Lock()
	codes := append([]string(nil), w.fake.claimCodes...)
	w.fake.mu.Unlock()
	if !slices.Equal(codes, []string{"", "111111", ""}) {
		t.Fatalf("claim codes %q", codes)
	}
	save(t, j)
	ended(t, j)
}

// An approval nobody gives stops at the first link's expiry; the name is
// asked for once more then and is left unclaimed, which is no failure.
func TestAnApprovalNobodyGivesLeavesTheNameUnclaimed(t *testing.T) {
	w := newRunWorld(t)
	w.fake.installed = freeInstalled()
	expires := w.clock.Now().Add(10 * time.Minute)
	w.fake.claims = []flow.Claim{
		{ApprovalURL: "https://gethyperdrop.com/approve/1", ApprovalExpires: expires},
		{ApprovalURL: "https://gethyperdrop.com/approve/2", ApprovalExpires: expires.Add(time.Hour)},
	}
	j := w.start(t, KindInstall, flow.ConnectForm{Host: box.Host, Auth: "agent"}, Params{FreeName: "mybox"})
	waitFor(t, j, "the approval wait", waiting(WaitApproval))
	w.clock.Advance(10 * time.Minute)
	s := waitFor(t, j, "the credentials wait", waiting(WaitCredentials))
	fn, _ := s.Result["freeName"].(map[string]any)
	if fn["claimed"] != false || s.Result["server"] != "https://203.0.113.9" || s.Error != nil {
		t.Fatalf("state %+v", s)
	}
	if n := len(w.fake.claimNames); n != 2 {
		t.Fatalf("claims %d, want the first and one at the deadline", n)
	}
	save(t, j)
	s = ended(t, j)
	if s.Status != StatusDone || !strings.HasPrefix(s.Next, wantNextJoin) || !strings.Contains(s.Next, "mybox.hyperdrop.link is not claimed") {
		t.Fatalf("final %+v", s)
	}
}

// A name somebody else holds, or a claim that fails, still reveals the
// credentials of the installed server, and the job then fails with the
// claim's code.
func TestAClaimThatFailsStillRevealsTheCredentials(t *testing.T) {
	for name, tc := range map[string]struct {
		claims []flow.Claim
		err    error
		code   string
	}{
		"taken":      {claims: []flow.Claim{{Taken: true}}, code: "name-taken"},
		"coded":      {err: &flow.CodedError{Code: "name-permanent", Message: "permanent"}, code: "name-permanent"},
		"plain":      {err: errors.New("names service down"), code: "claim-failed"},
		"after wait": {claims: []flow.Claim{{ApprovalURL: "https://a/1"}, {Taken: true}}, code: "name-taken"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newRunWorld(t)
			w.fake.installed = freeInstalled()
			w.fake.claims, w.fake.claimErr = tc.claims, tc.err
			j := w.start(t, KindInstall, box, Params{FreeName: "mybox"})
			givePassword(t, j)
			if name == "after wait" {
				waitFor(t, j, "the approval wait", waiting(WaitApproval))
				j.Answer("approved")
			}
			s := waitFor(t, j, "the credentials wait", waiting(WaitCredentials))
			if c := j.credentials(); c.Password != adminPW || c.JoinCode != joinSecret {
				t.Fatalf("revealed %+v", c)
			}
			if s.Error == nil || s.Error.Code != tc.code {
				t.Fatalf("state %+v", s)
			}
			if labels := strings.Join(stepLabels(s), "|"); !strings.Contains(labels, "Claiming mybox.hyperdrop.link:failed") ||
				!strings.HasSuffix(labels, "Save your credentials:running") {
				t.Fatalf("steps %s", labels)
			}
			if fn, _ := s.Result["freeName"].(map[string]any); fn["claimed"] != false {
				t.Fatalf("result %+v", s.Result)
			}
			save(t, j)
			s = ended(t, j)
			if s.Status != StatusFailed || s.Error.Code != tc.code || s.Result["credentialsSaved"] != true {
				t.Fatalf("final %+v", s)
			}
			if w.fake.signOuts[0].Token != sessionTok {
				t.Fatal("the run did not sign out")
			}
		})
	}
}

// An install whose sign-in failed hands back the password, which is
// revealed, claims nothing and fails with signin-failed.
func TestASignInFailureStillRevealsTheCredentials(t *testing.T) {
	w := newRunWorld(t)
	w.fake.installed = flow.Installed{BaseURL: "https://203.0.113.9", APIBase: "https://203.0.113.9", Username: "admin", Password: adminPW}
	w.fake.provisionErr = &flow.CodedError{Code: "signin-failed", Message: "the server is installed, but Server Management could not sign in to it"}
	j := w.start(t, KindInstall, box, Params{FreeName: "mybox"})
	givePassword(t, j)
	s := waitFor(t, j, "the credentials wait", waiting(WaitCredentials))
	if c := j.credentials(); c.Password != adminPW || c.JoinCode != joinSecret || c.AdminUser != "admin" {
		t.Fatalf("revealed %+v", c)
	}
	if s.Error == nil || s.Error.Code != "signin-failed" {
		t.Fatalf("state %+v", s)
	}
	for _, c := range w.fake.callList() {
		if c == "ClaimName" {
			t.Fatal("claimed a name without a sign-in")
		}
	}
	save(t, j)
	if s := ended(t, j); s.Status != StatusFailed || s.Error.Code != "signin-failed" || s.Result["credentialsSaved"] != true {
		t.Fatalf("final %+v", s)
	}
}

// Each refusal Provision answers before anything is installed ends the job
// failed with native's code, revealing nothing.
func TestInstallFailuresKeepNativesCodes(t *testing.T) {
	for _, code := range []string{"server-management-outdated", "server-newer", "no-public-address", "ssh-auth",
		"host-key-mismatch", "host-key-changed", "admin-exists", "admin-password-mismatch"} {
		t.Run(code, func(t *testing.T) {
			w := newRunWorld(t)
			w.fake.provisionErr = &flow.CodedError{Code: code, Message: "refused: " + code}
			j := w.start(t, KindInstall, box, Params{Domain: "share.example.com"})
			givePassword(t, j)
			s := ended(t, j)
			if s.Status != StatusFailed || s.Error == nil || s.Error.Code != code || s.Error.Message != "refused: "+code {
				t.Fatalf("final %+v", s)
			}
			sameCalls(t, w.fake.callList(), "Provision")
		})
	}
}

func TestTheAdminExistsQuestionIsAnsweredIntoTheInstall(t *testing.T) {
	for _, answer := range []string{"reset", "reset-keep-domain"} {
		t.Run(answer, func(t *testing.T) {
			w := newRunWorld(t)
			got := make(chan flow.Answer, 1)
			w.fake.provision = func(_ context.Context, _ flow.InstallForm, _ func(flow.Event), ask func(flow.Question) flow.Answer) (flow.Installed, error) {
				got <- ask(flow.Question{Kind: "admin-exists", Admins: []string{"alice"}, CurrentDomain: "old.example.com", DomainChanging: true})
				return installed(), nil
			}
			j := w.start(t, KindInstall, flow.ConnectForm{Host: box.Host, Auth: "agent"}, Params{Domain: "share.example.com"})
			s := waitFor(t, j, "the question", waiting(WaitQuestion))
			if s.Question == nil || s.Question.Kind != "admin-exists" || s.Question.Admins[0] != "alice" {
				t.Fatalf("state %+v", s)
			}
			refused(t, j.Answer(answer), "answer-refused")
			j.Act(flow.Input{Action: map[string]string{"reset": ActAnswerReset, "reset-keep-domain": ActAnswerResetKeepDomain}[answer]})
			if a := <-got; string(a) != answer {
				t.Fatalf("answered %q", a)
			}
			save(t, j)
			ended(t, j)
		})
	}
}

// Keeping the box as it is at the admin-exists question ends the job
// cancelled, whether the agent or the page answered.
func TestKeepingAnExistingAdminEndsTheInstallCancelled(t *testing.T) {
	for _, how := range []string{"agent", "page"} {
		t.Run(how, func(t *testing.T) {
			w := newRunWorld(t)
			w.fake.provision = func(_ context.Context, _ flow.InstallForm, _ func(flow.Event), ask func(flow.Question) flow.Answer) (flow.Installed, error) {
				if a := ask(flow.Question{Kind: "admin-exists", Admins: []string{"alice"}}); a != "cancel" {
					t.Errorf("answered %q", a)
				}
				return flow.Installed{}, &flow.CodedError{Code: "admin-exists", Message: "the box keeps its admin"}
			}
			j := w.start(t, KindInstall, flow.ConnectForm{Host: box.Host, Auth: "agent"}, Params{Domain: "share.example.com"})
			waitFor(t, j, "the question", waiting(WaitQuestion))
			if how == "agent" {
				j.Answer("cancel")
			} else {
				j.Act(flow.Input{Action: ActAnswerCancel})
			}
			if s := ended(t, j); s.Status != StatusCancelled || s.Error != nil {
				t.Fatalf("final %+v", s)
			}
		})
	}
}

// The authenticator code is the page's alone and reaches the install; the
// agent's Answer is refused.
func TestTheTOTPCodeComesFromThePage(t *testing.T) {
	w := newRunWorld(t)
	got := make(chan flow.Answer, 1)
	w.fake.provision = func(_ context.Context, _ flow.InstallForm, _ func(flow.Event), ask func(flow.Question) flow.Answer) (flow.Installed, error) {
		got <- ask(flow.Question{Kind: "totp", Account: "admin"})
		return installed(), nil
	}
	j := w.start(t, KindInstall, flow.ConnectForm{Host: box.Host, Auth: "agent"}, Params{Domain: "share.example.com"})
	s := waitFor(t, j, "the question", waiting(WaitQuestion))
	if s.Question != nil {
		t.Fatalf("a totp question on State: %+v", s)
	}
	refused(t, j.Answer(totpCode), "answer-refused")
	j.Act(flow.Input{Action: ActAnswerCode, Values: map[string]string{"code": totpCode}})
	if a := <-got; string(a) != "code:"+totpCode {
		t.Fatalf("answered %q", a)
	}
	save(t, j)
	ended(t, j)
}

// A cancel during the claim's approval wait still reveals the credentials
// of the server already installed, and signs out on a context that survives
// the cancel.
func TestACancelAfterTheInstallStillRevealsTheCredentials(t *testing.T) {
	w := newRunWorld(t)
	w.fake.installed = freeInstalled()
	w.fake.claims = []flow.Claim{{ApprovalURL: "https://a/1"}}
	j := w.start(t, KindInstall, box, Params{FreeName: "mybox"})
	givePassword(t, j)
	waitFor(t, j, "the approval wait", waiting(WaitApproval))
	j.Cancel()
	s := waitFor(t, j, "the credentials wait", waiting(WaitCredentials))
	if c := j.credentials(); c.Password != adminPW || c.JoinCode != joinSecret {
		t.Fatalf("revealed %+v", c)
	}
	if s.Error == nil || s.Error.Code != "interrupted" {
		t.Fatalf("state %+v", s)
	}
	if len(w.fake.signOutCtxErrs) != 1 || w.fake.signOutCtxErrs[0] != nil {
		t.Fatalf("sign-out contexts %v", w.fake.signOutCtxErrs)
	}
	save(t, j)
	if s := ended(t, j); s.Status != StatusCancelled || s.Result["credentialsSaved"] != true {
		t.Fatalf("final %+v", s)
	}
}

func TestACancelDuringTheRevealEndsTheJob(t *testing.T) {
	w := newRunWorld(t)
	w.fake.installed = installed()
	j := w.start(t, KindInstall, box, Params{Domain: "share.example.com"})
	givePassword(t, j)
	waitFor(t, j, "the credentials wait", waiting(WaitCredentials))
	j.Act(flow.Input{Action: ActCancel})
	if s := ended(t, j); s.Status != StatusCancelled {
		t.Fatalf("final %+v", s)
	}
	if c := j.credentials(); c != (Credentials{}) {
		t.Fatalf("credentials kept: %+v", c)
	}
}

// Credentials nobody saves stay revealed however long it takes: the job
// keeps waiting, with the admin password on the page, until the person
// saves them or cancels.
func TestCredentialsNobodySavesStayRevealed(t *testing.T) {
	w := newRunWorld(t)
	w.fake.installed = installed()
	j := w.start(t, KindInstall, box, Params{Domain: "share.example.com"})
	givePassword(t, j)
	waitFor(t, j, "the credentials wait", waiting(WaitCredentials))
	w.clock.Advance(24 * time.Hour)
	time.Sleep(20 * time.Millisecond)
	if s := j.State(); s.Status != StatusWaiting || s.Waiting != WaitCredentials {
		t.Fatalf("state %+v", s)
	}
	if c := j.credentials(); c.Password != adminPW {
		t.Fatalf("credentials %+v", c)
	}
	save(t, j)
	if s := ended(t, j); s.Status != StatusDone || s.Result["credentialsSaved"] != true {
		t.Fatalf("final %+v", s)
	}
}

// Credentials saved end the job on a plain Finished.
func TestSavedCredentialsEndOnFinished(t *testing.T) {
	w := newRunWorld(t)
	w.fake.installed = installed()
	j := w.start(t, KindInstall, box, Params{Domain: "share.example.com"})
	givePassword(t, j)
	waitFor(t, j, "the credentials wait", waiting(WaitCredentials))
	save(t, j)
	ended(t, j)
	if sc := j.Screen(); sc.Title != "Finished" || sc.NoticeTone != flow.ToneSuccess || sc.Notice != "You can close this window." {
		t.Fatalf("final screen %q %q %q", sc.Title, sc.NoticeTone, sc.Notice)
	}
}

// A join code that cannot be made still reveals the password; Next says to
// sign in with it.
func TestAJoinCodeFailureStillRevealsThePassword(t *testing.T) {
	w := newRunWorld(t)
	w.fake.installed = installed()
	w.fake.joinErr = errors.New("encode failed")
	j := w.start(t, KindInstall, box, Params{Domain: "share.example.com"})
	givePassword(t, j)
	waitFor(t, j, "the credentials wait", waiting(WaitCredentials))
	if c := j.credentials(); c.Password != adminPW || c.JoinCode != "" {
		t.Fatalf("revealed %+v", c)
	}
	save(t, j)
	s := ended(t, j)
	if s.Status != StatusDone || !strings.Contains(s.Next, "admin password shown in the Server Management window") {
		t.Fatalf("final %+v", s)
	}
}

// ---- reset-2fa ----

func TestResetWaitsForThePasswordThenResets(t *testing.T) {
	for _, off := range []bool{false, true} {
		w := newRunWorld(t)
		w.fake.reset = flow.ResetResult{Account: "carol", AlreadyOff: off}
		j := w.start(t, KindResetTwoFactor, box, Params{Account: "carol"})
		confirmReset(t, j)
		givePassword(t, j)
		s := ended(t, j)
		if s.Status != StatusDone || s.Result["account"] != "carol" || s.Result["alreadyOff"] != off || s.Next == "" {
			t.Fatalf("final %+v", s)
		}
		if f := w.fake.resets[0]; f.Password != sshPW || w.fake.resetAccounts[0] != "carol" {
			t.Fatalf("reset %+v for %v", f, w.fake.resetAccounts)
		}
		if got := strings.Join(stepLabels(s), "|"); got != "Connecting over SSH:done|Removing the second factor:done" {
			t.Fatalf("steps %v", got)
		}
	}
}

// A reset waits for the person to confirm it on the page, naming the
// account and the host, before it asks for any SSH secret or dials, with
// any login; the agent's answers never confirm it.
func TestResetWaitsForTheConfirmationBeforeAnythingElse(t *testing.T) {
	for _, auth := range []string{"agent", "password"} {
		t.Run(auth, func(t *testing.T) {
			w := newRunWorld(t)
			tg := box
			tg.Auth = auth
			j := w.start(t, KindResetTwoFactor, tg, Params{Account: "carol"})
			s := waitFor(t, j, "the confirm", waiting(WaitConfirm))
			if s.Next == "" || !strings.Contains(s.Next, "Server Management window") {
				t.Fatalf("next %q", s.Next)
			}
			sc := j.Screen()
			if sc.Screen != "job-confirm" || !strings.Contains(sc.Title+sc.Sub, "carol") || !strings.Contains(sc.Title+sc.Sub, box.Host) {
				t.Fatalf("screen %+v", sc)
			}
			for _, a := range []string{"approved", "reset", "confirm", "carol", box.Host} {
				refused(t, j.Answer(a), "answer-refused")
			}
			sameCalls(t, w.fake.callList())
			j.Act(flow.Input{Action: ActConfirm})
			if auth == "password" {
				givePassword(t, j)
			}
			if s := ended(t, j); s.Status != StatusDone {
				t.Fatalf("final %+v", s)
			}
			sameCalls(t, w.fake.callList(), "ResetSecondFactor")
		})
	}
}

// confirmReset presses the confirmation a reset waits for.
func confirmReset(t *testing.T, j *Job) {
	t.Helper()
	waitFor(t, j, "the reset's confirm", waiting(WaitConfirm))
	j.Act(flow.Input{Action: ActConfirm})
}

func TestResetFailuresKeepTheirCodes(t *testing.T) {
	for _, code := range []string{"ssh-auth", "host-key-mismatch", "host-key-changed"} {
		w := newRunWorld(t)
		w.fake.resetErr = &flow.CodedError{Code: code, Message: code}
		j := w.start(t, KindResetTwoFactor, box, Params{Account: "carol"})
		confirmReset(t, j)
		givePassword(t, j)
		s := ended(t, j)
		if s.Status != StatusFailed || s.Error.Code != code {
			t.Fatalf("final %+v", s)
		}
		if got := strings.Join(stepLabels(s), "|"); !strings.HasSuffix(got, ":failed") {
			t.Fatalf("steps %v", got)
		}
	}
}

func TestResetNeedsAnAccount(t *testing.T) {
	w := newRunWorld(t)
	j := w.start(t, KindResetTwoFactor, box, Params{})
	if s := ended(t, j); s.Status != StatusFailed || s.Error.Code != "bad-params" {
		t.Fatalf("final %+v", s)
	}
	if len(w.fake.callList()) != 0 {
		t.Fatalf("calls %v", w.fake.callList())
	}
}

var listedBox = servers.Row{Host: "203.0.113.9", Port: 22, User: "root", Auth: "password", ServerID: "sid-old", State: "installed"}

// A listed box whose identity changed is refused before the job asks the
// person anything or dials, in the words of the front end's Confirm, or
// with no command named when there is none.
func TestResetAndRemoveRefuseAChangedServerBeforeAskingAnything(t *testing.T) {
	for _, kind := range []Kind{KindResetTwoFactor, KindRemove} {
		for _, c := range []struct {
			name    string
			confirm func(string) string
			want    string
		}{
			{"front-end", func(h string) string { return "run the front end's confirm on " + h }, "run the front end's confirm on " + listedBox.Host},
			{"default", nil, "if the box was reinstalled on purpose, confirm its new identity"},
		} {
			t.Run(string(kind)+"/"+c.name, func(t *testing.T) {
				w := newRunWorld(t, listedBox)
				w.m.SetRunners(Runners(Deps{Actions: w.fake, Servers: w.list, Home: w.home, Confirm: c.confirm}))
				w.fake.status = native.Status{State: "changed", ServerID: "sid-new"}
				tg := box
				tg.Port = 0
				j := w.start(t, kind, tg, Params{Account: "carol"})
				var waited bool
				deadline := time.After(2 * time.Second)
			poll:
				for {
					select {
					case <-j.Done():
						break poll
					case <-deadline:
						t.Fatalf("the job did not end; state %+v", j.State())
					default:
						if j.State().Status == StatusWaiting {
							waited = true
						}
					}
				}
				s := j.State()
				if waited || s.Status != StatusFailed || s.Error == nil || s.Error.Code != "server-changed" ||
					!strings.Contains(s.Error.Message, c.want) || strings.Contains(s.Error.Message, "confirm_server_identity") {
					t.Fatalf("final %+v (waited %v)", s, waited)
				}
				sameCalls(t, w.fake.callList(), "Identity")
				if w.fake.probed[0].ServerID != "sid-old" {
					t.Fatalf("probed %+v", w.fake.probed)
				}
			})
		}
	}
}

// A server list that cannot be read refuses a reset and a removal before
// the job asks the person anything or dials: whether the box still answers
// as the server it lists is unknown.
func TestResetAndRemoveRefuseWhenTheServerListCannotBeRead(t *testing.T) {
	for _, kind := range []Kind{KindResetTwoFactor, KindRemove} {
		t.Run(string(kind), func(t *testing.T) {
			w := newRunWorld(t)
			if err := os.WriteFile(w.list.Path, []byte("not json"), 0o600); err != nil {
				t.Fatal(err)
			}
			j := w.start(t, kind, box, Params{Account: "carol"})
			s := ended(t, j)
			if s.Status != StatusFailed || s.Error == nil || s.Error.Code != "server-changed-unknown" {
				t.Fatalf("final %+v", s)
			}
			sameCalls(t, w.fake.callList())
		})
	}
}

func TestResetAndRemoveProceedOnAnUnchangedOrUnlistedServer(t *testing.T) {
	w := newRunWorld(t, listedBox)
	w.fake.status = native.Status{State: "online", ServerID: "sid-old"}
	j := w.start(t, KindResetTwoFactor, box, Params{Account: "carol"})
	confirmReset(t, j)
	givePassword(t, j)
	if s := ended(t, j); s.Status != StatusDone {
		t.Fatalf("final %+v", s)
	}
	sameCalls(t, w.fake.callList(), "Identity", "ResetSecondFactor")

	w = newRunWorld(t, listedBox)
	w.fake.status = native.Status{State: "changed"}
	j = w.start(t, KindResetTwoFactor, flow.ConnectForm{Host: "198.51.100.4", Auth: "agent"}, Params{Account: "carol"})
	confirmReset(t, j)
	if s := ended(t, j); s.Status != StatusDone {
		t.Fatalf("final %+v", s)
	}
	sameCalls(t, w.fake.callList(), "ResetSecondFactor")
}

// ---- remove ----

func TestRemoveConfirmsThenAsksForThePasswordThenRemoves(t *testing.T) {
	for _, purge := range []bool{false, true} {
		w := newRunWorld(t)
		j := w.start(t, KindRemove, box, Params{Purge: purge})
		waitFor(t, j, "the confirm wait", waiting(WaitConfirm))
		refused(t, j.Answer("approved"), "answer-refused")
		j.Act(flow.Input{Action: ActConfirm, Values: map[string]string{"confirmHost": box.Host}})
		givePassword(t, j)
		s := ended(t, j)
		if s.Status != StatusDone || s.Result["removed"] != true || s.Result["purged"] != purge || s.Next == "" {
			t.Fatalf("final %+v", s)
		}
		if f := w.fake.uninstalls[0]; f.Password != sshPW || w.fake.purges[0] != purge {
			t.Fatalf("uninstalled %+v purge %v", f, w.fake.purges)
		}
		if got := strings.Join(stepLabels(s), "|"); got != "Connecting over SSH:done|Removing HyperDrop:done" {
			t.Fatalf("steps %v", got)
		}
	}
}

func TestRemoveFailuresKeepTheirCodes(t *testing.T) {
	w := newRunWorld(t)
	w.fake.uninstallErr = &flow.CodedError{Code: "ssh-auth", Message: "refused"}
	j := w.start(t, KindRemove, flow.ConnectForm{Host: box.Host, Auth: "agent"}, Params{})
	waitFor(t, j, "the confirm wait", waiting(WaitConfirm))
	j.Act(flow.Input{Action: ActConfirm, Values: map[string]string{"confirmHost": box.Host}})
	if s := ended(t, j); s.Status != StatusFailed || s.Error.Code != "ssh-auth" {
		t.Fatalf("final %+v", s)
	}
}

func TestACancelledConfirmRemovesNothing(t *testing.T) {
	w := newRunWorld(t)
	j := w.start(t, KindRemove, box, Params{})
	waitFor(t, j, "the confirm wait", waiting(WaitConfirm))
	j.Answer("cancel")
	if s := ended(t, j); s.Status != StatusCancelled {
		t.Fatalf("final %+v", s)
	}
	if len(w.fake.callList()) != 0 {
		t.Fatalf("calls %v", w.fake.callList())
	}
}

// Cancelling the authenticator code on the page after an install that
// reset the admin still reveals the credentials (native answers
// signin-failed with the password); the job ends cancelled, carrying
// signin-failed.
func TestCancellingTheTOTPCodeRevealsTheCredentialsAndEndsCancelled(t *testing.T) {
	w := newRunWorld(t)
	w.fake.provision = func(_ context.Context, _ flow.InstallForm, _ func(flow.Event), ask func(flow.Question) flow.Answer) (flow.Installed, error) {
		if a := ask(flow.Question{Kind: "totp", Account: "admin"}); a != "cancel" {
			t.Errorf("answered %q", a)
		}
		return flow.Installed{BaseURL: "https://share.example.com", APIBase: "https://203.0.113.9", Username: "admin", Password: adminPW},
			&flow.CodedError{Code: "signin-failed", Message: "the server is installed, but Server Management could not sign in to it"}
	}
	j := w.start(t, KindInstall, flow.ConnectForm{Host: box.Host, Auth: "agent"}, Params{Domain: "share.example.com"})
	waitFor(t, j, "the question", waiting(WaitQuestion))
	j.Act(flow.Input{Action: ActAnswerCancel})
	waitFor(t, j, "the credentials wait", waiting(WaitCredentials))
	if c := j.credentials(); c.Password != adminPW || c.JoinCode != joinSecret {
		t.Fatalf("revealed %+v", c)
	}
	save(t, j)
	s := ended(t, j)
	if s.Status != StatusCancelled || s.Error == nil || s.Error.Code != "signin-failed" || s.Result["credentialsSaved"] != true {
		t.Fatalf("final %+v", s)
	}
}

// The agent's cancel during an install's reveal is refused and the
// password stays on the page; the Manager shutting down still ends it.
func TestTheAgentCannotDropAnInstallsCredentials(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fake := &fakeRunner{installed: installed()}
	m := NewManager(ctx, t.TempDir(), newFakeClock())
	m.SetRunners(Runners(Deps{Actions: fake, Servers: servers.Store{Path: filepath.Join(t.TempDir(), "servers.json")}}))
	j, err := m.Start(KindInstall, flow.ConnectForm{Host: box.Host, Auth: "agent"}, Params{Domain: "share.example.com"}, "")
	if err != nil {
		t.Fatal(err)
	}
	watchSecrets(t, j)
	confirmInstall(t, j)
	waitFor(t, j, "the credentials wait", waiting(WaitCredentials))
	refused(t, j.Answer("cancel"), "answer-refused")
	time.Sleep(20 * time.Millisecond)
	if s := j.State(); s.Waiting != WaitCredentials {
		t.Fatalf("state %+v", s)
	}
	if c := j.credentials(); c.Password != adminPW {
		t.Fatalf("revealed %+v", c)
	}
	cancel()
	if s := ended(t, j); s.Status != StatusCancelled {
		t.Fatalf("final %+v", s)
	}
	if c := j.credentials(); c != (Credentials{}) {
		t.Fatalf("credentials kept: %+v", c)
	}
}

// ---- secrets in public state ----

// hidden fails the test unless the job's State, as a tool result carries
// it, names none of the secrets and shows "[hidden]" in their place.
func hidden(t *testing.T, j *Job, secrets ...string) State {
	t.Helper()
	s := j.State()
	b, _ := json.Marshal(s)
	for _, sec := range secrets {
		if strings.Contains(string(b), sec) {
			t.Fatalf("the state carries %q: %s", sec, b)
		}
	}
	if !strings.Contains(string(b), "[hidden]") {
		t.Fatalf("nothing was hidden: %s", b)
	}
	return s
}

// Every secret an install holds (the SSH password typed on the page, the
// admin password the run seeds and notes, the TOTP code, the session
// token and the join code) is replaced by [hidden] wherever the server's
// own output, a step, an error or a result would carry it.
func TestAnInstallHidesEverySecretItHoldsFromItsPublicState(t *testing.T) {
	w := newRunWorld(t)
	w.fake.provision = func(ctx context.Context, f flow.InstallForm, onEvent func(flow.Event), ask func(flow.Question) flow.Answer) (flow.Installed, error) {
		onEvent(flow.Event{Kind: "output", Line: "remote echoes the ssh password " + f.Password})
		flow.NoteSecret(ctx, adminPW)
		onEvent(flow.Event{Kind: "output", Line: "remote echoes the admin password " + adminPW})
		onEvent(flow.Event{Kind: "phase", Label: "install " + adminPW})
		a := ask(flow.Question{Kind: "totp", Account: "admin"})
		code := strings.TrimPrefix(string(a), "code:")
		onEvent(flow.Event{Kind: "output", Line: "remote echoes the code " + code})
		flow.NoteSecret(ctx, sessionTok)
		onEvent(flow.Event{Kind: "output", Line: "remote echoes the token " + sessionTok})
		return installed(), nil
	}
	w.fake.signOutErr = errors.New("sign-out refused for " + sessionTok + " after " + joinSecret)
	j := w.start(t, KindInstall, box, Params{Domain: "share.example.com"})
	givePassword(t, j)
	waitFor(t, j, "the totp wait", waiting(WaitQuestion))
	j.Act(flow.Input{Action: ActAnswerCode, Values: map[string]string{"code": totpCode}})
	waitFor(t, j, "the credentials wait", waiting(WaitCredentials))
	s := hidden(t, j, runnerSecrets...)
	if got := strings.Join(s.Log, "\n"); !strings.Contains(got, "remote echoes the ssh password [hidden]") ||
		!strings.Contains(got, "remote echoes the admin password [hidden]") || !strings.Contains(got, "remote echoes the code [hidden]") ||
		!strings.Contains(got, "remote echoes the token [hidden]") || !strings.Contains(got, "sign-out refused for [hidden] after [hidden]") {
		t.Fatalf("log %q", got)
	}
	save(t, j)
	ended(t, j)
	hidden(t, j, runnerSecrets...)
}

// A failed install's error keeps its code and hides every secret its
// message carried, the admin password the run noted included; so does a
// failed reset's, with the key's passphrase in the remote's output.
func TestAFailedJobsErrorHidesTheSecretsItCarries(t *testing.T) {
	w := newRunWorld(t)
	w.fake.provision = func(ctx context.Context, f flow.InstallForm, onEvent func(flow.Event), ask func(flow.Question) flow.Answer) (flow.Installed, error) {
		flow.NoteSecret(ctx, adminPW)
		return flow.Installed{}, &flow.CodedError{Code: "provision-failed",
			Message: "ssh: disconnect: the peer says " + f.Password + " and " + adminPW}
	}
	j := w.start(t, KindInstall, box, Params{Domain: "share.example.com"})
	givePassword(t, j)
	s := ended(t, j)
	if s.Error == nil || s.Error.Code != "provision-failed" || s.Error.Message != "ssh: disconnect: the peer says [hidden] and [hidden]" {
		t.Fatalf("error %+v", s.Error)
	}
	hidden(t, j, runnerSecrets...)

	w = newRunWorld(t)
	key := writeKey(t, w.home, phrase)
	w.fake.resetEcho = func(f flow.ConnectForm) []string { return []string{"remote echoes " + f.KeyPassphrase} }
	w.fake.resetErr = errors.New("ssh: handshake failed: " + phrase)
	j = w.start(t, KindResetTwoFactor, flow.ConnectForm{Host: box.Host, Port: 22, User: "root", Auth: "key", KeyPath: key}, Params{Account: "carol"})
	confirmReset(t, j)
	waitFor(t, j, "the passphrase wait", waiting(WaitPassword))
	j.Act(flow.Input{Action: ActPassword, Values: map[string]string{"keyPassphrase": phrase}})
	s = ended(t, j)
	if s.Error == nil || s.Error.Code != "failed" || s.Error.Message != "ssh: handshake failed: [hidden]" {
		t.Fatalf("error %+v", s.Error)
	}
	hidden(t, j, runnerSecrets...)
}

// A password the target already carries (a command line's stdin) is
// hidden like one typed on the page.
func TestATargetsOwnPasswordIsHidden(t *testing.T) {
	w := newRunWorld(t)
	w.fake.resetErr = errors.New("remote says " + sshPW)
	tg := box
	tg.Password = sshPW
	j := w.start(t, KindResetTwoFactor, tg, Params{Account: "carol"})
	confirmReset(t, j)
	s := ended(t, j)
	if s.Error == nil || s.Error.Message != "remote says [hidden]" {
		t.Fatalf("error %+v", s.Error)
	}
}

// ---- confirm-identity ----

// rebuilt is a Check for a box whose host key changed: refused with the
// key it presents until a check adopts exactly that key.
func rebuilt(form flow.ConnectForm) (flow.CheckResult, error) {
	if form.AdoptHostKey && form.HostKey == "SHA256:new-key" {
		return flow.CheckResult{Uname: "Linux 6.1.0", Sudo: "root"}, nil
	}
	return flow.CheckResult{}, &flow.HostKeyChanged{Host: form.Host + ":22", Recorded: "SHA256:old-key", Presented: "SHA256:new-key"}
}

// A confirm-identity job whose box presents a new host key waits for the
// person to trust it in the window, which shows the key the box presented;
// the agent's answers never trust it and State never names it. Once
// trusted, the job checks again adopting exactly that key and records the
// identity the server reports.
func TestConfirmIdentityWaitsForThePersonToTrustANewHostKey(t *testing.T) {
	w := newRunWorld(t, listedBox)
	w.fake.checkFn = rebuilt
	w.fake.status = native.Status{State: "changed", ServerID: "sid-new", Version: "4.2.0"}
	j := w.start(t, KindConfirmIdentity, flow.ConnectForm{Host: box.Host, Port: 22, User: "root", Auth: "agent"}, Params{})
	s := waitFor(t, j, "the host key wait", waiting(WaitHostKey))
	if b, _ := json.Marshal(s); strings.Contains(string(b), "SHA256:") || !strings.Contains(s.Next, "Server Management window") {
		t.Fatalf("state %s", b)
	}
	sc := j.Screen()
	page, _ := json.Marshal(sc)
	if sc.Screen != "job-host-key" || !strings.Contains(string(page), "SHA256:new-key") || !strings.Contains(string(page), "SHA256:old-key") {
		t.Fatalf("screen %s", page)
	}
	for _, a := range []string{"approved", "trust", "yes", "SHA256:new-key", "reset"} {
		refused(t, j.Answer(a), "answer-refused")
	}
	if len(w.fake.checks) != 1 {
		t.Fatalf("checks %+v", w.fake.checks)
	}
	j.Act(flow.Input{Action: ActTrustHostKey})
	s = ended(t, j)
	if s.Status != StatusDone || s.Result["serverID"] != "sid-new" || s.Result["hostKeyReplaced"] != true {
		t.Fatalf("final %+v", s)
	}
	if c := w.fake.checks[1]; !c.AdoptHostKey || c.HostKey != "SHA256:new-key" {
		t.Fatalf("second check %+v", c)
	}
	rows, _ := w.list.Load()
	if rows[0].ServerID != "sid-new" {
		t.Fatalf("rows %+v", rows)
	}
}

// With the host key unchanged, a confirm-identity job waits for nobody:
// it checks and records the identity the server reports.
func TestConfirmIdentityWithAnUnchangedKeyRecordsTheIdentity(t *testing.T) {
	w := newRunWorld(t, listedBox)
	w.fake.status = native.Status{State: "changed", ServerID: "sid-new", Version: "4.2.0"}
	j := w.start(t, KindConfirmIdentity, flow.ConnectForm{Host: box.Host, Port: 22, User: "root", Auth: "agent"}, Params{})
	s := ended(t, j)
	if s.Status != StatusDone || s.Result["serverID"] != "sid-new" || s.Result["hostKeyReplaced"] == true {
		t.Fatalf("final %+v", s)
	}
}

// Cancelling at the host key wait trusts nothing and checks no more.
func TestConfirmIdentityCancelledTrustsNothing(t *testing.T) {
	w := newRunWorld(t, listedBox)
	w.fake.checkFn = rebuilt
	j := w.start(t, KindConfirmIdentity, flow.ConnectForm{Host: box.Host, Port: 22, User: "root", Auth: "agent"}, Params{})
	waitFor(t, j, "the host key wait", waiting(WaitHostKey))
	if err := j.Answer("cancel"); err != nil {
		t.Fatal(err)
	}
	if s := ended(t, j); s.Status != StatusCancelled {
		t.Fatalf("final %+v", s)
	}
	if len(w.fake.checks) != 1 {
		t.Fatalf("checks %+v", w.fake.checks)
	}
}
