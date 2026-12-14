package flow

import (
	"context"
	"sync"

	"hyperdrop/servermanagement/servers"
)

// fake scripts every Actions answer and records every call, in order.
type fake struct {
	mu        sync.Mutex
	calls     []string
	keys      []string
	check     CheckResult
	checkErr  error
	events    []Event
	questions []Question
	install   Installed
	instErr   error
	avail     map[string]bool
	claims    []Claim // consumed in order; the last one repeats
	claimErr  error
	// claimFn, when set, answers every claim from the code it carries.
	claimFn    func(code string) (Claim, error)
	joinCode   string
	joinLink   string
	joinErr    error
	signOutErr error
	// signOutErrs, when set, answer SignOut in order before signOutErr.
	signOutErrs []error
	reset       ResetResult
	resetErr    error
	resetSteps  []Event
	resets      []ResetCall
	// accountList, listErr and listSteps script ListAccounts; listed
	// records every form it was asked to read. rescueRes, rescueErr and
	// rescueSteps script RescueAccount; rescues records every call.
	accountList AccountList
	listErr     error
	listSteps   []Event
	listedForms []ConnectForm
	rescueRes   RescueResult
	rescueErr   error
	rescueSteps []Event
	rescues     []RescueCall
	// uninstallSteps and uninstallErr script Uninstall; purged records the
	// purge it was asked for.
	uninstallSteps []Event
	uninstallErr   error
	purged         bool
	answers        []Answer // what ask returned, recorded
	forms          []InstallForm
	// publicIP and publicIPErr answer PublicIP; signedIn and signInErr
	// answer SignIn; signedOut records every SignOut.
	publicIP    string
	publicIPErr error
	signedIn    Installed
	signInErr   error
	signedOut   []Installed
	// checkStarted, when set, is told each time Check begins; checkRelease,
	// when set, holds Check until it closes.
	checkStarted chan struct{}
	checkRelease chan struct{}
	// seen, when set, is asked for the screen on show each time a blocking
	// call begins; seenAt records its answers by call.
	seen   func() Screen
	seenAt map[string]Screen
	// addRow and addErr answer AddExisting; added records every form it
	// was asked to add.
	addRow servers.Row
	addErr error
	added  []ConnectForm
	// checkFn, when set, answers Check and AddExisting's error in place of
	// checkErr and addErr; checked records every form Check was handed.
	checkFn func(ConnectForm) error
	checked []ConnectForm
	// adminExpect records the identity each AdminSignIn is held to.
	adminExpect []string
	// adminIn and adminErr answer AdminSignIn, adminCodes records each code
	// it was handed; auto is the switch AutoUpdateAsAdmin and
	// AutoUpdateOverSSH read and turn, autoErr their error, autoSteps the
	// steps the SSH one reports, autoSets every value either was asked to
	// set, and autoForms the forms the SSH one was handed.
	adminIn    Installed
	adminErr   error
	adminCodes []string
	autoCodes  []string
	auto       AutoUpdateState
	autoErr    error
	autoSteps  []Event
	autoSets   []bool
	autoForms  []ConnectForm
}

func (f *fake) look(call string) {
	if f.seen == nil {
		return
	}
	s := f.seen()
	f.mu.Lock()
	if f.seenAt == nil {
		f.seenAt = map[string]Screen{}
	}
	f.seenAt[call] = s
	f.mu.Unlock()
}

func (f *fake) note(s string)                    { f.mu.Lock(); f.calls = append(f.calls, s); f.mu.Unlock() }
func (f *fake) SSHKeys(context.Context) []string { f.note("keys"); return f.keys }
func (f *fake) Check(_ context.Context, c ConnectForm) (CheckResult, error) {
	f.note("check " + c.Host)
	f.look("check")
	if f.checkStarted != nil {
		f.checkStarted <- struct{}{}
	}
	if f.checkRelease != nil {
		<-f.checkRelease
	}
	f.mu.Lock()
	f.checked = append(f.checked, c)
	fn := f.checkFn
	f.mu.Unlock()
	if fn != nil {
		if err := fn(c); err != nil {
			return CheckResult{}, err
		}
		return f.check, nil
	}
	return f.check, f.checkErr
}
func (f *fake) Provision(_ context.Context, form InstallForm, onEvent func(Event), ask func(Question) Answer) (Installed, error) {
	f.note("provision " + form.Domain)
	f.mu.Lock()
	f.forms = append(f.forms, form)
	f.mu.Unlock()
	for _, q := range f.questions {
		a := ask(q)
		f.mu.Lock()
		f.answers = append(f.answers, a)
		f.mu.Unlock()
		if a == "cancel" {
			return Installed{}, &CodedError{Code: "admin-exists", Message: "left as it was"}
		}
	}
	for _, e := range f.events {
		onEvent(e)
	}
	return f.install, f.instErr
}
func (f *fake) NameAvailable(_ context.Context, name string) (Availability, error) {
	f.note("available " + name)
	f.look("available")
	return Availability{Available: f.avail[name]}, nil
}
func (f *fake) ClaimName(_ context.Context, name string, in Installed, code string) (Claim, error) {
	if code != "" {
		f.note("claim " + name + " @" + in.Token + " code " + code)
	} else {
		f.note("claim " + name + " @" + in.Token)
	}
	f.look("claim")
	f.mu.Lock()
	if fn := f.claimFn; fn != nil {
		f.mu.Unlock()
		return fn(code)
	}
	f.mu.Unlock()
	if f.claimErr != nil {
		return Claim{}, f.claimErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.claims[0]
	if len(f.claims) > 1 {
		f.claims = f.claims[1:]
	}
	return c, nil
}
func (f *fake) ResetSecondFactor(_ context.Context, c ConnectForm, account string, onEvent func(Event)) (ResetResult, error) {
	f.note("reset " + c.Host + " " + account)
	f.look("reset")
	f.mu.Lock()
	f.resets = append(f.resets, ResetCall{Form: c, Account: account})
	f.mu.Unlock()
	for _, e := range f.resetSteps {
		onEvent(e)
	}
	return f.reset, f.resetErr
}

func (f *fake) Uninstall(_ context.Context, c ConnectForm, purge bool, onEvent func(Event)) error {
	f.note("uninstall " + c.Host)
	f.look("uninstall")
	f.mu.Lock()
	f.purged = purge
	f.mu.Unlock()
	for _, e := range f.uninstallSteps {
		onEvent(e)
	}
	return f.uninstallErr
}

func (f *fake) JoinCode(_ context.Context, server, user, _ string) (string, string, error) {
	f.note("joincode " + server + " " + user)
	f.look("joincode")
	if f.joinErr != nil {
		return "", "", f.joinErr
	}
	return f.joinCode, f.joinLink, nil
}

func (f *fake) SignOut(_ context.Context, in Installed) error {
	f.note("signout @" + in.Token)
	f.look("signout")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signedOut = append(f.signedOut, in)
	if len(f.signOutErrs) > 0 {
		err := f.signOutErrs[0]
		f.signOutErrs = f.signOutErrs[1:]
		return err
	}
	return f.signOutErr
}

func (f *fake) PublicIP(context.Context) (string, error) {
	f.note("myip")
	f.look("myip")
	return f.publicIP, f.publicIPErr
}

func (f *fake) SignIn(_ context.Context, server, user, password string) (Installed, error) {
	f.note("signin " + server + " " + user)
	f.look("signin")
	if f.signInErr != nil {
		return Installed{}, f.signInErr
	}
	in := f.signedIn
	in.Password = password
	return in, nil
}

func (f *fake) AdminSignIn(_ context.Context, server, expect, user, _, code string) (Installed, error) {
	f.note("adminsignin " + server + " " + user)
	f.mu.Lock()
	f.adminExpect = append(f.adminExpect, expect)
	f.mu.Unlock()
	f.mu.Lock()
	f.adminCodes = append(f.adminCodes, code)
	f.mu.Unlock()
	if f.adminErr != nil {
		return Installed{}, f.adminErr
	}
	return f.adminIn, nil
}

func (f *fake) setAuto(set *bool) (AutoUpdateState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.autoErr != nil {
		return AutoUpdateState{}, f.autoErr
	}
	if set != nil {
		f.autoSets = append(f.autoSets, *set)
		f.auto.On = *set
	}
	return f.auto, nil
}

func (f *fake) AutoUpdateAsAdmin(_ context.Context, in Installed, set *bool, code string) (AutoUpdateState, error) {
	f.note("autoupdate-admin @" + in.Token)
	f.mu.Lock()
	f.autoCodes = append(f.autoCodes, code)
	f.mu.Unlock()
	return f.setAuto(set)
}

func (f *fake) AutoUpdateOverSSH(_ context.Context, c ConnectForm, set *bool, onEvent func(Event)) (AutoUpdateState, error) {
	f.note("autoupdate-ssh " + c.Host)
	f.mu.Lock()
	f.autoForms = append(f.autoForms, c)
	f.mu.Unlock()
	for _, e := range f.autoSteps {
		onEvent(e)
	}
	return f.setAuto(set)
}

func (f *fake) AddExisting(_ context.Context, c ConnectForm) (servers.Row, error) {
	f.note("add " + c.Host)
	f.look("add")
	f.mu.Lock()
	f.added = append(f.added, c)
	fn := f.checkFn
	f.mu.Unlock()
	if fn != nil {
		if err := fn(c); err != nil {
			return servers.Row{}, err
		}
		return f.addRow, nil
	}
	if f.addErr != nil {
		return servers.Row{}, f.addErr
	}
	return f.addRow, nil
}

func (f *fake) ListAccounts(_ context.Context, c ConnectForm, onEvent func(Event)) (AccountList, error) {
	f.note("list " + c.Host)
	f.look("list")
	f.mu.Lock()
	f.listedForms = append(f.listedForms, c)
	f.mu.Unlock()
	for _, e := range f.listSteps {
		onEvent(e)
	}
	return f.accountList, f.listErr
}

func (f *fake) RescueAccount(_ context.Context, c ConnectForm, r RescueRequest, onEvent func(Event)) (RescueResult, error) {
	f.note("rescue " + c.Host + " " + r.Account)
	f.look("rescue")
	f.mu.Lock()
	f.rescues = append(f.rescues, RescueCall{Form: c, Request: r})
	f.mu.Unlock()
	for _, e := range f.rescueSteps {
		onEvent(e)
	}
	return f.rescueRes, f.rescueErr
}

// RescueCall is one RescueAccount the fake was asked for.
type RescueCall struct {
	Form    ConnectForm
	Request RescueRequest
}

// ResetCall is one ResetSecondFactor the fake was asked for.
type ResetCall struct {
	Form    ConnectForm
	Account string
}

// recorder collects emitted screens.
type recorder struct {
	mu      sync.Mutex
	screens []Screen
}

func (r *recorder) emit(s Screen) { r.mu.Lock(); r.screens = append(r.screens, s); r.mu.Unlock() }
func (r *recorder) last() Screen {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.screens[len(r.screens)-1]
}

func field(s Screen, id string) Field {
	for _, f := range s.Fields {
		if f.ID == id {
			return f
		}
	}
	return Field{}
}

// noteValues is the text of every note field on s, in order.
func noteValues(s Screen) []string {
	var out []string
	for _, f := range s.Fields {
		if f.Kind == KindNote {
			out = append(out, f.Value)
		}
	}
	return out
}

func hasAction(s Screen, id string) bool {
	_, ok := action(s, id)
	return ok
}

func action(s Screen, id string) (Action, bool) {
	for _, a := range s.Actions {
		if a.ID == id {
			return a, true
		}
	}
	return Action{}, false
}

// reveal is the done screen's value for key, and whether it is shown.
func reveal(s Screen, key string) (string, bool) {
	for _, r := range s.Reveal {
		if r.Key == key {
			return r.Value, true
		}
	}
	return "", false
}

// startRun takes the domain screen's values through the confirm step into
// the install.
func startRun(f *Flow, v map[string]string) {
	f.Act(context.Background(), Input{Action: "install", Values: v})
	f.Act(context.Background(), Input{Action: "install-now"})
}

// rebuiltBox is a checkFn for a box whose host key changed: every check
// is refused host-key-changed with the key it presents, until one adopts
// exactly that key.
func rebuiltBox(recorded, presented string) func(ConnectForm) error {
	return func(c ConnectForm) error {
		if c.AdoptHostKey && c.HostKey == presented {
			return nil
		}
		return &HostKeyChanged{Host: c.Host + ":22", Recorded: recorded, Presented: presented}
	}
}

func hasField(s Screen, id string) bool {
	for _, f := range s.Fields {
		if f.ID == id {
			return true
		}
	}
	return false
}
