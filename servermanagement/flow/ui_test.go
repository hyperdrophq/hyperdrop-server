package flow

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

func okFake() *fake {
	return &fake{check: CheckResult{Uname: "Linux 6.1.0"}, install: Installed{BaseURL: "https://share.example.com", Password: "pw", Token: "tok", Username: "ops"},
		avail: map[string]bool{"mynas": true}, claims: []Claim{{Configured: true, FQDN: "mynas.hyperdrop.link"}}}
}

func railItem(s Screen, id string) RailItem {
	for _, r := range s.Panel.Steps {
		if r.ID == id {
			return r
		}
	}
	return RailItem{}
}

func TestTheAdminUsernameDefaultsValidatesAndReachesTheRun(t *testing.T) {
	fk := okFake()
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	u := field(rec.last(), "adminUser")
	if u.Kind != KindText || u.Value != "admin" || u.Label != "Administrator username" ||
		u.Help != "The first account on the server. You sign in with it in the app." {
		t.Fatalf("adminUser %+v", u)
	}
	f.Act(context.Background(), Input{Action: "install", Values: map[string]string{"kind": "custom", "domain": "share.example.com", "adminUser": "Bad Name"}})
	if s := rec.last(); s.Screen != "domain" || field(s, "adminUser").Error != UsernameRule || field(s, "adminUser").Value != "Bad Name" {
		t.Fatalf("%q %+v", s.Screen, field(s, "adminUser"))
	}
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com", "adminUser": " ops "})
	f.Wait()
	if len(fk.forms) != 1 || fk.forms[0].AdminUser != "ops" {
		t.Fatalf("forms %+v", fk.forms)
	}
}

func TestInstallAsksForConfirmationFirst(t *testing.T) {
	fk := okFake()
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	f.Act(context.Background(), Input{Action: "install", Values: map[string]string{"kind": "custom", "domain": "share.example.com", "adminUser": "ops"}})
	s := rec.last()
	if s.Screen != "confirm" || len(fk.forms) != 0 {
		t.Fatalf("screen %q forms %d", s.Screen, len(fk.forms))
	}
	want := "Install HyperDrop Server on 203.0.113.9 (user root) as share.example.com, with administrator ops."
	if len(s.Fields) != 3 || s.Fields[0].Kind != KindNote || s.Fields[0].Value != want ||
		field(s, "updates").Value != "On: the server installs each new signed HyperDrop release on its own." ||
		field(s, "auditLog").Value != ConfirmAuditOn {
		t.Fatalf("fields %+v", s.Fields)
	}
	if railItem(s, "install").State != "current" || railItem(s, "domain").State != "done" {
		t.Fatalf("rail %+v", s.Panel.Steps)
	}
	now, ok := action(s, "install-now")
	if !ok || !now.Primary || !hasAction(s, "back") {
		t.Fatalf("actions %+v", s.Actions)
	}
	f.Act(context.Background(), Input{Action: "back"})
	if s := rec.last(); s.Screen != "domain" || field(s, "domain").Value != "share.example.com" || field(s, "adminUser").Value != "ops" {
		t.Fatalf("back: %q %+v", s.Screen, s.Fields)
	}
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com", "adminUser": "ops"})
	f.Wait()
	if len(fk.forms) != 1 || fk.forms[0].Domain != "share.example.com" {
		t.Fatalf("forms %+v", fk.forms)
	}
}

// The address step offers the automatic-update choice ticked; unticked, the
// confirmation says so and the install carries the off.
func TestTheAutomaticUpdateChoiceIsOnUnlessUnticked(t *testing.T) {
	fk := okFake()
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	box := field(rec.last(), "autoUpdate")
	if box.Kind != KindToggle || box.Value != "on" || box.Label != "Install server updates automatically" ||
		box.Help != "The server installs each new signed HyperDrop release on its own, restarting for a moment. You can change this later in HyperDrop or Server Management." {
		t.Fatalf("autoUpdate %+v", box)
	}
	values := map[string]string{"kind": "custom", "domain": "share.example.com", "adminUser": "ops", "autoUpdate": ""}
	f.Act(context.Background(), Input{Action: "install", Values: values})
	if s := rec.last(); s.Screen != "confirm" || field(s, "updates").Value != "Off: an administrator installs each update from HyperDrop." {
		t.Fatalf("%q %+v", s.Screen, s.Fields)
	}
	f.Act(context.Background(), Input{Action: "back"})
	if v := field(rec.last(), "autoUpdate").Value; v != "" {
		t.Fatalf("back lost the choice: %q", v)
	}
	startRun(f, values)
	f.Wait()
	if len(fk.forms) != 1 || fk.forms[0].AutoUpdate {
		t.Fatalf("an unticked install chose automatic updates: %+v", fk.forms)
	}

	fk = okFake()
	rec = &recorder{}
	f = toDomain(t, fk, rec)
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com", "adminUser": "ops"})
	f.Wait()
	if len(fk.forms) != 1 || !fk.forms[0].AutoUpdate {
		t.Fatalf("an install that left the box alone did not choose automatic updates: %+v", fk.forms)
	}
}

// The address step offers the audit log ticked, labelled and described by
// judge's words; unticked, the confirmation says so and the install carries
// the off.
func TestTheAuditLogChoiceIsOnUnlessUnticked(t *testing.T) {
	fk := okFake()
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	box := field(rec.last(), "auditLog")
	if box.Kind != KindToggle || box.Value != "on" || box.Label != "Audit log" ||
		box.Help != "The audit log records who opens each share, including visitors' IP addresses." {
		t.Fatalf("auditLog %+v", box)
	}
	values := map[string]string{"kind": "custom", "domain": "share.example.com", "adminUser": "ops", "auditLog": ""}
	f.Act(context.Background(), Input{Action: "install", Values: values})
	if s := rec.last(); s.Screen != "confirm" || field(s, "auditLog").Label != "Audit log" || field(s, "auditLog").Value != ConfirmAuditOff {
		t.Fatalf("%q %+v", s.Screen, s.Fields)
	}
	f.Act(context.Background(), Input{Action: "back"})
	if v := field(rec.last(), "auditLog").Value; v != "" {
		t.Fatalf("back lost the choice: %q", v)
	}
	startRun(f, values)
	f.Wait()
	if len(fk.forms) != 1 || fk.forms[0].AuditLog || !fk.forms[0].AutoUpdate {
		t.Fatalf("forms %+v", fk.forms)
	}

	fk = okFake()
	rec = &recorder{}
	f = toDomain(t, fk, rec)
	plain := map[string]string{"kind": "custom", "domain": "share.example.com", "adminUser": "ops"}
	f.Act(context.Background(), Input{Action: "install", Values: plain})
	if s := rec.last(); s.Screen != "confirm" || field(s, "auditLog").Value != ConfirmAuditOn {
		t.Fatalf("%q %+v", s.Screen, s.Fields)
	}
	f.Act(context.Background(), Input{Action: "back"})
	startRun(f, plain)
	f.Wait()
	if len(fk.forms) != 1 || !fk.forms[0].AuditLog {
		t.Fatalf("an install left ticked did not choose the audit log: %+v", fk.forms)
	}
}

func TestAFreeNameConfirmationSaysSo(t *testing.T) {
	fk := okFake()
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	f.Act(context.Background(), Input{Action: "install", Values: map[string]string{"kind": "free", "name": "MyNas"}})
	want := "Install HyperDrop Server on 203.0.113.9 (user root) as mynas.hyperdrop.link (a free HyperDrop address), with administrator admin."
	if s := rec.last(); s.Screen != "confirm" || s.Fields[0].Value != want {
		t.Fatalf("%q %+v", s.Screen, s.Fields)
	}
}

func TestTheRailGoesBackFromDomain(t *testing.T) {
	fk := okFake()
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	if r := railItem(rec.last(), "connect"); r.State != "done" || r.Action != "go-connect" {
		t.Fatalf("connect item %+v", r)
	}
	f.Act(context.Background(), Input{Action: "go-connect", Values: map[string]string{"kind": "free", "name": "mynas", "adminUser": "ops"}})
	s := rec.last()
	if s.Screen != "connect" || field(s, "host").Value != "203.0.113.9" || field(s, "user").Value != "root" {
		t.Fatalf("%q %+v", s.Screen, s.Fields)
	}
	for _, r := range s.Panel.Steps {
		if r.Action != "" {
			t.Fatalf("the connect step offers no rail action: %+v", r)
		}
	}
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	s = rec.last()
	if s.Screen != "domain" || field(s, "kind").Value != "free" || field(s, "name").Value != "mynas" || field(s, "adminUser").Value != "ops" {
		t.Fatalf("typed values lost: %+v", s.Fields)
	}
}

func TestTheRailGoesBackFromConfirm(t *testing.T) {
	fk := okFake()
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	v := map[string]string{"kind": "custom", "domain": "share.example.com", "adminUser": "ops"}
	f.Act(context.Background(), Input{Action: "install", Values: v})
	s := rec.last()
	if railItem(s, "connect").Action != "go-connect" || railItem(s, "domain").Action != "go-domain" || railItem(s, "install").Action != "" {
		t.Fatalf("rail %+v", s.Panel.Steps)
	}
	f.Act(context.Background(), Input{Action: "go-domain"})
	if s := rec.last(); s.Screen != "domain" || field(s, "domain").Value != "share.example.com" || field(s, "adminUser").Value != "ops" {
		t.Fatalf("go-domain: %q %+v", s.Screen, s.Fields)
	}
	f.Act(context.Background(), Input{Action: "install", Values: v})
	f.Act(context.Background(), Input{Action: "go-connect"})
	if s := rec.last(); s.Screen != "connect" || field(s, "host").Value != "203.0.113.9" {
		t.Fatalf("go-connect: %q %+v", s.Screen, s.Fields)
	}
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	if s := rec.last(); s.Screen != "domain" || field(s, "domain").Value != "share.example.com" || field(s, "adminUser").Value != "ops" {
		t.Fatalf("values lost: %+v", s.Fields)
	}
	if len(fk.forms) != 0 {
		t.Fatal("rail navigation installed something")
	}
}

// Once a server is installed, and while it installs, the rail goes nowhere
// and a stale page posting a rail action moves nothing.
func TestTheRailDoesNotGoBackOnceInstalled(t *testing.T) {
	fk := okFake()
	fk.claims = []Claim{{Taken: true}}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	startRun(f, map[string]string{"kind": "free", "name": "mynas"})
	f.Wait()
	for _, s := range rec.screens {
		if s.Screen != "domain" && s.Screen != "confirm" {
			for _, r := range s.Panel.Steps {
				if r.Action != "" {
					t.Fatalf("rail action on %q: %+v", s.Screen, r)
				}
			}
		}
	}
	s := rec.last()
	if s.Screen != "domain" || railItem(s, "connect").Action != "" {
		t.Fatalf("taken name: %q %+v", s.Screen, s.Panel.Steps)
	}
	f.Act(context.Background(), Input{Action: "go-connect"})
	if rec.last().Screen != "domain" {
		t.Fatalf("go-connect moved an installed flow to %q", rec.last().Screen)
	}
	// A custom domain chosen after the taken claim first asks for the SSH
	// password again (the install forgot it), on a connect screen whose rail
	// offers nothing; with the password checked again it reaches confirm,
	// where a posted rail action moves nothing.
	f.Act(context.Background(), Input{Action: "install", Values: map[string]string{"kind": "custom", "domain": "share.example.com"}})
	if s := f.Current(); s.Screen != "connect" || field(s, "password").Error == "" || railItem(s, "connect").Action != "" || railItem(s, "domain").Action != "" {
		t.Fatalf("connect after install: %q %+v", s.Screen, s.Panel.Steps)
	}
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	f.Act(context.Background(), Input{Action: "install", Values: map[string]string{"kind": "custom", "domain": "share.example.com"}})
	if s := f.Current(); s.Screen != "confirm" || railItem(s, "connect").Action != "" || railItem(s, "domain").Action != "" {
		t.Fatalf("confirm after install: %q %+v", s.Screen, s.Panel.Steps)
	}
	for _, a := range []string{"go-connect", "go-domain"} {
		f.Act(context.Background(), Input{Action: a})
		if got := f.Current().Screen; got != "confirm" {
			t.Fatalf("%s moved an installed flow to %q", a, got)
		}
	}
}

func TestReturnFiresOnlyTheSafeActions(t *testing.T) {
	enter := map[string]bool{}
	var all []Screen
	all = append(all, fullRun(t, "pw", "apw")...)
	fk := &fake{questions: []Question{{Kind: "totp"}}, instErr: &CodedError{Message: "failed"}}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com"})
	waitFor(t, rec, func(s Screen) bool { return hasAction(s, "answer-code") })
	f.Act(context.Background(), Input{Action: "answer-code", Values: map[string]string{"code": "1"}})
	f.Wait()
	all = append(all, rec.screens...)
	for _, s := range all {
		n := 0
		for _, a := range s.Actions {
			if a.Enter {
				n++
				enter[s.Screen+":"+a.ID] = true
			}
			switch a.ID {
			case "install", "install-now", "finish", "retry":
				if a.Enter {
					t.Fatalf("Return fires %q on %q", a.ID, s.Screen)
				}
			}
		}
		if n > 1 {
			t.Fatalf("%d Return actions on %q", n, s.Screen)
		}
	}
	for _, want := range []string{"connect:check", "domain:check-name", "install:answer-code"} {
		if !enter[want] {
			t.Fatalf("no Return on %s: %v", want, enter)
		}
	}
}

// A custom domain's availability check is its shape: nothing is asked of
// the names service and the flow stays on the domain screen.
func TestCheckingACustomDomainChecksItsShape(t *testing.T) {
	fk := okFake()
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	f.Act(context.Background(), Input{Action: "check-name", Values: map[string]string{"kind": "custom", "domain": "Share.Example.com"}})
	s := rec.last()
	if s.Screen != "domain" || !strings.HasPrefix(field(s, "domain").Help, "share.example.com can be used") {
		t.Fatalf("%q %+v", s.Screen, field(s, "domain"))
	}
	f.Act(context.Background(), Input{Action: "check-name", Values: map[string]string{"kind": "custom", "domain": "203.0.113.9"}})
	if field(rec.last(), "domain").Error == "" {
		t.Fatal("an address passed the shape check")
	}
	for _, c := range fk.calls {
		if strings.HasPrefix(c, "available ") {
			t.Fatalf("asked the names service: %v", fk.calls)
		}
	}
}

func TestABusyScreenIsShownBeforeEachBlockingCall(t *testing.T) {
	fk := okFake()
	fk.claims = []Claim{{FQDN: "mynas.hyperdrop.link", ApprovalURL: "https://gethyperdrop.com/approve/abc"}, {Configured: true, FQDN: "mynas.hyperdrop.link"}}
	rec := &recorder{}
	fk.seen = rec.last
	f := New(Fresh, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	if s := rec.last(); s.Busy != "" {
		t.Fatalf("busy after the check: %q", s.Busy)
	}
	f.Act(context.Background(), Input{Action: "check-name", Values: map[string]string{"kind": "free", "name": "mynas"}})
	startRun(f, map[string]string{"kind": "free", "name": "mynas"})
	f.Wait()
	f.Act(context.Background(), Input{Action: "retry-claim"})
	want := map[string]string{
		"check":     "Connecting to 203.0.113.9…",
		"available": "Checking mynas.hyperdrop.link…",
		"claim":     "Claiming your address…",
		"joincode":  "Preparing your join code…",
	}
	for call, busy := range want {
		if got := fk.seenAt[call].Busy; got != busy {
			t.Fatalf("before %s the page showed busy %q, want %q", call, got, busy)
		}
	}
	if s := rec.last(); s.Screen != "done" || s.Busy != "" {
		t.Fatalf("%q busy %q", s.Screen, s.Busy)
	}
}

// While the flow is busy with a blocking call, an action from the page is
// ignored.
func TestAnActionWhileBusyIsIgnored(t *testing.T) {
	fk := okFake()
	fk.checkStarted, fk.checkRelease = make(chan struct{}, 1), make(chan struct{})
	rec := &recorder{}
	f := New(Fresh, fk, rec.emit, nil)
	f.Start(context.Background())
	done := make(chan struct{})
	go func() { f.Act(context.Background(), Input{Action: "check", Values: vpsForm()}); close(done) }()
	<-fk.checkStarted
	if f.Current().Busy == "" {
		t.Fatal("not busy during the check")
	}
	close(fk.checkRelease)
	<-done
}

func TestTheDoneScreenWaitsForSavedIt(t *testing.T) {
	fk := okFake()
	// The sign-out when done is reached fails, so Finish signs out again.
	fk.signOutErrs = []error{errors.New("server gone")}
	rec := &recorder{}
	fk.seen = rec.last
	f := installCustom(t, fk, rec)
	s := rec.last()
	saved := field(s, "saved")
	if saved.Kind != KindToggle || saved.Label != "I have saved the admin password" || saved.Value != "" {
		t.Fatalf("saved %+v", saved)
	}
	f.Act(context.Background(), Input{Action: "finish", Values: map[string]string{"saved": ""}})
	s = rec.last()
	if f.Finished() || s.Finished || s.Screen != "done" {
		t.Fatal("finished without the tick")
	}
	if field(s, "saved").Error != "Tick this once you have saved it; it is shown only this once." {
		t.Fatalf("error %q", field(s, "saved").Error)
	}
	f.Act(context.Background(), Input{Action: "finish", Values: map[string]string{"saved": "on"}})
	if !f.Finished() || !rec.last().Finished || field(rec.last(), "saved").Error != "" {
		t.Fatal("the tick must finish")
	}
	if got := fk.seenAt["signout"].Busy; got != "Signing out…" {
		t.Fatalf("before the sign-out the page showed busy %q", got)
	}
	if got := rec.last().Busy; got != "" {
		t.Fatalf("busy after the sign-out: %q", got)
	}
}

func TestNoticeTones(t *testing.T) {
	// Connected.
	rec := &recorder{}
	toDomain(t, okFake(), rec)
	if s := rec.last(); s.NoticeTone != ToneSuccess || s.Notice != "Connected: Linux 6.1.0" {
		t.Fatalf("connected: %q %q", s.NoticeTone, s.Notice)
	}
	// DNS pending and a reconnect, both warnings.
	fk := okFake()
	fk.events = []Event{{Kind: "reconnect"}}
	fk.install.DNSPending = true
	rec = &recorder{}
	installCustom(t, fk, rec)
	var reconnect, pending Screen
	for _, s := range rec.screens {
		if strings.HasPrefix(s.Notice, "Connection lost") {
			reconnect = s
		}
		if strings.HasPrefix(s.Notice, "Installed. DNS") {
			pending = s
		}
	}
	if reconnect.NoticeTone != ToneWarning {
		t.Fatalf("reconnect: %+v", reconnect)
	}
	if pending.NoticeTone != ToneWarning || pending.Notice != "Installed. DNS is still spreading, which can take a few minutes; links start working on their own." {
		t.Fatalf("dns pending: %q %q", pending.NoticeTone, pending.Notice)
	}
	// A failed install.
	rec = &recorder{}
	installCustom(t, &fake{instErr: &CodedError{Message: "the box ran out of disk"}}, rec)
	if s := rec.last(); s.NoticeTone != ToneError || s.Notice != "the box ran out of disk" {
		t.Fatalf("failure: %q %q", s.NoticeTone, s.Notice)
	}
	// A cleared notice carries no tone.
	f := toDomain(t, okFake(), &recorder{})
	f.Act(context.Background(), Input{Action: "install", Values: map[string]string{"kind": "custom", "domain": "share.example.com"}})
	if s := f.Current(); s.Notice != "" || s.NoticeTone != "" {
		t.Fatalf("stale notice %q %q", s.Notice, s.NoticeTone)
	}
}

func TestTheHostHelp(t *testing.T) {
	rec := &recorder{}
	New(Fresh, &fake{}, rec.emit, nil).Start(context.Background())
	if h := field(rec.last(), "host").Help; h != "The IPv4 address or hostname you reach the box on." {
		t.Fatalf("help %q", h)
	}
}

// A screen never shares a slice with the flow: upload events append to the
// flow's rows and log while another goroutine marshals the current screen.
func TestScreensDoNotAliasTheFlowsSlices(t *testing.T) {
	fk := &fake{}
	f := New(Fresh, fk, func(Screen) {}, nil)
	f.form = InstallForm{}
	f.step = "install"
	f.installing = true
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := json.Marshal(f.Current()); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for i := 0; i < 2000; i++ {
		f.onEvent(Event{Kind: "phase", Label: "upload", Done: int64(i), Total: 2000})
		f.onEvent(Event{Kind: "output", Line: "line"})
		f.onEvent(Event{Kind: "record", Record: &Record{Type: "A", Host: "h", Value: "v", TTL: 300}})
	}
	close(stop)
	wg.Wait()
	s := f.Current()
	s.Progress[0].Detail = "changed"
	s.Log[0] = "changed"
	s.Records[0].Host = "changed"
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rows[0].Detail == "changed" || f.log[0] == "changed" || f.records[0].Host == "changed" {
		t.Fatal("a screen aliases the flow's slices")
	}
}

// toDone walks a fresh install to the done screen: the connection checked,
// the custom domain share.example.com, and the install confirmed.
func toDone(t *testing.T, fk *fake, rec *recorder) *Flow {
	t.Helper()
	f := installCustom(t, fk, rec)
	if s := rec.last(); s.Screen != "done" {
		t.Fatalf("toDone stopped on %q", s.Screen)
	}
	return f
}

// Every screen of every flow carries its panel: the flow's own title and
// text, and on a wizard step the rail as the panel's steps with exactly one
// current. The welcome, the agents screens and Add existing's one form are
// no wizard step, so their panels hold no steps.
func TestEveryScreenHasItsPanel(t *testing.T) {
	var screens []Screen
	collect := func(rec *recorder) {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		screens = append(screens, rec.screens...)
	}

	screens = append(screens, fullRun(t, "ssh-pw", "admin-pw")...)

	rec := &recorder{}
	f := New(Recover, rescueFake(), rec.emit, map[string]string{"host": "203.0.113.9"})
	f.Start(context.Background())
	toRescueAction(t, f, rec, vpsForm(), "ops")
	f.Act(context.Background(), Input{Action: "next", Values: both("kettle-orbit-7")})
	f.Act(context.Background(), Input{Action: "rescue"})
	f.Wait()
	collect(rec)

	rec = &recorder{}
	fk := okFake()
	fk.uninstallSteps = []Event{{Kind: "step", N: 1, Of: 1, Label: "remove"}}
	f = New(Remove, fk, rec.emit, map[string]string{"host": "203.0.113.9"})
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	f.Act(context.Background(), Input{Action: "remove-now", Values: map[string]string{"confirmHost": "203.0.113.9"}})
	f.Wait()
	collect(rec)

	rec = &recorder{}
	sf := okFake()
	sf.publicIP = "198.51.100.7"
	sf.signedIn = Installed{BaseURL: "https://198.51.100.7", Token: "tok2", Username: "admin"}
	f = New(Synology, sf, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"kind": "free", "name": "mynas", "publicIP": "198.51.100.7", "adminUser": "admin"}})
	f.Act(context.Background(), Input{Action: "continue"})
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": "https://198.51.100.7", "user": "admin", "password": "pw"}})
	f.Wait()
	collect(rec)

	rec = &recorder{}
	f = toAgents(t, connFake(), rec)
	f.Act(context.Background(), Input{Action: "agent-connect:claude-desktop"})
	collect(rec)

	rec = &recorder{}
	f = toAdd(t, &fake{addErr: &CodedError{Code: "ssh-auth", Message: "refused"}}, rec)
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	collect(rec)

	want := map[string]Panel{
		string(Choose): {Title: "HyperDrop Server Management",
			Text:  []string{"Installs the HyperDrop server on a machine you control, and keeps the jobs that need its login in one place."},
			Items: []string{"Installs on a Linux VPS", "Guides a Synology NAS", "Rescues an account: a new password or two-factor off", "Removes HyperDrop"}},
		string(Agents): {Title: "Connect your AI agent", Text: []string{
			"Your agent gets this app's tools: set up a VPS, guide a Synology NAS, rescue an account, remove a server.",
			"When a password is needed, this app opens its own window for you to type it. The agent sees progress, never the password."}},
		string(Fresh):    {Title: "Set up on a VPS", Text: []string{"Installs HyperDrop on a Linux server you reach over SSH."}},
		string(Synology): {Title: "Set up on a Synology NAS"},
		string(Recover):  {Title: "Account rescue"},
		string(Remove):   {Title: "Remove HyperDrop"},
		string(Add):      {Title: "Add a server"},
	}
	seen := map[string]bool{}
	for _, s := range screens {
		key := s.Flow
		switch s.Screen {
		case "choose":
			key = string(Choose)
		case "agents", "agent-confirm":
			key = string(Agents)
		}
		seen[key] = true
		w, ok := want[key]
		if !ok {
			t.Fatalf("%q: no panel expected for flow %q", s.Screen, s.Flow)
		}
		p := s.Panel
		if p.Title != w.Title || (w.Text != nil && strings.Join(p.Text, "|") != strings.Join(w.Text, "|")) ||
			(w.Items != nil && strings.Join(p.Items, "|") != strings.Join(w.Items, "|")) {
			t.Fatalf("%q in %q: panel %+v", s.Screen, s.Flow, p)
		}
		if key == string(Choose) || key == string(Agents) || key == string(Add) {
			if p.Steps != nil {
				t.Fatalf("%q carries steps %+v", s.Screen, p.Steps)
			}
			continue
		}
		current := 0
		for _, r := range p.Steps {
			if r.State == "current" {
				current++
			}
		}
		if current != 1 {
			t.Fatalf("%q in %q: steps %+v", s.Screen, s.Flow, p.Steps)
		}
	}
	for k := range want {
		if !seen[k] {
			t.Fatalf("no screen of %q was checked", k)
		}
	}
}
