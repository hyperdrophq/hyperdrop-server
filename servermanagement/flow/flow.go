package flow

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"hyperdrop/core/accountrule"
	"hyperdrop/core/agents"
	"hyperdrop/servermanagement/servers"
)

type Kind string

// The flows: Servers is the list of servers Server Management installed or
// added, shown when no door named a flow and the list holds any; Choose is
// the welcome, shown in its place when the list holds none; Fresh installs
// a server on a VPS over SSH, Synology signs in to a server installed from
// Package Center and hands back its join code, Recover is the account
// rescue (a new password, the second factor off, or both, for any account
// over SSH), Remove uninstalls a server over SSH, Agents
// connects an AI agent to Server Management's MCP server, Add adds a server
// installed elsewhere to the list, and Check checks a listed server over
// SSH and records the identity it answers with, and Updates turns a listed
// server's automatic updates on or off, signed in as an administrator or
// over SSH.
const (
	Servers  Kind = "servers"
	Choose   Kind = "choose"
	Fresh    Kind = "fresh"
	Synology Kind = "synology"
	Recover  Kind = "recover"
	Remove   Kind = "remove"
	Agents   Kind = "agents"
	Add      Kind = "add"
	Check    Kind = "check"
	Updates  Kind = "updates"
)

// Flow is the wizard. Every method takes the lock, mutates, and emits the
// screen that results; long operations run on their own goroutine and emit
// as they go.
type Flow struct {
	// homeLog is the server log the last passing check read, drawn under
	// the list until another flow begins.
	homeLog []string
	// now is the clock the approval screen measures the link's validity with.
	now func() time.Time
	mu  sync.Mutex
	// outMu serializes sign-outs, so two never revoke one token at once and
	// a second waits to see whether the first one succeeded.
	outMu sync.Mutex
	a     Actions
	emit  func(Screen)
	wg    sync.WaitGroup

	// QuestionTimeout bounds how long a mid-install question waits for the
	// page; past it the run is answered "cancel" rather than left holding
	// a password.
	QuestionTimeout time.Duration

	// AgentsEvery is how often the agents list re-reads the agents while
	// it is up; zero leaves it to the listing that opens it.
	AgentsEvery time.Duration

	// OpenLink hands a link to the system, which opens a hyperdrop:// link
	// in the app; nil offers nothing to open.
	OpenLink func(string) error
	// AppInstalled is whether this computer has an app that opens hyperdrop://
	// links, and so whether the done screen offers to open the join code.
	AppInstalled bool
	// Connectors connects AI agents to Server Management; nil leaves the
	// welcome's agent card without its "Connect my agent" button.
	Connectors Connectors
	// List is the list of servers Server Management installed or added; nil
	// shows no list, and every flow finishes at its last screen.
	List ServerList
	// Version is the running Server Management's version, the list's footer.
	Version string
	// UpdateFree probes whether a self-update could take the busy lock now
	// (nothing holds it, in this process or another); the banner offers
	// Update now only while it answers true. Nil counts as free.
	UpdateFree func() bool

	// home is the home directory a key path on the list is shortened to ~
	// under.
	home string
	// probeGen numbers the list's probes: a probe's answer is drawn only
	// while it is the newest one and the list is still up.
	probeGen int
	// agentsWatch numbers the agents flow's refresh loops: a loop whose
	// number is no longer current ends.
	agentsWatch int
	// orphans are sign-ins a replaced run still held because their
	// sign-out failed; Close tries them again.
	orphans []Installed

	// keys are the SSH keys this computer holds, read once by Start.
	keys []string

	// acting is true while an action from the page runs; a second action
	// arriving meanwhile is ignored.
	acting bool

	// update is the newer-release notice, once SetUpdate finds one, and
	// installer what Update now runs, nil when the banner offers only its
	// link. Both sit outside run so opening another flow keeps them.
	update    *UpdateNotice
	installer Installer

	run
}

// run is one flow's state from its first step to its last; begin replaces
// it whole when a flow starts.
type run struct {
	kind Kind
	step string
	// door is true for a flow a door opened, which finishes at its last
	// screen; a flow started from the list or the welcome returns to the
	// list instead.
	door bool

	// connect
	connect ConnectForm
	errs    map[string]string
	checked *CheckResult

	// domain
	domainKind  string // custom | free
	domainTyped string
	nameTyped   string
	nameHelp    string
	domainHelp  string
	adminTyped  string
	// autoUpdate is the "Install server updates automatically" toggle,
	// "on" (the default) or "".
	autoUpdate string
	// auditLog is the audit log toggle, "on" (the default) or "".
	auditLog string

	// install
	form       InstallForm
	rows       []ProgressRow
	records    []Record
	log        []string
	installing bool
	notice     string
	noticeTone string
	question   *Question
	answers    chan Answer
	installed  *Installed
	claim      *Claim
	// claimCode is a claim whose account needs a fresh authenticator code
	// for each claim the approve screen sends: the screen asks for it.
	claimCode bool
	// signInFailed is an install that succeeded without a sign-in: its
	// Installed holds the password and no token.
	signInFailed bool

	// synology: publicIP is the router's public IPv4 the guide's records
	// and the free-name sign-in use, ipHelp the field's help when detection
	// failed, nasDomain the address the guide names (a custom domain, or
	// the free name's full name), and signinServer and signinUser the
	// sign-in screen's values. The password typed there is kept only in
	// the sign-in's Installed once the sign-in succeeds.
	publicIP     string
	ipHelp       string
	nasDomain    string
	signinServer string
	signinUser   string

	// recover: account is the pick screen's choice (an account, or
	// RescueOtherAccount with otherAccount typed), picked the account the
	// action screen acts on, accounts the read
	// pass's list, setPassword and clearTwoFactor the action screen's
	// toggles ("on" or ""), newPassword the new password held from the
	// action screen until the rescue ends, rescuing true while the read pass
	// or the rescue runs, rescued and rescueAsked the finished rescue and
	// what it asked (without the password). rescueUnlisted is a box the
	// list does not hold, whose identity the confirmation shows.
	account        string
	otherAccount   string
	picked         RescueAccount
	accounts       *AccountList
	setPassword    string
	clearTwoFactor string
	newPassword    string
	rescuing       bool
	rescued        *RescueResult
	rescueAsked    RescueRequest
	rescueUnlisted bool

	// updates: updHow is how the switch is reached ("admin" or "ssh"),
	// updState the switch as last read or saved, updChoice the on/off choice
	// ("on" or "off"), updServerID the identity the row recorded, which the
	// administrator's sign-in is held to. That sign-in is installed.
	updHow      string
	updState    *AutoUpdateState
	updChoice   string
	updServerID string

	// remove: purge is the confirm screen's toggle ("on" deletes the data
	// directory and the service user), confirmHost the host typed to
	// confirm, removing true while the uninstall runs.
	purge       string
	confirmHost string
	removing    bool

	// done
	saved    string
	finished bool
	// joinCode and joinLink hand the new server to the app; both are
	// fetched once, when the flow reaches done, and empty when that failed.
	joinCode string
	joinLink string

	// busyText is the sentence shown while a blocking action runs; actions
	// arriving meanwhile are ignored.
	busyText string

	// agents: agentRows is the last List and agentsListed counts the
	// lists kept, genericCmd and genericSnippet
	// connect any other agent, and change is the planned change the
	// agent-confirm step shows and Confirm applies unchanged, changeVerb
	// its "Connect", "Disconnect" or "Repair". agentsAll lists the agents
	// neither found nor connected too.
	agentRows      []agents.Status
	agentsListed   int
	agentsAll      bool
	genericCmd     string
	genericSnippet string
	change         *agents.Change
	changeVerb     string

	// servers: listed is the list as last read, statuses each row's probe
	// answer by row ID (a row with none is still being checked), connected
	// the agents the chip names, and forgetAsk the ID of the row asking
	// before it is forgotten. checkTitle names the row a Check flow checks.
	listed     []servers.Row
	statuses   map[string]ServerStatus
	connected  []string
	forgetAsk  string
	checkTitle string
	// hostKeyAsk is the changed host key a Check or Add existing found:
	// the screen shows the key the box presented and asks the person to
	// trust it (trust-host-key); nil when nothing is asked.
	hostKeyAsk *HostKeyChanged
	// fromList is true on a welcome the list opened, which offers Back.
	fromList bool
}

// firstStep is the step each kind of flow opens on.
var firstStep = map[Kind]string{
	Servers:  "servers",
	Choose:   "choose",
	Fresh:    "connect",
	Synology: "nas-domain",
	Recover:  "recover-connect",
	Remove:   "remove-connect",
	Agents:   "agents",
	Add:      "add-connect",
	Check:    "check-connect",
	Updates:  "updates-how",
}

// New is a flow of kind. The launch context prefills the connection's
// "host" and, for Recover, the "account", which the rescue proposes with
// turning its two-factor off ticked (a door names an account when the
// app's two-factor screen sent the person); other keys are ignored and a nil
// context prefills nothing. Any kind but Servers and Choose is a door's,
// which finishes at its last screen.
func New(kind Kind, a Actions, emit func(Screen), launch map[string]string) *Flow {
	f := &Flow{a: a, emit: emit, QuestionTimeout: 10 * time.Minute, AgentsEvery: 3 * time.Second, now: time.Now}
	f.home, _ = os.UserHomeDir()
	f.begin(kind, launch)
	f.door = kind != Servers && kind != Choose
	return f
}

// begin starts a flow of kind from its first step, with the launch context
// prefilled; the flow is not a door's. A sign-in the replaced run still
// holds is kept for Close. Called with f.mu held, or before the flow is
// shared.
func (f *Flow) begin(kind Kind, launch map[string]string) {
	if f.installed != nil && f.installed.Token != "" {
		f.orphans = append(f.orphans, *f.installed)
	}
	if kind != Servers && kind != Choose {
		f.homeLog = nil
	}
	f.run = run{kind: kind, step: firstStep[kind], errs: map[string]string{}, domainKind: "custom", adminTyped: "admin", autoUpdate: "on", auditLog: "on",
		connect: ConnectForm{Host: strings.TrimSpace(launch["host"]), Port: 22, User: "root", Auth: "password"}}
	if kind == Recover {
		f.account = strings.TrimSpace(launch["account"])
		if f.account != "" {
			f.clearTwoFactor = "on"
		}
	}
}

// Open starts a flow a door asked for while the wizard is up; it finishes
// at its last screen. It answers true when it started it, which happens
// only on the chooser, or on the list or the agents screen while no action
// of its own runs: any other flow is left alone and it answers false (a
// finished flow ends the process, so no door reaches one).
func (f *Flow) Open(ctx context.Context, kind Kind, launch map[string]string) bool {
	return f.open(ctx, kind, launch, true)
}

// open starts a flow of kind from the chooser, the list or the agents
// screen; door says whether a door asked for it.
func (f *Flow) open(ctx context.Context, kind Kind, launch map[string]string, door bool) bool {
	f.mu.Lock()
	if f.kind != Choose && ((f.kind != Agents && f.kind != Servers) || (door && f.acting)) {
		f.mu.Unlock()
		return false
	}
	f.begin(kind, launch)
	f.door = door
	f.mu.Unlock()
	if kind == Synology {
		f.detectPublicIP(ctx)
		return true
	}
	f.show()
	return true
}

// Start reads the local facts the first screen needs and shows it: the SSH
// keys, for the Synology flow the public address, and for the list its
// rows, whose probe it starts in the background.
func (f *Flow) Start(ctx context.Context) {
	f.mu.Lock()
	f.keys = f.a.SSHKeys(ctx)
	kind := f.kind
	f.mu.Unlock()
	switch kind {
	case Synology:
		f.detectPublicIP(ctx)
		return
	case Servers:
		if f.List != nil {
			f.showServers(ctx, "", "")
			return
		}
	}
	f.show()
}

// Wait blocks until every background operation the flow started has ended.
// Tests use it; the binary waits on the window instead.
func (f *Flow) Wait() { f.wg.Wait() }

// Busy reports whether an install, a rescue or an uninstall is running, or
// an action from the page or a blocking call (such as listing the agents
// or applying an agent change) is, during which the wizard must stay up
// whether or not a page is connected.
func (f *Flow) Busy() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.installing || f.rescuing || f.removing || f.busyText != "" || f.acting
}

func (f *Flow) Finished() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.finished
}

// Current is the screen as it stands, for a page that (re)connects.
func (f *Flow) Current() Screen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.render()
}

// SetUpdate records a newer release of Server Management and shows it on the
// screen currently up; every later screen carries it too, across any flow
// begun afterward. With install set the banner offers Update now, which
// runs it (updateNow) on the screens outside a run; without, it offers
// only its download link.
func (f *Flow) SetUpdate(n UpdateNotice, install Installer) {
	f.mu.Lock()
	f.update = &n
	f.installer = install
	f.mu.Unlock()
	f.show()
}

// updateSteps are the screens outside a run, where nothing unsaved is on
// screen and no sign-in is held: the only ones that offer Update now.
var updateSteps = map[string]bool{
	"choose": true, "servers": true, "agents": true, "agent-confirm": true, "agent-ready": true,
	"recover-done": true, "remove-done": true,
}

// updateAllowed reports whether Update now is offered and taken on the
// screen up: an Installer is held, the step is outside a run
// (updateSteps), nothing runs, and no sign-in is held (the done screen's
// admin password and join code are shown once). Called with f.mu held.
func (f *Flow) updateAllowed() bool {
	return f.update != nil && f.installer != nil && updateSteps[f.step] &&
		!f.installing && !f.rescuing && !f.removing && f.installed == nil
}

// updateOffered reports whether the banner draws Update now: updateAllowed,
// and the busy lock free (UpdateFree), probed only once everything else
// allows it. Called with f.mu held.
func (f *Flow) updateOffered() bool {
	return f.updateAllowed() && (f.UpdateFree == nil || f.UpdateFree())
}

// updateNow runs the Installer SetUpdate holds on its own goroutine as a
// busy step: each progress line is the busy text. A refusal clears it and
// shows the refusal's sentence as an error notice on the screen that was
// up, and a relaunch failure (CodeRelaunchFailed) also drops the
// Installer, the release being installed already; success leaves the flow
// busy restarting, since the Installer has started the new version and
// this process is ending. On a screen where updateAllowed is false it does
// nothing.
func (f *Flow) updateNow(ctx context.Context) {
	f.mu.Lock()
	install := f.installer
	if !f.updateAllowed() {
		f.mu.Unlock()
		return
	}
	f.say("", "")
	f.busyText = "Updating Server Management…"
	f.mu.Unlock()
	f.show()
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		err := install(ctx, func(line string) {
			f.mu.Lock()
			f.busyText = line + "…"
			f.mu.Unlock()
			f.show()
		})
		f.mu.Lock()
		var ce *CodedError
		if errors.As(err, &ce) && ce.Code == CodeRelaunchFailed {
			f.installer = nil
		}
		if err != nil {
			f.busyText = ""
			f.say(err.Error(), ToneError)
		} else {
			f.busyText = "Restarting Server Management…"
		}
		f.mu.Unlock()
		f.show()
	}()
}

func (f *Flow) show() {
	f.mu.Lock()
	s := f.render()
	f.mu.Unlock()
	f.emit(s)
}

// say sets the notice and its tone; an empty text clears both.
func (f *Flow) say(text, tone string) {
	f.notice = text
	if text == "" {
		tone = ""
	}
	f.noticeTone = tone
}

// busy shows text under the actions before a blocking call; the caller
// clears busyText under the lock once the call returned.
func (f *Flow) busy(text string) {
	f.mu.Lock()
	f.busyText = text
	f.mu.Unlock()
	f.show()
}

// Act applies one action from the page. Unknown actions and actions for
// another screen are ignored: a stale page cannot move the flow. An action
// arriving while another is still running, or while the flow is busy with
// a blocking call of its own, is ignored too, so a double click runs once.
// The banner's "update-now" is taken on every screen.
func (f *Flow) Act(ctx context.Context, in Input) {
	f.mu.Lock()
	if f.acting || f.busyText != "" {
		f.mu.Unlock()
		return
	}
	f.acting = true
	step := f.step
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.acting = false
		f.mu.Unlock()
	}()
	if in.Action == "update-now" {
		f.updateNow(ctx)
		return
	}
	switch step {
	case "servers":
		f.serversAct(ctx, in)
	case "check-connect":
		f.checkAct(ctx, in)
	case "choose":
		if kind, ok := chosen[in.Action]; ok {
			f.open(ctx, kind, nil, false)
		} else if in.Action == "choose-agents" {
			f.openAgents(ctx)
		} else if in.Action == "back" && f.canGoBack() {
			f.goHome(ctx, "", "")
		}
	case "agents":
		f.agentsAct(ctx, in)
	case "add-connect":
		f.addAct(ctx, in)
	case "agent-confirm":
		f.agentConfirmAct(ctx, in)
	case "agent-ready":
		f.agentReadyAct(ctx, in)
	case "connect":
		if in.Action == "check" {
			f.check(ctx, in.Values, "domain")
		} else if in.Action == "back" && f.canGoBack() {
			f.goHome(ctx, "", "")
		}
	case "remove-connect":
		if in.Action == "check" {
			f.check(ctx, in.Values, "remove-confirm")
		} else if in.Action == "back" && f.canGoBack() {
			f.goHome(ctx, "", "")
		}
	case "remove-confirm", "remove-running", "remove-done":
		f.removeAct(ctx, step, in)
	case "domain":
		f.domainAct(ctx, in)
	case "confirm":
		f.confirmAct(ctx, in)
	case "install":
		f.installAct(ctx, in)
	case "nas-domain", "nas-install", "nas-signin":
		f.synologyAct(ctx, step, in)
	case "approve":
		f.approveAct(ctx, in)
	case "recover-connect":
		if in.Action == "list" {
			f.rescueList(ctx, in.Values)
		} else if in.Action == "back" && f.canGoBack() {
			f.goHome(ctx, "", "")
		}
	case "recover-pick", "recover-action", "recover-confirm", "recover-done":
		f.rescueAct(ctx, step, in)
	case "updates-how", "updates-signin", "updates-connect", "updates-set", "updates-code", "updates-done":
		f.updatesAct(ctx, step, in)
	case "done":
		f.doneAct(ctx, in)
	}
}

// chosen is the flow each of the welcome's actions starts; "choose-agents"
// opens the agents screen on its own. Recover and Remove are no welcome
// choice: a door opens them.
var chosen = map[string]Kind{
	"choose-setup":    Fresh,
	"choose-synology": Synology,
	"choose-add":      Add,
}

// doneAct handles the done screen. open-app hands the join link to the
// system. finish needs the saved tick, then retries a sign-out that failed
// when the done screen was made (the app signs in with the join code); a
// sign-out failing again is logged and does not keep the flow from
// finishing, and Close tries it once more.
func (f *Flow) doneAct(ctx context.Context, in Input) {
	switch in.Action {
	case "open-app":
		f.mu.Lock()
		open, link := f.OpenLink, f.joinLink
		f.mu.Unlock()
		if open == nil || link == "" {
			return
		}
		if err := open(link); err != nil {
			f.mu.Lock()
			f.say(err.Error(), ToneError)
			f.mu.Unlock()
			f.show()
		}
	case "finish":
		f.mu.Lock()
		f.saved = in.Values["saved"]
		if f.saved != "on" {
			f.errs["saved"] = "Tick this once you have saved it; it is shown only this once."
			f.mu.Unlock()
			f.show()
			return
		}
		delete(f.errs, "saved")
		f.busyText = "Signing out…"
		f.mu.Unlock()
		f.show()
		err := f.signOut(ctx)
		f.mu.Lock()
		f.busyText = ""
		if err != nil {
			f.log = append(f.log, "Signing the wizard out of the server failed: "+err.Error())
		}
		f.mu.Unlock()
		f.finishRun(ctx)
	}
}

// ---- connect ----

// check dials the box with the connect screen's values and, once it
// answers, moves the flow to next.
func (f *Flow) check(ctx context.Context, v map[string]string, next string) {
	f.mu.Lock()
	f.errs = map[string]string{}
	c := f.readConnect(v)
	if len(f.errs) > 0 {
		f.mu.Unlock()
		f.show()
		return
	}
	f.say("", "")
	f.mu.Unlock()

	f.busy("Connecting to " + c.Host + "…")
	res, err := f.a.Check(ctx, c)
	f.mu.Lock()
	f.busyText = ""
	if err != nil {
		f.placeConnectError(err)
		f.mu.Unlock()
		f.show()
		return
	}
	f.checked = &res
	f.step = next
	f.say("Connected: "+res.Uname, ToneSuccess)
	f.mu.Unlock()
	f.show()
}

// readConnect takes the connection fields' values into f.connect, with an
// error in f.errs for each field that cannot be used. Called with the lock
// held.
func (f *Flow) readConnect(v map[string]string) ConnectForm {
	c := ConnectForm{Host: strings.TrimSpace(v["host"]), User: strings.TrimSpace(v["user"]),
		Auth: v["auth"], Password: v["password"], KeyPath: strings.TrimSpace(v["key"]), KeyPassphrase: v["keyPassphrase"]}
	if c.User == "" {
		c.User = "root"
	}
	if c.Auth == "" {
		c.Auth = "password"
	}
	c.Port = 22
	if p := strings.TrimSpace(v["port"]); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			f.errs["port"] = "A port is a number from 1 to 65535."
		} else {
			c.Port = n
		}
	}
	if c.Host == "" {
		f.errs["host"] = "Enter the address you reach the box on."
	}
	switch c.Auth {
	case "password":
		if c.Password == "" {
			f.errs["password"] = "Enter the SSH password."
		}
	case "key":
		if c.KeyPath == "" {
			f.errs["key"] = "Choose a private key file."
		}
	}
	f.connect = c
	return c
}

// sshAuthError is err's coded error when it is the SSH server refusing the
// credential, else nil.
func sshAuthError(err error) *CodedError {
	var ce *CodedError
	if errors.As(err, &ce) && ce.Code == "ssh-auth" {
		return ce
	}
	return nil
}

// placeConnectError puts a dial failure on the field that caused it: a
// refused credential on the credential, anything else on the host.
func (f *Flow) placeConnectError(err error) {
	if ce := sshAuthError(err); ce != nil {
		switch f.connect.Auth {
		case "key":
			f.errs["key"] = ce.Message
		case "agent":
			f.errs["auth"] = ce.Message
		default:
			f.errs["password"] = ce.Message
		}
		return
	}
	f.errs["host"] = err.Error()
}

// ---- domain ----

func (f *Flow) domainAct(ctx context.Context, in Input) {
	v := in.Values
	switch in.Action {
	case "back", "go-connect":
		f.mu.Lock()
		if in.Action == "go-connect" && (f.installed != nil || f.installing) {
			f.mu.Unlock()
			return
		}
		f.readDomain(v)
		f.step = "connect"
		f.say("", "")
		f.mu.Unlock()
		f.show()
	case "check-name":
		f.mu.Lock()
		f.readDomain(v)
		if f.domainKind == "custom" {
			// A custom domain has nothing to ask the names service; the
			// check is its shape alone.
			if form, ok := f.domainOnly(); ok {
				f.domainHelp = form + " can be used. Its DNS records are shown during the install."
			}
			f.mu.Unlock()
			f.show()
			return
		}
		name := NormalizeName(f.nameTyped)
		if !LooksLikeAName(name) {
			f.errs["name"] = NameRule
			f.mu.Unlock()
			f.show()
			return
		}
		f.mu.Unlock()
		f.busy("Checking " + FQDN(name) + "…")
		av, err := f.a.NameAvailable(ctx, name)
		f.mu.Lock()
		f.busyText = ""
		switch {
		case err != nil:
			f.errs["name"] = err.Error()
		case av.Available:
			f.nameHelp = FQDN(name) + " is available"
		default:
			f.errs["name"] = FQDN(name) + " is taken"
		}
		f.mu.Unlock()
		f.show()
	case "install":
		f.mu.Lock()
		f.readDomain(v)
		form, ok := f.installForm()
		if !ok {
			f.mu.Unlock()
			f.show()
			return
		}
		// A server already installed for a free name whose claim found the
		// name taken only needs the new name claimed: nothing is installed,
		// so there is nothing to confirm.
		if f.installed != nil && form.FreeName && f.form.FreeName {
			f.mu.Unlock()
			if f.claimName(ctx, "") {
				f.finishInstall(ctx)
			}
			return
		}
		// Anything else installs again, which needs the SSH password.
		if f.installed != nil && f.passwordForgotten() {
			f.mu.Unlock()
			f.show()
			return
		}
		f.step = "confirm"
		f.say("", "")
		f.mu.Unlock()
		f.show()
	}
}

// readDomain takes the domain screen's values, clearing its errors.
func (f *Flow) readDomain(v map[string]string) {
	f.errs = map[string]string{}
	f.nameHelp, f.domainHelp = "", ""
	if k := v["kind"]; k == "free" || k == "custom" {
		f.domainKind = k
	}
	if d, ok := v["domain"]; ok {
		f.domainTyped = d
	}
	if n, ok := v["name"]; ok {
		f.nameTyped = n
	}
	if u, ok := v["adminUser"]; ok {
		f.adminTyped = u
	}
	if a, ok := v["autoUpdate"]; ok {
		f.autoUpdate = a
	}
	if a, ok := v["auditLog"]; ok {
		f.auditLog = a
	}
}

// domainOnly validates the custom domain field alone.
func (f *Flow) domainOnly() (string, bool) {
	d, ok := UsableDomain(f.domainTyped)
	if !ok {
		f.errs["domain"] = "Enter the domain your server will use, like share.example.com."
		return "", false
	}
	if IsManagedDomain(d) {
		f.errs["domain"] = "Choose the free HyperDrop address option for a hyperdrop.link name."
		return "", false
	}
	return d, true
}

// installForm is the run the domain screen asks for, or the field errors
// that stop it.
func (f *Flow) installForm() (InstallForm, bool) {
	form := InstallForm{ConnectForm: f.connect}
	ok := true
	user := strings.TrimSpace(f.adminTyped)
	if !ValidUsername(user) {
		f.errs["adminUser"] = UsernameRule
		ok = false
	}
	form.AdminUser = user
	form.AutoUpdate = f.autoUpdate == "on"
	form.AuditLog = f.auditLog == "on"
	if f.domainKind == "free" {
		name := NormalizeName(f.nameTyped)
		if !LooksLikeAName(name) {
			f.errs["name"] = NameRule
			return form, false
		}
		form.Domain, form.FreeName = FQDN(name), true
		return form, ok
	}
	d, good := f.domainOnly()
	if !good {
		return form, false
	}
	form.Domain = d
	return form, ok
}

// ---- confirm ----

// confirmAct handles the confirm step. The rail's go-domain and go-connect
// are refused once a server is installed or installing, like every rail
// action; Back is the step's own button and always returns to the domain.
func (f *Flow) confirmAct(ctx context.Context, in Input) {
	switch in.Action {
	case "back", "go-domain", "go-connect":
		f.mu.Lock()
		if in.Action != "back" && (f.installed != nil || f.installing) {
			f.mu.Unlock()
			return
		}
		f.step = "domain"
		if in.Action == "go-connect" {
			f.step = "connect"
		}
		f.mu.Unlock()
		f.show()
	case "install-now":
		f.mu.Lock()
		f.errs = map[string]string{}
		if f.passwordForgotten() {
			f.mu.Unlock()
			f.show()
			return
		}
		form, ok := f.installForm()
		if !ok {
			f.step = "domain"
			f.mu.Unlock()
			f.show()
			return
		}
		f.mu.Unlock()
		f.startInstall(ctx, form)
	}
}

// confirmText is the one sentence the confirm step asks the person to
// agree to.
func (f *Flow) confirmText() string {
	form, _ := f.installFormQuiet()
	as := form.Domain
	if form.FreeName {
		as += " (a free HyperDrop address)"
	}
	return fmt.Sprintf("Install HyperDrop Server on %s (user %s) as %s, with administrator %s.",
		f.connect.Host, f.connect.User, as, form.AdminUser)
}

// confirmUpdates is the confirm step's line on the new server's
// automatic-update choice.
func (f *Flow) confirmUpdates() string {
	if form, _ := f.installFormQuiet(); form.AutoUpdate {
		return "On: the server installs each new signed HyperDrop release on its own."
	}
	return "Off: an administrator installs each update from HyperDrop."
}

// confirmAuditLog is the confirm step's line on the new server's audit log
// choice, which a box that already has an administrator ignores.
func (f *Flow) confirmAuditLog() string {
	if form, _ := f.installFormQuiet(); form.AuditLog {
		return ConfirmAuditOn
	}
	return ConfirmAuditOff
}

// ConfirmAuditOn and ConfirmAuditOff are the confirm step's audit log line.
const (
	ConfirmAuditOn  = "On. A server that already has an administrator keeps its own setting."
	ConfirmAuditOff = "Off. A server that already has an administrator keeps its own setting."
)

// installFormQuiet is installForm without touching the field errors, for
// rendering.
func (f *Flow) installFormQuiet() (InstallForm, bool) {
	saved := f.errs
	f.errs = map[string]string{}
	form, ok := f.installForm()
	f.errs = saved
	return form, ok
}

// ---- rendering ----

var rail = []RailItem{
	{ID: "connect", Title: "Connect over SSH"},
	{ID: "domain", Title: "Your address"},
	{ID: "install", Title: "Install"},
	{ID: "done", Title: "Done"},
}

var recoverRail = []RailItem{
	{ID: "recover-connect", Title: "Connect over SSH"},
	{ID: "recover-pick", Title: "Account"},
	{ID: "recover-action", Title: "What to change"},
	{ID: "recover-confirm", Title: "Confirm"},
	{ID: "recover-done", Title: "Done"},
}

var removeRail = []RailItem{
	{ID: "remove-connect", Title: "Connect over SSH"},
	{ID: "remove-confirm", Title: "Confirm"},
	{ID: "remove-running", Title: "Remove"},
	{ID: "remove-done", Title: "Done"},
}

var synologyRail = []RailItem{
	{ID: "nas-domain", Title: "Your address"},
	{ID: "nas-install", Title: "Install on your NAS"},
	{ID: "nas-signin", Title: "Sign in"},
	{ID: "done", Title: "Done"},
}

// railFor marks each rail item done, current or upcoming for a step. Going
// back is offered only before anything is installed: from the domain step
// to connect, and from the confirm step to connect or the domain. The
// Synology flow's approval belongs to its sign-in step.
func (f *Flow) railFor(step string) []RailItem {
	at := step
	if at == "approve" || at == "confirm" {
		at = "install"
	}
	if f.kind == Synology && step == "approve" {
		at = "nas-signin"
	}
	if step == "updates-signin" || step == "updates-connect" {
		at = "updates-access"
	}
	if step == "updates-code" {
		at = "updates-set"
	}
	back := map[string]string{}
	if f.installed == nil && !f.installing {
		switch step {
		case "domain":
			back["connect"] = "go-connect"
		case "confirm":
			back["connect"] = "go-connect"
			back["domain"] = "go-domain"
		}
	}
	items := rail
	switch f.kind {
	case Recover:
		items = recoverRail
	case Synology:
		items = synologyRail
	case Remove:
		items = removeRail
	case Updates:
		items = updatesRail
	}
	out := make([]RailItem, len(items))
	state := "done"
	for i, r := range items {
		out[i] = r
		if r.ID == at {
			out[i].State = "current"
			state = "upcoming"
			continue
		}
		out[i].State = state
		if state == "done" {
			out[i].Action = back[r.ID]
		}
	}
	return out
}

// welcomePanel is the welcome's panel: what Server Management does.
var welcomePanel = Panel{Title: "HyperDrop Server Management",
	Text:  []string{"Installs the HyperDrop server on a machine you control, and keeps the jobs that need its login in one place."},
	Items: []string{"Installs on a Linux VPS", "Guides a Synology NAS", "Rescues an account: a new password or two-factor off", "Removes HyperDrop"}}

// agentHelp is the agent card's line when this app cannot connect an agent
// itself: the website's Server Management page carries the command to add by hand.
const agentHelp = "To connect one, copy the command on the Server Management page at gethyperdrop.com."

// welcome is the chooser's content. Called with f.mu held.
func (f *Flow) welcome() *Welcome {
	w := &Welcome{
		AgentTitle:  "Ask your AI agent",
		AgentText:   "It can do all of it: VPS, Synology, account rescue, removal.",
		AgentSafe:   "Passwords stay in this window. The AI never sees them.",
		ManualTitle: "Do it myself",
		Manual: []WelcomeChoice{
			{Action: "choose-setup", Label: "On a VPS", Sub: "Linux over SSH"},
			{Action: "choose-synology", Label: "On a Synology NAS", Sub: "Package Center guide"},
		},
		AddText:   "Already have a server?",
		AddAction: Action{ID: "choose-add", Label: "Add it here"},
	}
	if f.Connectors != nil {
		w.AgentAction = &Action{ID: "choose-agents", Label: "Connect my agent", Primary: true}
	} else {
		w.AgentHelp = agentHelp
	}
	return w
}

// agentsPanel is the panel of the agents screen and its confirmation sheet.
var agentsPanel = Panel{Title: "Connect your AI agent", Text: []string{
	"Your agent gets this app's tools: set up a VPS, guide a Synology NAS, rescue an account, remove a server.",
	"When a password is needed, this app opens its own window for you to type it. The agent sees progress, never the password."}}

// flowPanels are each wizard flow's panel title and text; the steps come
// from railFor.
var flowPanels = map[Kind]Panel{
	Fresh:    {Title: "Set up on a VPS", Text: []string{"Installs HyperDrop on a Linux server you reach over SSH."}},
	Synology: {Title: "Set up on a Synology NAS", Text: []string{"Walks you through installing the HyperDrop package from Package Center, then signs in to hand you a join code."}},
	Recover:  {Title: "Account rescue", Text: []string{"Sets a new password, turns two-factor off, or both, for any account on a server you reach over SSH: for when nobody can sign in as an administrator, or an authenticator and its recovery codes are gone."}},
	Remove:   {Title: "Remove HyperDrop", Text: []string{"Uninstalls the server over SSH. Your shares can be kept or deleted."}},
	Updates: {Title: "Automatic updates", Text: []string{"Turns a server's automatic updates on or off, signed in as an administrator or over its SSH login.",
		"With them on, the server installs each new signed HyperDrop release on its own."}},
}

// panel is the current step's panel. The list, the welcome, the agents
// screens and the one-form flows (Add existing, Check) are no wizard step
// and carry no steps.
func (f *Flow) panel() Panel {
	switch f.step {
	case "servers":
		return f.serversPanel()
	case "check-connect":
		return clonePanel(checkPanel)
	case "choose":
		return clonePanel(welcomePanel)
	case "agents", "agent-confirm", "agent-ready":
		return clonePanel(agentsPanel)
	case "add-connect":
		return clonePanel(addPanel)
	}
	p := clonePanel(flowPanels[f.kind])
	p.Steps = f.railFor(f.step)
	return p
}

// clonePanel copies a panel's slices, so a screen never aliases the
// package's panels.
func clonePanel(p Panel) Panel {
	p.Text = append([]string(nil), p.Text...)
	p.Items = append([]string(nil), p.Items...)
	return p
}

func (f *Flow) render() Screen {
	s := Screen{Screen: f.step, Flow: string(f.kind), Panel: f.panel(), Notice: f.notice,
		NoticeTone: f.noticeTone, Busy: f.busyText, Finished: f.finished}
	if f.update != nil {
		n := *f.update
		n.Install = f.updateOffered()
		s.Update = &n
	}
	switch f.step {
	case "servers":
		f.renderServers(&s)
	case "check-connect":
		f.renderCheck(&s)
	case "choose":
		s.Title = "How would you like to set up?"
		s.Welcome = f.welcome()
		if f.canGoBack() {
			s.Actions = []Action{{ID: "back", Label: "Back"}}
		}
	case "add-connect":
		f.renderAdd(&s)
	case "agents", "agent-confirm":
		f.renderAgents(&s)
	case "agent-ready":
		f.renderAgentReady(&s)
	case "nas-domain", "nas-install", "nas-signin":
		f.renderSynology(&s)
	case "remove-connect", "remove-confirm", "remove-running", "remove-done":
		f.renderRemove(&s)
	case "updates-how", "updates-signin", "updates-connect", "updates-set", "updates-code", "updates-done":
		f.renderUpdates(&s)
	case "connect":
		s.Title = "Connect over SSH"
		s.Fields = f.connectFields()
		s.Actions = append(f.backHome(), Action{ID: "check", Label: "Check connection", Primary: true, Enter: true})
	case "recover-connect", "recover-pick", "recover-action", "recover-confirm", "recover-done":
		f.renderRescue(&s)
	case "domain":
		s.Title = "Your address"
		s.Fields = append(f.addressFields(), []Field{
			{ID: "adminUser", Kind: KindText, Label: "Administrator username", Value: f.adminTyped, Error: f.errs["adminUser"],
				Help: "The first account on the server. You sign in with it in the app."},
			{ID: "autoUpdate", Kind: KindToggle, Label: AutoUpdateLabel, Value: f.autoUpdate, Help: AutoUpdateHelp},
			{ID: "auditLog", Kind: KindToggle, Label: accountrule.AuditTitle, Value: f.auditLog, Help: accountrule.AuditConfirm},
		}...)
		s.Actions = []Action{{ID: "back", Label: "Back"}, {ID: "check-name", Label: "Check availability", Enter: true},
			{ID: "install", Label: "Continue", Primary: true}}
	case "confirm":
		s.Title = "Ready to install"
		s.Fields = []Field{{ID: "summary", Kind: KindNote, Label: "", Value: f.confirmText()},
			{ID: "updates", Kind: KindNote, Label: "Automatic server updates", Value: f.confirmUpdates()},
			{ID: "auditLog", Kind: KindNote, Label: accountrule.AuditTitle, Value: f.confirmAuditLog()}}
		s.Actions = []Action{{ID: "back", Label: "Back"}, {ID: "install-now", Label: "Install now", Primary: true}}
	case "install":
		s.Title = "Install"
		s.Progress = append([]ProgressRow(nil), f.rows...)
		s.Records = append([]Record(nil), f.records...)
		s.Log = append([]string(nil), f.log...)
		if f.question != nil {
			s.Fields, s.Actions = f.questionFields()
		} else if !f.installing {
			s.Actions = []Action{{ID: "back", Label: "Back"}, {ID: "retry", Label: "Try again", Primary: true}}
		}
	case "approve":
		s.Title = "Approve your address"
		if f.claim.ApprovalURL != "" {
			// A claim awaiting approval names no fqdn, so the address comes
			// from the name the person typed.
			address := f.claim.FQDN
			if address == "" {
				address = FQDN(NormalizeName(f.nameTyped))
			}
			note := "Sign in to your HyperDrop account and approve this server for " + address + ", then come back and continue."
			if v := f.approvalValidity(); v != "" {
				note += " " + v
			}
			s.Fields = []Field{{ID: "approval", Kind: KindNote, Label: "Approval",
				Value: note, Help: f.claim.ApprovalURL}}
		}
		// The server is installed by now, so its password is shown here as
		// well as on done: a window closed during the approval must not
		// lose it.
		if f.installed != nil && f.installed.Password != "" {
			s.Reveal = []RevealItem{{Key: "password", Label: "Admin password", Value: f.installed.Password}}
			s.Sub = savePassword
		}
		retry := "I approved it"
		if f.claimCode {
			if f.claim.ApprovalURL == "" {
				s.Title = "Confirm with a new code"
				retry = "Continue"
			}
			account := "the admin account"
			if f.installed != nil && f.installed.Username != "" {
				account = f.installed.Username
			}
			s.Fields = append(s.Fields, Field{ID: "code", Kind: KindText, Label: "Authenticator code, a new one", Error: f.errs["code"],
				Help: "Claiming the address needs a fresh code from " + account + "'s authenticator app, which goes straight to your server: wait for the app to show the next one."})
		}
		s.Actions = []Action{{ID: "change-name", Label: "Choose another name"}, {ID: "retry-claim", Label: retry, Primary: true, Enter: f.claimCode}}
	case "done":
		s.Title = "Your server is ready"
		if f.signInFailed {
			s.Title = "Your server is installed"
		}
		s.Sub = savePassword
		s.Reveal = []RevealItem{{Key: "server", Label: "Server address", Value: f.installed.BaseURL}}
		if f.installed.Username != "" {
			s.Reveal = append(s.Reveal, RevealItem{Key: "login", Label: "Sign in as", Value: f.installed.Username})
		}
		s.Reveal = append(s.Reveal,
			RevealItem{Key: "password", Label: "Admin password", Value: f.installed.Password})
		s.JoinCode, s.JoinLink = f.joinCode, f.joinLink
		if f.joinCode != "" {
			s.Fields = append(s.Fields, Field{ID: "handback", Kind: KindNote, Label: "Sign in to the app",
				Value: "Open in HyperDrop fills the sign-in on this computer. On another computer, open the join link there, or sign in with the details above."})
		}
		s.Fields = append(s.Fields, Field{ID: "twofactor", Kind: KindNote, Label: "",
			Value: "HyperDrop Desktop asks you to turn on two-factor the first time you sign in."})
		s.Fields = append(s.Fields, Field{ID: "saved", Kind: KindToggle, Label: "I have saved the admin password",
			Value: f.saved, Error: f.errs["saved"]})
		if f.AppInstalled && f.joinLink != "" {
			s.Actions = append(s.Actions, Action{ID: "open-app", Label: "Open in HyperDrop"})
		}
		s.Actions = append(s.Actions, Action{ID: "finish", Label: "Finish", Primary: true})
	}
	return s
}

// AutoUpdateLabel and AutoUpdateHelp are the install's automatic-update
// toggle, off unless ticked.
const (
	AutoUpdateLabel = "Install server updates automatically"
	AutoUpdateHelp  = "The server installs each new signed HyperDrop release on its own, restarting for a moment. You can change this later in HyperDrop or Server Management."
)

// savePassword is the line under the title of a screen that reveals the
// admin password.
const savePassword = "Save the password now. It is shown only this once."

// connectFields are the SSH connection's fields, as the connect screen of
// every flow asks for them. A secret is never echoed back.
func (f *Flow) connectFields() []Field {
	return []Field{
		{ID: "host", Kind: KindText, Label: "Host", Value: f.connect.Host, Error: f.errs["host"], Help: "The IPv4 address or hostname you reach the box on."},
		{ID: "port", Kind: KindText, Label: "Port", Value: strconv.Itoa(f.connect.Port), Error: f.errs["port"]},
		{ID: "user", Kind: KindText, Label: "User", Value: f.connect.User, Help: "root, or a user with passwordless sudo."},
		{ID: "auth", Kind: KindChoice, Label: "Sign in with", Value: f.connect.Auth, Error: f.errs["auth"],
			Options: []Option{{ID: "password", Title: "Password"}, {ID: "key", Title: "Key file"}, {ID: "agent", Title: "SSH agent"}}},
		{ID: "password", Kind: KindSecret, Label: "Password", Error: f.errs["password"], When: &When{Field: "auth", Equals: "password"}},
		{ID: "key", Kind: KindPath, Label: "Private key", Value: f.connect.KeyPath, Error: f.errs["key"],
			When: &When{Field: "auth", Equals: "key"}, Suggestions: append([]string(nil), f.keys...)},
		{ID: "keyPassphrase", Kind: KindSecret, Label: "Key passphrase", When: &When{Field: "auth", Equals: "key"}, Help: "Leave empty for a key without one."},
	}
}

func (f *Flow) questionFields() ([]Field, []Action) {
	q := f.question
	if q.Kind == "totp" {
		help := ""
		if q.Retry {
			help = "That code was wrong or already used."
		}
		return []Field{{ID: "code", Kind: KindText, Label: "Authenticator code", Help: help}},
			[]Action{{ID: "answer-cancel", Label: "Cancel"}, {ID: "answer-code", Label: "Continue", Primary: true, Enter: true}}
	}
	return AdminExistsQuestion(*q)
}

// AdminExistsQuestion is what a screen asks when the box already holds an
// admin account: the note naming its admins, the note about a domain that
// would change, and the answers. Their ids are the answer actions every
// screen that asks it takes.
func AdminExistsQuestion(q Question) ([]Field, []Action) {
	text := "This server already holds HyperDrop data with an admin account"
	if len(q.Admins) > 0 {
		text += " (" + strings.Join(q.Admins, ", ") + ")"
	}
	text += ", and re-installing cannot change its password. Your shares are kept."
	fields := []Field{{ID: "existing", Kind: KindNote, Label: "", Value: text}}
	actions := []Action{{ID: "answer-cancel", Label: "Keep it as it is"}, {ID: "answer-reset", Label: "Set a new admin password", Primary: true}}
	if q.DomainChanging {
		fields = append(fields, Field{ID: "keep", Kind: KindNote, Label: "",
			Value: fmt.Sprintf("It currently serves %s. Installing a different domain would break every link already shared from it.", q.CurrentDomain)})
		actions = []Action{{ID: "answer-cancel", Label: "Keep it as it is"},
			{ID: "answer-reset-keep-domain", Label: "New password, keep " + q.CurrentDomain, Primary: true},
			{ID: "answer-reset", Label: "New password and new domain"}}
	}
	return fields, actions
}

// ---- install ----

// dnsPending is the notice once the server is up but its name does not
// resolve everywhere yet.
const dnsPending = "Installed. DNS is still spreading, which can take a few minutes; links start working on their own."

// startInstall runs the provisioning on its own goroutine and renders every
// event as it lands. The form is kept for a retry.
func (f *Flow) startInstall(ctx context.Context, form InstallForm) {
	outErr := f.signOut(ctx)
	f.mu.Lock()
	f.step = "install"
	f.installing = true
	f.say("", "")
	f.rows, f.records, f.log = nil, nil, nil
	f.signOutFailed(outErr)
	f.question = nil
	f.installed, f.claim, f.claimCode = nil, nil, false
	f.form = form
	f.mu.Unlock()
	f.show()
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		installed, err := f.a.Provision(ctx, form, f.onEvent, func(q Question) Answer { return f.askIn(ctx, q) })
		f.mu.Lock()
		f.installing = false
		f.question = nil
		// An install that succeeded without a sign-in still hands back
		// its password, which the done screen reveals; no retry is offered
		// there, since a reinstall would set another.
		var ce *CodedError
		signInFailed := errors.As(err, &ce) && ce.Code == "signin-failed" && installed.Password != ""
		if err != nil && !signInFailed {
			f.failInstall(err)
			f.mu.Unlock()
			f.show()
			return
		}
		f.installed = &installed
		f.signInFailed = signInFailed
		// The SSH secrets are not needed past a successful install: no
		// retry is offered from here on.
		f.connect.Password, f.connect.KeyPassphrase = "", ""
		f.form.Password, f.form.KeyPassphrase = "", ""
		if installed.DNSPending {
			f.say(dnsPending, ToneWarning)
		}
		if signInFailed {
			f.finishRunning("done")
			f.say(err.Error(), ToneWarning)
		}
		f.mu.Unlock()
		f.afterInstall(ctx)
	}()
}

// onEvent renders one progress event: a phase or step becomes a row (the
// previous running row done), a repeat of the running phase updates that
// row's detail instead, output goes to the log, records are kept all
// except on a free-name install (the names service creates those, not the
// person), done marks every row done.
func (f *Flow) onEvent(e Event) {
	f.mu.Lock()
	switch e.Kind {
	case "phase", "step":
		id := e.Label
		label := PhaseLabel(e.Label)
		if e.Kind == "step" {
			id = "step-" + strconv.Itoa(e.N)
			label = InstallStepLabel(e.Label)
			if label == "" {
				label = fmt.Sprintf("%d/%d %s", e.N, e.Of, e.Label)
			}
		}
		detail := ""
		if e.Kind == "phase" && e.Total > 0 {
			detail = fmt.Sprintf("%.1f MB of %.1f MB", float64(e.Done)/1e6, float64(e.Total)/1e6)
		}
		if n := len(f.rows); e.Kind == "phase" && n > 0 && f.rows[n-1].ID == id && f.rows[n-1].State == "running" {
			f.rows[n-1].Detail = detail
			break
		}
		f.startRow(id, label, detail)
	case "output":
		f.log = append(f.log, e.Line)
	case "record":
		if e.Record != nil && !f.form.FreeName {
			f.records = append(f.records, *e.Record)
		}
	case "reconnect":
		f.say("Connection lost, reconnecting. The install keeps running on the server.", ToneWarning)
	case "dns-pending":
		f.say(dnsPending, ToneWarning)
	case "done":
		f.finishRunning("done")
	}
	f.mu.Unlock()
	f.show()
}

// PhaseLabel is the row title for one of setup's phases; an unknown phase
// shows its own name.
func PhaseLabel(phase string) string {
	switch phase {
	case "connect":
		return "Connecting"
	case "upload":
		return "Uploading the server"
	case "dns-record":
		return "DNS records"
	case "dns-wait":
		return "Waiting for DNS (usually a few minutes)"
	case "cert":
		return "Waiting for the certificate (up to a minute)"
	}
	return phase
}

func (f *Flow) finishRunning(state string) {
	for i := range f.rows {
		if f.rows[i].State == "running" {
			f.rows[i].State = state
		}
	}
}

// askIn shows a question and blocks the run until the page answers it, the
// timeout elapses, or ctx ends (the window closed or the wizard is exiting):
// either of the last two answers "cancel" so a paused install never outlives
// its run.
func (f *Flow) askIn(ctx context.Context, q Question) Answer {
	ch := make(chan Answer, 1)
	f.mu.Lock()
	f.question = &q
	f.answers = ch
	f.mu.Unlock()
	f.show()
	select {
	case a := <-ch:
		f.mu.Lock()
		f.question = nil
		f.mu.Unlock()
		f.show()
		return a
	case <-ctx.Done():
		f.mu.Lock()
		f.question = nil
		f.mu.Unlock()
		return "cancel"
	case <-time.After(f.QuestionTimeout):
		f.mu.Lock()
		f.question = nil
		f.mu.Unlock()
		return "cancel"
	}
}

// failInstall marks the run failed and places the error: an SSH refusal
// goes back to the connect screen, everything else stays here with the
// error's own sentence and a retry.
func (f *Flow) failInstall(err error) {
	f.finishRunning("failed")
	if sshAuthError(err) != nil {
		f.step = "connect"
		f.errs = map[string]string{}
		f.placeConnectError(err)
		return
	}
	f.say(err.Error(), ToneError)
}

func (f *Flow) installAct(ctx context.Context, in Input) {
	f.mu.Lock()
	q, ch, installing, form := f.question, f.answers, f.installing, f.form
	f.mu.Unlock()
	if q != nil {
		var a Answer
		switch in.Action {
		case "answer-reset":
			a = "reset"
		case "answer-reset-keep-domain":
			a = "reset-keep-domain"
		case "answer-cancel":
			a = "cancel"
		case "answer-code":
			a = Answer("code:" + strings.TrimSpace(in.Values["code"]))
		default:
			return
		}
		select {
		case ch <- a:
		default:
		}
		return
	}
	if installing {
		return
	}
	switch in.Action {
	case "retry":
		f.mu.Lock()
		if f.passwordForgotten() {
			f.mu.Unlock()
			f.show()
			return
		}
		f.mu.Unlock()
		f.startInstall(ctx, form)
	case "back":
		f.mu.Lock()
		f.step = "domain"
		f.say("", "")
		f.mu.Unlock()
		f.show()
	}
}

// heldInstall is the run's install, with its in-memory sign-in, or the zero
// value before one exists.
func (f *Flow) heldInstall() Installed {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.installed == nil {
		return Installed{}
	}
	return *f.installed
}

// afterInstall continues once the server is up: a free name is claimed
// (never earlier, since the claim needs the server's identity), then the
// join code is made and the done screen shown.
func (f *Flow) afterInstall(ctx context.Context) {
	f.mu.Lock()
	// A claim needs the run's sign-in, which an install whose sign-in
	// failed does not have; an install that kept the domain the box already
	// served never installed the free name typed on the domain screen.
	free := f.form.FreeName && !f.signInFailed && !f.installed.KeptDomain
	f.mu.Unlock()
	if free {
		if !f.claimName(ctx, "") {
			return
		}
	}
	f.finishInstall(ctx)
}

// claimName claims the free name for the installed server, with code, the
// fresh authenticator code typed on the approve screen ("" when none was).
// It answers true when the name is connected; otherwise it has shown the
// approval screen, asked there for a code when the account's claim needs
// one, or returned the person to the domain screen.
func (f *Flow) claimName(ctx context.Context, code string) bool {
	f.mu.Lock()
	name := NormalizeName(f.nameTyped)
	f.mu.Unlock()
	f.busy("Claiming your address…")
	c, err := f.a.ClaimName(ctx, name, f.heldInstall(), code)
	f.mu.Lock()
	f.busyText = ""
	defer func() { f.mu.Unlock(); f.show() }()
	f.errs = map[string]string{}
	var ce *CodedError
	switch {
	case errors.As(err, &ce) && (ce.Code == "totp-required" || ce.Code == "totp-invalid"):
		f.step = "approve"
		f.claimCode = true
		f.say("", "")
		if code != "" {
			f.errs["code"] = ce.Message
		}
		if f.claim == nil {
			f.claim = &Claim{FQDN: FQDN(name)}
		}
		return false
	case err != nil:
		f.step = "approve"
		f.say(err.Error(), ToneError)
		f.claim = &Claim{FQDN: FQDN(name)}
		return false
	case c.Taken:
		f.step = f.domainStep()
		f.errs = map[string]string{"name": FQDN(name) + " was taken in the meantime. Choose another."}
		f.nameHelp = ""
		return false
	case c.Configured:
		f.claim = &c
		f.installed.BaseURL = "https://" + c.FQDN
		return true
	default:
		// A second answer awaiting approval means the person pressed
		// "I approved it" before approving; say so, or the click looks lost.
		if f.step == "approve" {
			f.say("Not approved yet. Sign in at the link, approve this server, then press the button again.", ToneWarning)
		} else {
			f.say("", "")
		}
		f.step = "approve"
		f.claim = &c
		return false
	}
}

func (f *Flow) approveAct(ctx context.Context, in Input) {
	switch in.Action {
	case "retry-claim":
		code := strings.TrimSpace(in.Values["code"])
		f.mu.Lock()
		if f.claimCode && code == "" {
			f.errs = map[string]string{"code": "Enter a new code from the authenticator app."}
			f.mu.Unlock()
			f.show()
			return
		}
		f.mu.Unlock()
		if f.claimName(ctx, code) {
			f.finishInstall(ctx)
		}
	case "change-name":
		f.mu.Lock()
		f.step = f.domainStep()
		f.say("", "")
		f.errs = map[string]string{}
		f.mu.Unlock()
		f.show()
	}
}

// finishInstall makes the join code from the install, signs the run out,
// since the done screen needs only the password and the join code, and
// shows the done screen. A run that reported no login signed in as the
// administrator the form named. A failed sign-out is logged and tried
// again by Finish and by Close.
func (f *Flow) finishInstall(ctx context.Context) {
	f.mu.Lock()
	server, user, pw := f.installed.BaseURL, f.installed.Username, f.installed.Password
	if user == "" {
		user = f.form.AdminUser
	}
	f.busyText = "Preparing your join code…"
	f.mu.Unlock()
	f.show()
	code, link, err := f.a.JoinCode(ctx, server, user, pw)
	outErr := f.signOut(ctx)
	f.mu.Lock()
	f.busyText = ""
	f.signOutFailed(outErr)
	f.joinCode, f.joinLink = code, link
	if err != nil {
		f.joinCode, f.joinLink = "", ""
		f.say(joinCodeFailed, ToneWarning)
	}
	f.step = "done"
	f.errs = map[string]string{}
	f.mu.Unlock()
	f.show()
}

// signOut revokes the run's sign-in. The token is dropped only once the
// server accepted the sign-out, so a failed one is tried again by the next
// call (Close, on exit); after a success later calls do nothing. Called
// without f.mu held.
func (f *Flow) signOut(ctx context.Context) error {
	f.outMu.Lock()
	defer f.outMu.Unlock()
	f.mu.Lock()
	if f.installed == nil || f.installed.Token == "" {
		f.mu.Unlock()
		return nil
	}
	in := *f.installed
	f.mu.Unlock()
	if err := f.a.SignOut(ctx, in); err != nil {
		return err
	}
	f.mu.Lock()
	if f.installed != nil && f.installed.Token == in.Token {
		f.installed.Token = ""
	}
	f.mu.Unlock()
	return nil
}

// Close signs out a sign-in the flow still holds, including one whose
// earlier sign-out failed and one a replaced run left behind; the wizard
// calls it on exit, so a window closed during a claim leaves no live token
// behind. It answers the first sign-out failure, which nobody sees on the
// page once the window is gone.
func (f *Flow) Close(ctx context.Context) error {
	err := f.signOut(ctx)
	f.mu.Lock()
	f.signOutFailed(err)
	orphans := f.orphans
	f.orphans = nil
	f.mu.Unlock()
	for _, in := range orphans {
		if oerr := f.a.SignOut(ctx, in); oerr != nil && err == nil {
			err = oerr
		}
	}
	return err
}

// signOutFailed logs a failed sign-out; a nil err logs nothing. Called with
// f.mu held.
func (f *Flow) signOutFailed(err error) {
	if err != nil {
		f.log = append(f.log, "Signing Server Management out of the server failed: "+err.Error())
	}
}

// joinCodeFailed is the done screen's notice when no join code could be
// made.
const joinCodeFailed = "The join code could not be made; type the address, login and password into HyperDrop instead."

// ---- synology ----

// domainStep is the step a flow chooses its address on.
func (f *Flow) domainStep() string {
	if f.kind == Synology {
		return "nas-domain"
	}
	return "domain"
}

// detectPublicIP fills the public address field from the names service's
// view of this network. A failure leaves the field empty and asks for it.
func (f *Flow) detectPublicIP(ctx context.Context) {
	f.busy("Detecting your public address…")
	ip, err := f.a.PublicIP(ctx)
	f.mu.Lock()
	f.busyText = ""
	if err != nil || ip == "" {
		f.ipHelp = "Enter the public IPv4 your router shows."
	} else {
		f.publicIP, f.ipHelp = ip, ""
	}
	f.mu.Unlock()
	f.show()
}

// readPublicIP takes the public address field's value. Called with the lock
// held.
func (f *Flow) readPublicIP(v map[string]string) {
	if p, ok := v["publicIP"]; ok {
		f.publicIP = strings.TrimSpace(p)
	}
}

// isIPv4 says whether s is a dotted IPv4 address.
func isIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil && !strings.Contains(s, ":")
}

// synologyAct handles the Synology flow's own steps: the address, the
// install guide and the sign-in. The sign-in is held in memory; a free name
// is claimed after it, and the done screen follows.
func (f *Flow) synologyAct(ctx context.Context, step string, in Input) {
	v := in.Values
	switch step + " " + in.Action {
	case "nas-domain back":
		if f.canGoBack() {
			f.goHome(ctx, "", "")
		}
	case "nas-domain check-name":
		f.mu.Lock()
		f.readPublicIP(v)
		f.mu.Unlock()
		f.domainAct(ctx, in)
	case "nas-domain continue":
		f.mu.Lock()
		f.readDomain(v)
		f.readPublicIP(v)
		form, ok := f.installForm()
		if !isIPv4(f.publicIP) {
			f.errs["publicIP"] = "Enter a public IPv4 address."
			ok = false
		}
		if ok {
			f.form = InstallForm{Domain: form.Domain, FreeName: form.FreeName, AdminUser: form.AdminUser}
			f.nasDomain = form.Domain
			f.step = "nas-install"
			f.say("", "")
		}
		f.mu.Unlock()
		f.show()
	case "nas-install back":
		f.mu.Lock()
		f.step = "nas-domain"
		f.errs = map[string]string{}
		f.mu.Unlock()
		f.show()
	case "nas-install continue":
		f.mu.Lock()
		host := f.nasDomain
		if f.form.FreeName {
			host = f.publicIP
		}
		f.signinServer = "https://" + host
		f.signinUser = f.form.AdminUser
		f.errs = map[string]string{}
		f.step = "nas-signin"
		f.mu.Unlock()
		f.show()
	case "nas-signin back":
		f.mu.Lock()
		f.readSignIn(v)
		f.errs = map[string]string{}
		f.say("", "")
		f.step = "nas-install"
		f.mu.Unlock()
		f.show()
	case "nas-signin sign-in":
		f.signIn(ctx, v)
	}
}

// readSignIn takes the sign-in screen's server and user. Called with the
// lock held.
func (f *Flow) readSignIn(v map[string]string) {
	if s, ok := v["server"]; ok {
		f.signinServer = strings.TrimSpace(s)
	}
	if u, ok := v["user"]; ok {
		f.signinUser = strings.TrimSpace(u)
	}
}

// signIn validates the sign-in screen and connects on its own goroutine.
// On success the typed password becomes the one the done screen reveals,
// a free name is claimed, and the join code is made. A refused password
// lands on the password field; any other failure is a notice.
func (f *Flow) signIn(ctx context.Context, v map[string]string) {
	f.mu.Lock()
	f.errs = map[string]string{}
	f.readSignIn(v)
	password := v["password"]
	switch {
	case f.signinServer == "":
		f.errs["server"] = "Enter the address your NAS answers on."
	case !strings.HasPrefix(strings.ToLower(f.signinServer), "https://"):
		// The admin password crosses this connection, so only HTTPS is
		// signed in over.
		f.errs["server"] = "Enter the address starting with https://, which your NAS answers on once its certificate is issued."
	}
	if f.signinUser == "" {
		f.errs["user"] = "Enter the administrator username."
	}
	if password == "" {
		f.errs["password"] = "Enter the admin password you chose in the install wizard."
	}
	if len(f.errs) > 0 {
		f.mu.Unlock()
		f.show()
		return
	}
	server, user := f.signinServer, f.signinUser
	f.say("", "")
	f.busyText = "Signing in to " + server + "…"
	f.mu.Unlock()
	f.show()
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		installed, err := f.a.SignIn(ctx, server, user, password)
		// A successful sign-in replaces any earlier one, which is revoked
		// here so no live token is left that the flow does not hold.
		var outErr error
		if err == nil {
			outErr = f.signOut(ctx)
		}
		f.mu.Lock()
		f.busyText = ""
		f.signOutFailed(outErr)
		if err != nil {
			var ce *CodedError
			if errors.As(err, &ce) && ce.Code == "" && strings.Contains(ce.Message, "invalid username or password") {
				f.errs["password"] = ce.Message
			} else {
				f.say(err.Error(), ToneError)
			}
			f.mu.Unlock()
			f.show()
			return
		}
		f.installed = &installed
		free := f.form.FreeName
		f.mu.Unlock()
		if free && !f.claimName(ctx, "") {
			return
		}
		f.finishInstall(ctx)
	}()
}

// addressFields are the domain screens' address choice: a domain the person
// owns or a free name.
func (f *Flow) addressFields() []Field {
	domainHelp := "The full name links will use, like share.example.com."
	if f.domainHelp != "" {
		domainHelp = f.domainHelp
	}
	return []Field{
		{ID: "kind", Kind: KindChoice, Label: "Address", Value: f.domainKind,
			Options: []Option{{ID: "custom", Title: "A domain I own"}, {ID: "free", Title: "A free HyperDrop address"}}},
		{ID: "domain", Kind: KindText, Label: "Domain", Value: f.domainTyped, Error: f.errs["domain"],
			Help: domainHelp, When: &When{Field: "kind", Equals: "custom"}},
		{ID: "name", Kind: KindText, Label: "Name", Value: f.nameTyped, Error: f.errs["name"], Help: f.nameFieldHelp(),
			When: &When{Field: "kind", Equals: "free"}},
	}
}

// renderSynology draws the Synology flow's own steps.
func (f *Flow) renderSynology(s *Screen) {
	switch f.step {
	case "nas-domain":
		s.Title = "Your address"
		ipHelp := "Your router's public IPv4, detected; correct it if wrong."
		if f.ipHelp != "" {
			ipHelp = f.ipHelp
		}
		s.Fields = append(f.addressFields(), []Field{
			{ID: "publicIP", Kind: KindText, Label: "Public IPv4", Value: f.publicIP, Error: f.errs["publicIP"], Help: ipHelp},
			{ID: "adminUser", Kind: KindText, Label: "Admin username", Value: f.adminTyped, Error: f.errs["adminUser"],
				Help: "The Admin username you type into the NAS's install wizard. You sign in with it next."},
		}...)
		s.Actions = append(f.backHome(), Action{ID: "check-name", Label: "Check availability", Enter: true},
			Action{ID: "continue", Label: "Continue", Primary: true})
	case "nas-install":
		s.Title = "Install on your NAS"
		name := ""
		if f.form.FreeName {
			name = NormalizeName(f.nameTyped)
		} else {
			// The page heads the records with what to do with them.
			s.Records = SynologyRecords(f.nasDomain, f.publicIP)
		}
		s.Fields = append(s.Fields,
			Field{ID: "dsm", Kind: KindNote, Label: "Install the package", Value: SynologyDSMNote},
			Field{ID: "download", Kind: KindLink, Label: "Step by step, with the packages", Value: SynologyInstallStepsURL},
			Field{ID: "refused", Kind: KindLink, Label: "Package Center refuses the package?", Value: SynologyRefusedURL},
			Field{ID: "wizard", Kind: KindNote, Label: "In the install wizard",
				Value: SynologyWizardSummary(f.form.AdminUser, f.nasDomain, name)})
		if name != "" {
			s.Fields = append(s.Fields, Field{ID: "reserve", Kind: KindNote, Label: "",
				Value: "Typing " + name + " into the wizard does not reserve it: the name is registered when the package starts."})
		}
		s.Fields = append(s.Fields,
			Field{ID: "forwards", Kind: KindCode, Label: "On your router, forward",
				Value: strings.Join(SynologyForwardRules(SynologyHTTPPort, SynologyHTTPSPort, name != ""), "\n"),
				Help:  SynologyForwardHelp},
			Field{ID: "folders", Kind: KindNote, Label: "Folders already on the NAS", Value: SynologyLinkedFolderHint})
		s.Actions = []Action{{ID: "back", Label: "Back"}, {ID: "continue", Label: "Continue", Primary: true}}
	case "nas-signin":
		s.Title = "Sign in"
		serverHelp := "The address your NAS answers on."
		if f.form.FreeName {
			serverHelp = "Until the name is registered, sign in through your router's public IPv4. HyperDrop obtains a certificate for it once ports 80 and 443 are forwarded, which can take a few minutes."
		}
		s.Fields = []Field{
			{ID: "server", Kind: KindText, Label: "Server", Value: f.signinServer, Error: f.errs["server"], Help: serverHelp},
			{ID: "user", Kind: KindText, Label: "Admin username", Value: f.signinUser, Error: f.errs["user"]},
			{ID: "password", Kind: KindSecret, Label: "Admin password", Error: f.errs["password"],
				Help: "The password you chose in the install wizard."},
		}
		s.Actions = []Action{{ID: "back", Label: "Back"}, {ID: "sign-in", Label: "Sign in", Primary: true, Enter: true}}
	}
}

// startRow marks the running row done and adds a new running row. Called
// with f.mu held.
func (f *Flow) startRow(id, label, detail string) {
	f.finishRunning("done")
	f.rows = append(f.rows, ProgressRow{ID: id, Label: label, State: "running", Detail: detail})
}

// stepRows draws each step event of an SSH run as a row titled by label,
// the previous running row done.
func (f *Flow) stepRows(label func(string) string) func(Event) {
	return func(e Event) {
		if e.Kind != "step" {
			return
		}
		f.mu.Lock()
		f.startRow("step-"+strconv.Itoa(e.N), label(e.Label), "")
		f.mu.Unlock()
		f.show()
	}
}

// ---- remove ----

// removeAct handles the Remove flow past its connect screen. remove-now
// needs the host typed back exactly; the uninstall then runs with the
// connection the check accepted, and a failed run offers retry with the
// same form or back to the confirm screen.
func (f *Flow) removeAct(ctx context.Context, step string, in Input) {
	f.mu.Lock()
	switch {
	case step == "remove-confirm" && in.Action == "back":
		f.step = "remove-connect"
		f.errs = map[string]string{}
		f.say("", "")
	case step == "remove-confirm" && in.Action == "remove-now":
		f.purge = in.Values["purge"]
		f.confirmHost = strings.TrimSpace(in.Values["confirmHost"])
		f.errs = map[string]string{}
		if f.confirmHost != f.connect.Host {
			f.errs["confirmHost"] = "Type " + f.connect.Host + " exactly to confirm."
			break
		}
		f.mu.Unlock()
		f.removeStart(ctx)
		return
	case step == "remove-running" && !f.removing && in.Action == "back":
		f.step = "remove-confirm"
		f.rows = nil
		f.say("", "")
	case step == "remove-running" && !f.removing && in.Action == "retry":
		f.mu.Unlock()
		f.removeStart(ctx)
		return
	case step == "remove-done" && in.Action == "finish":
		f.mu.Unlock()
		f.finishRun(ctx)
		return
	default:
		f.mu.Unlock()
		return
	}
	f.mu.Unlock()
	f.show()
}

// removeStart runs the uninstall on its own goroutine, drawing each of its
// steps as a row. The screen stays busy until it ends: on success the done
// screen follows and the SSH secrets are dropped; on failure the notice
// says why and the running screen offers retry.
func (f *Flow) removeStart(ctx context.Context) {
	f.mu.Lock()
	c, purge := f.connect, f.purge == "on"
	f.step = "remove-running"
	f.say("", "")
	f.rows = nil
	f.removing = true
	f.busyText = "Removing HyperDrop from " + c.Host + "…"
	f.mu.Unlock()
	f.show()
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		err := f.a.Uninstall(ctx, c, purge, f.stepRows(RemoveStepLabel))
		f.mu.Lock()
		f.removing = false
		f.busyText = ""
		if err != nil {
			f.finishRunning("failed")
			f.say(err.Error(), ToneError)
			f.mu.Unlock()
			f.show()
			return
		}
		f.finishRunning("done")
		f.connect.Password, f.connect.KeyPassphrase = "", ""
		f.step = "remove-done"
		f.mu.Unlock()
		f.show()
	}()
}

// renderRemove draws the Remove flow's screens.
func (f *Flow) renderRemove(s *Screen) {
	host := f.connect.Host
	switch f.step {
	case "remove-connect":
		s.Title = "Remove HyperDrop from a server"
		s.Fields = append(f.connectFields(), Field{ID: "remove-nas", Kind: KindNote, Label: "On a Synology NAS",
			Value: "Remove it in Package Center instead: Installed, HyperDrop, Uninstall. Shares and settings are kept unless you tick the delete box in the uninstall wizard."})
		s.Actions = append(f.backHome(), Action{ID: "check", Label: "Check connection", Primary: true, Enter: true})
	case "remove-confirm":
		s.Title = "Remove HyperDrop from " + host
		s.Fields = []Field{
			{ID: "deleted", Kind: KindNote, Label: "",
				Value: "This removes from " + host + ": the HyperDrop service and its update units, the server program, and its configuration."},
			{ID: "kept", Kind: KindNote, Label: "",
				Value: "Kept: the DNS records, a free HyperDrop name (release it from your account page), the box's own login, and the data directory unless you tick the box below."},
			{ID: "purge", Kind: KindToggle, Label: "Delete every share and the service user", Value: f.purge},
			{ID: "confirmHost", Kind: KindText, Label: "Type the host name to confirm", Value: f.confirmHost,
				Error: f.errs["confirmHost"]},
		}
		s.Actions = []Action{{ID: "back", Label: "Back"}, {ID: "remove-now", Label: "Remove HyperDrop", Primary: true}}
	case "remove-running":
		s.Title = "Removing HyperDrop"
		s.Progress = append([]ProgressRow(nil), f.rows...)
		if !f.removing {
			s.Actions = []Action{{ID: "back", Label: "Back"}, {ID: "retry", Label: "Try again", Primary: true}}
		}
	case "remove-done":
		s.Title = "HyperDrop is removed"
		result := "HyperDrop is removed from " + host + ". Its data directory is kept for a later install."
		if f.purge == "on" {
			result = "HyperDrop is removed from " + host + ". Its data directory and service user are deleted."
		}
		s.Fields = []Field{
			{ID: "result", Kind: KindNote, Label: "", Value: result},
			{ID: "forget", Kind: KindNote, Label: "", Value: "In HyperDrop Desktop, forget the server under Settings, Servers."},
		}
		s.Progress = append([]ProgressRow(nil), f.rows...)
		s.Actions = []Action{{ID: "finish", Label: "Done", Primary: true}}
	}
}

// RemoveStepLabel is the row title for one of the uninstall's steps; an
// unknown step shows its own name.
func RemoveStepLabel(step string) string {
	switch step {
	case "connect":
		return "Connecting over SSH"
	case "remove":
		return "Removing HyperDrop"
	}
	return step
}

// approvalValidity says how long the approval link still works, or nothing
// when the names service named no expiry.
func (f *Flow) approvalValidity() string {
	if f.claim == nil || f.claim.ApprovalExpires.IsZero() {
		return ""
	}
	left := f.claim.ApprovalExpires.Sub(f.now()).Round(time.Minute)
	if left <= 0 {
		return "The link has expired; press the button to get a new one."
	}
	if left < 2*time.Minute {
		return "The link is valid for about a minute."
	}
	return fmt.Sprintf("The link is valid for about %d minutes.", int(left/time.Minute))
}

// passwordForgotten sends a reinstall back to the connect step when the SSH
// password is gone: the wizard forgets it once an install succeeds, and a
// later reinstall (a different domain after a free name) needs it again.
// It reports whether it moved the flow. Called with f.mu held.
func (f *Flow) passwordForgotten() bool {
	if f.connect.Auth != "password" || f.connect.Password != "" {
		return false
	}
	f.step = "connect"
	f.errs = map[string]string{"password": "Enter the SSH password again: the wizard forgets it once an install succeeds."}
	f.say("", "")
	return true
}

// nameFieldHelp is the availability answer once one exists, else what the
// field is for.
func (f *Flow) nameFieldHelp() string {
	if f.nameHelp != "" {
		return f.nameHelp
	}
	return "The part before .hyperdrop.link, like myname."
}

// InstallStepLabel is the sentence for one of provision.sh's steps, or
// empty for a step this flow does not know.
func InstallStepLabel(step string) string {
	switch step {
	case "uninstall":
		return "Removing the previous install"
	case "preflight":
		return "Checking the box"
	case "install":
		return "Installing the server"
	case "schema":
		return "Preparing the data directory"
	case "service":
		return "Starting the service"
	case "health":
		return "Checking it answers"
	}
	return ""
}

// ResetStepLabel is the row title for one of the second-factor reset's
// steps; an unknown step shows its own name.
func ResetStepLabel(step string) string {
	switch step {
	case "connect":
		return "Connecting over SSH"
	case "stop":
		return "Pausing the server"
	case "edit":
		return "Removing the second factor"
	case "start":
		return "Starting the server again"
	case "verify":
		return "Checking it came back"
	}
	return step
}
