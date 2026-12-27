// Package jobs runs Server Management's agent jobs: an install, an account
// rescue, a two-factor reset or a removal an MCP client started, which
// waits for what only a person gives (the SSH password, the rescue's
// account, new password and confirmation, the removal's confirmation, a
// question's answer, a free name's approval, saving the credentials) in the
// job's own
// Server Management window. A job's State is what the agent reads and never holds
// a secret; every secret the job is handed or shows lives in unexported
// fields and is dropped when the job ends, and every string that enters the
// job's log, steps, error, result or next sentence has each secret the job
// holds replaced by "[hidden]" (Job.scrub).
package jobs

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"hyperdrop/core/provision"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/serve"
)

// Kind is what a job does.
type Kind string

const (
	KindInstall        Kind = "install"
	KindResetTwoFactor Kind = "reset-2fa"
	KindRemove         Kind = "remove"
	// KindRescueAccount sets an account's password, turns its second
	// factor off, or both, over SSH; the person picks the account and what
	// to change, types the new password and confirms, in the window.
	KindRescueAccount Kind = "rescue-account"
	// KindConfirmIdentity checks a listed server over SSH and records the
	// identity it reports; when the box presents a new SSH host key, the
	// person trusts it in the window first.
	KindConfirmIdentity Kind = "confirm-identity"
)

// Waiting names what a job needs from the person; empty while it runs.
type Waiting string

const (
	WaitPassword    Waiting = "password"
	WaitConfirm     Waiting = "confirm"
	WaitQuestion    Waiting = "question"
	WaitApproval    Waiting = "approval"
	WaitCredentials Waiting = "credentials"
	// WaitHostKey is a box presenting a new SSH host key, which only the
	// person trusts, on the page.
	WaitHostKey Waiting = "host-key"
	// WaitRescue is an account rescue's three screens: the person picks the
	// account, chooses what to change (typing a new password twice) and
	// confirms, on the page.
	WaitRescue Waiting = "rescue"
)

// The statuses a job reports.
const (
	StatusRunning   = "running"
	StatusWaiting   = "waiting"
	StatusDone      = "done"
	StatusFailed    = "failed"
	StatusCancelled = "cancelled"
)

// The actions the job's page sends through Act.
const (
	// ActPassword carries "password" and "keyPassphrase".
	ActPassword = "password"
	// ActConfirm confirms a removal, carrying "confirmHost", the host the
	// person typed, or a two-factor reset or an account rescue's
	// confirmation screen, carrying nothing.
	ActConfirm = "confirm"
	// The admin-exists question's answers, as the wizard names them.
	ActAnswerReset           = "answer-reset"
	ActAnswerResetKeepDomain = "answer-reset-keep-domain"
	ActAnswerCancel          = "answer-cancel"
	// ActAnswerCode carries "code", a totp question's authenticator code.
	ActAnswerCode = "answer-code"
	// ActApproved is "I approved it" on the approval screen.
	ActApproved = "approved"
	// ActSaved is Done on the credentials screen; it carries "saved", the
	// "I have saved" toggle, which must be "on".
	ActSaved = "saved"
	// ActOpenApp hands the join link to HyperDrop on the credentials
	// screen.
	ActOpenApp = "open-app"
	// ActCancel cancels the job.
	ActCancel = "cancel"
	// ActTrustHostKey trusts the new SSH host key the page shows.
	ActTrustHostKey = "trust-host-key"
	// ActRescueNext moves an account rescue from the pick screen (carrying
	// "account") to the action screen, and from the action screen (carrying
	// flow.ReadRescueChoice's values) to the confirmation, which ActConfirm
	// answers. ActRescueBack goes back one screen.
	ActRescueNext = "rescue-next"
	ActRescueBack = "rescue-back"
)

const (
	// logLines is how many output lines State keeps.
	logLines = 50
	// approvalWait is how long a free name's approval is awaited when the
	// names service named no expiry for its link.
	approvalWait = 15 * time.Minute
)

// ErrCancelled is what a wait answers once the job is cancelled, by Cancel,
// by the page, by the agent or by the Manager's context ending. A runner
// returning it ends its job cancelled.
var ErrCancelled = &flow.CodedError{Code: "cancelled", Message: "the job was cancelled"}

// errInternal is the failure of a job whose runner panicked. It names
// nothing from the panic, which may carry anything the runner held.
var errInternal = &flow.CodedError{Code: "internal", Message: "the job stopped on an internal error in Server Management"}

// Step is one row of a job's progress.
type Step struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	State string `json:"state"` // pending | running | done | failed
}

// State is a job's public snapshot: never a secret.
type State struct {
	ID       string           `json:"id"`
	Kind     Kind             `json:"kind"`
	Host     string           `json:"host"`
	Status   string           `json:"status"` // "running", "waiting", "done", "failed", "cancelled"
	Waiting  Waiting          `json:"waiting,omitempty"`
	Question *flow.Question   `json:"question,omitempty"` // admin-exists only; never totp
	Steps    []Step           `json:"steps"`
	Log      []string         `json:"log,omitempty"`    // the last 50 output lines
	Result   map[string]any   `json:"result,omitempty"` // non-secret results only
	Error    *flow.CodedError `json:"error,omitempty"`
	Agent    string           `json:"agent,omitempty"` // the MCP client's name and version
	Window   string           `json:"window"`          // "none" until a page has connected, then "open" or "closed"
	Next     string           `json:"next,omitempty"`  // one sentence for the agent to relay
}

// Check refuses, with bad-params, the Params a job of kind could not run
// on, before any job is started: an install takes exactly one of a domain
// and a well-formed free name, a two-factor reset takes an account, and an
// account rescue an account name its commands may carry, when it names one.
func (p Params) Check(kind Kind) error {
	switch kind {
	case KindInstall:
		_, _, err := installForm(p)
		return err
	case KindResetTwoFactor:
		if strings.TrimSpace(p.Account) == "" {
			return badParams("a two-factor reset needs the account to reset")
		}
	case KindRescueAccount:
		if a := strings.TrimSpace(p.Account); a != "" && !provision.ValidAccountName(a) {
			return badParams("an account name holds only letters, digits, dots, underscores and hyphens")
		}
	}
	return nil
}

// Params carries a job's inputs beyond the SSH connection.
type Params struct {
	// Domain is the domain an install serves, or empty for a free name.
	Domain string
	// FreeName is the <name> of <name>.hyperdrop.link an install claims.
	FreeName   string
	AdminUser  string
	ResetAdmin bool
	// AutoUpdateOff is an install's choice that a new server leaves each
	// release for an administrator to install; false has it install each one
	// on its own, the default.
	AutoUpdateOff bool
	// AuditLogOff is an install's choice of no audit log on a new server;
	// false keeps the log, the default. No MCP tool sets it: only the
	// person's command line does, and an agent's install takes the choice
	// from the person's confirmation on the page.
	AuditLogOff bool
	// Account is the account a two-factor reset acts on, and the account an
	// account rescue proposes (the person picks the one it acts on).
	Account string
	// SetPassword and ClearTwoFactor are what an account rescue proposes to
	// change; the person decides on the page.
	SetPassword    bool
	ClearTwoFactor bool
	// Purge makes a removal also delete the data directory and the service
	// user.
	Purge bool
	// PersonStarted marks an install the person typed at Server
	// Management's command line. Every other install, an agent's, waits for
	// the person to confirm it on the page before it does anything. The MCP
	// server never sets it.
	PersonStarted bool
}

// Credentials is what a finished install reveals on the page once: the
// server, its admin account and password, and the join code with its
// hyperdrop:// link. Every field but Server and AdminUser is a secret.
type Credentials struct {
	Server    string
	AdminUser string
	Password  string
	JoinCode  string
	JoinLink  string
}

// Clock is the time a job reads and waits on; tests pass a fake.
type Clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time                         { return time.Now() }
func (systemClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// RunFunc is a job's work: it runs on its own goroutine with a context that
// ends when the job is cancelled, calls the job's waits for what the person
// gives, and reports through the job's setters. A nil return ends the job
// done (failed when SetError was called); an error ends it failed, or
// cancelled when the job's context has ended.
type RunFunc func(ctx context.Context, j *Job) error

// reply is what the page or the agent hands a wait.
type reply struct {
	password   string
	passphrase string
	answer     flow.Answer
	yes        bool
	timedOut   bool
	// cancelled ends a credentials wait, which the job's own context does
	// not end.
	cancelled bool
	// rescue is the account rescue the person confirmed.
	rescue flow.RescueRequest
	// auditLog is the audit log choice an agent's install was confirmed
	// with.
	auditLog bool
}

// pending is the wait a job is in: what it waits for and where the reply
// goes.
type pending struct {
	kind           Waiting
	needPassphrase bool
	host           string
	// account is the account a two-factor reset's confirmation names;
	// empty for a removal's, which is confirmed by typing host.
	account string
	// install is the address an agent's install would serve, on that
	// install's confirmation; empty on every other.
	install string
	// auditLog is that confirmation's audit log toggle, "on" or "".
	auditLog string
	// recorded and presented are a host key wait's recorded key and the
	// key the box presented; the page shows them and State never does.
	recorded, presented string
	question            flow.Question
	approvalURL         string
	// rescue is an account rescue's screens.
	rescue  *rescueWait
	replies chan reply
}

// rescueWait is an account rescue's state on the page: the list, the
// screen it shows ("pick", "action" or "confirm"), the pick screen's choice
// and the name typed for another account, the account picked, the action
// screen's toggles ("on" or ""), the new password once the action screen
// took it (a secret, never on State), and the refusals by field.
type rescueWait struct {
	list           flow.AccountList
	stage          string
	account        string
	other          string
	picked         flow.RescueAccount
	setPassword    string
	clearTwoFactor string
	password       string
	errs           map[string]string
}

// Job is one agent job. Its exported methods are safe for concurrent use.
type Job struct {
	id           string
	kind         Kind
	agent        string
	params       Params
	clock        Clock
	configDir    string
	openLink     func(string) error
	appInstalled bool
	onWait       func(*Job)
	// parent is the Manager's context; ctx is the job's, which Cancel ends.
	parent context.Context
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	// pushMu orders the screens pushed to the page, so the last one pushed
	// is never older than the last change.
	pushMu sync.Mutex

	mu               sync.Mutex
	target           flow.ConnectForm // holds secrets until the job ends
	status           string           // what State reports
	final            string           // the end status, published to status once the job has let go of its target
	declined         bool             // a question was answered cancel
	wait             *pending
	steps            []Step
	log              []string
	result           map[string]any
	err              *flow.CodedError
	next             string
	notice           string
	hostKey          string
	page             *serve.Server // nil until Serve
	pageURL          string        // the page URL with the newest one-time token
	pageEnded        bool          // the job ended and its page closed
	approvalDeadline time.Time
	creds            Credentials // secret: revealed on the page until saved
	// secrets are every secret value the job holds or its run noted (the
	// SSH password and passphrase, a TOTP code, the admin password, the
	// session token, the join code), which scrub hides; dropped at finish.
	secrets []string
}

// hiddenText replaces a secret in the job's public state.
const hiddenText = "[hidden]"

// NoteSecret adds s to the secrets the job hides from its public state,
// and hides it in what the state already holds. An empty s is ignored. A
// job's run context carries it (flow.NoteSecret).
func (j *Job) NoteSecret(s string) {
	j.mu.Lock()
	changed := j.noteSecret(s)
	j.mu.Unlock()
	if changed {
		j.changed()
	}
}

// noteSecret is NoteSecret with j.mu held; it reports whether the state
// changed.
func (j *Job) noteSecret(s string) bool {
	if s == "" {
		return false
	}
	for _, have := range j.secrets {
		if have == s {
			return false
		}
	}
	j.secrets = append(j.secrets, s)
	// Longer secrets go first, so one that contains another is hidden
	// whole.
	sort.Slice(j.secrets, func(a, b int) bool { return len(j.secrets[a]) > len(j.secrets[b]) })
	for i := range j.log {
		j.log[i] = j.scrub(j.log[i])
	}
	for i := range j.steps {
		j.steps[i].ID, j.steps[i].Label = j.scrub(j.steps[i].ID), j.scrub(j.steps[i].Label)
	}
	for k, v := range j.result {
		j.result[k] = j.scrubAny(v)
	}
	if j.err != nil {
		j.err.Message = j.scrub(j.err.Message)
	}
	j.next = j.scrub(j.next)
	return true
}

// scrub is text with every secret the job holds replaced by hiddenText.
// The caller holds j.mu.
func (j *Job) scrub(text string) string {
	for _, sec := range j.secrets {
		text = strings.ReplaceAll(text, sec, hiddenText)
	}
	return text
}

// scrubAny is scrub over a result value: a string, or the strings inside
// a map or a slice of them. The caller holds j.mu.
func (j *Job) scrubAny(v any) any {
	switch x := v.(type) {
	case string:
		return j.scrub(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = j.scrubAny(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = j.scrubAny(e)
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i, e := range x {
			out[i] = j.scrub(e)
		}
		return out
	}
	return v
}

// ID is the job's 16 lowercase hex character id.
func (j *Job) ID() string { return j.id }

// Kind is what the job does.
func (j *Job) Kind() Kind { return j.kind }

// Agent is the MCP client that started the job.
func (j *Job) Agent() string { return j.agent }

// Params is the job's inputs beyond the connection.
func (j *Job) Params() Params { return j.params }

// Target is the SSH connection the job was started with; its Password and
// KeyPassphrase are cleared once the job ends.
func (j *Job) Target() flow.ConnectForm {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.target
}

// Done is closed once the job has ended and released its target.
func (j *Job) Done() <-chan struct{} { return j.done }

// Cancel ends the job at any wait and cancels the context its work runs
// under. It does nothing once the job has ended.
func (j *Job) Cancel() {
	j.cancel()
	j.mu.Lock()
	revealing := j.wait != nil && j.wait.kind == WaitCredentials
	if revealing {
		j.deliver(reply{cancelled: true})
	}
	j.mu.Unlock()
	if revealing {
		j.changed()
	}
}

// State is the job's public snapshot.
func (j *Job) State() State {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := State{
		ID:     j.id,
		Kind:   j.kind,
		Host:   j.target.Host,
		Status: j.status,
		Steps:  append([]Step{}, j.steps...),
		Agent:  j.agent,
		Window: "none",
		Next:   j.next,
	}
	if len(j.log) > 0 {
		s.Log = append([]string(nil), j.log...)
	}
	if len(j.result) > 0 {
		s.Result = make(map[string]any, len(j.result))
		for k, v := range j.result {
			s.Result[k] = v
		}
	}
	if j.err != nil {
		e := *j.err
		s.Error = &e
	}
	if w := j.wait; w != nil {
		s.Waiting = w.kind
		s.Next = waitNext(w)
		if w.kind == WaitQuestion && w.question.Kind == "admin-exists" {
			q := w.question
			q.Admins = make([]string, len(w.question.Admins))
			for i, a := range w.question.Admins {
				q.Admins[i] = j.scrub(a)
			}
			q.CurrentDomain, q.Account = j.scrub(q.CurrentDomain), j.scrub(q.Account)
			s.Question = &q
		}
	}
	if j.page != nil && j.page.Seen() {
		// serve takes only its own lock, so asking it under j.mu is safe.
		// The window is "none" until a page has connected once.
		s.Window = "closed"
		if j.page.Connected() {
			s.Window = "open"
		}
	}
	return s
}

// waitNext is the sentence the agent relays while the job waits on w.
func waitNext(w *pending) string {
	switch w.kind {
	case WaitPassword:
		if w.needPassphrase {
			return "Ask the person to enter the SSH key's passphrase in the Server Management window; never ask for it in chat."
		}
		return "Ask the person to enter the SSH password in the Server Management window; never ask for it in chat."
	case WaitConfirm:
		if w.install != "" {
			return "Ask the person to confirm the install on " + w.host + " in the Server Management window."
		}
		if w.account != "" {
			return "Ask the person to confirm turning two-factor off for " + w.account + " in the Server Management window."
		}
		return "Ask the person to confirm the removal in the Server Management window by typing the host name."
	case WaitQuestion:
		if w.question.Kind == "admin-exists" {
			return "The server already has an admin account: ask the person to choose in the Server Management window whether to set a new admin password or keep it as it is."
		}
		return "Ask the person to enter the authenticator code in the Server Management window; never ask for it in chat."
	case WaitApproval:
		return "Ask the person to approve this server at the link shown in the Server Management window, then answer approved."
	case WaitCredentials:
		return "Ask the person to save the admin password and join code shown in the Server Management window."
	case WaitHostKey:
		return "The box presents a new SSH host key: ask the person to compare it with the one their provider shows and trust it in the Server Management window only if the box was rebuilt on purpose."
	case WaitRescue:
		return "Ask the person to pick the account, choose what to change and confirm in the Server Management window; a new password is typed there, never in chat."
	}
	return ""
}

// ended reports whether the job's run has finished; the page shows its end
// from then on, while State reports it once the job has let go of its
// target (publish). The caller holds j.mu.
func (j *Job) ended() bool { return j.final != "" }

// Act applies one input from the job's page. An input the current wait
// does not take is ignored; a value the wait refuses leaves it waiting with
// a notice on the page.
func (j *Job) Act(in flow.Input) {
	switch in.Action {
	case ActCancel:
		j.Cancel()
		return
	case ActOpenApp:
		j.openApp()
		return
	}
	j.mu.Lock()
	j.act(in)
	j.mu.Unlock()
	j.changed()
}

// openApp hands the revealed join link to HyperDrop; a failure shows on
// the page.
func (j *Job) openApp() {
	j.mu.Lock()
	open, link := j.openLink, j.creds.JoinLink
	offered := j.wait != nil && j.wait.kind == WaitCredentials && j.appInstalled
	j.mu.Unlock()
	if !offered || open == nil || link == "" {
		return
	}
	if err := open(link); err != nil {
		j.mu.Lock()
		j.notice = "HyperDrop did not open: " + err.Error()
		j.mu.Unlock()
		j.changed()
	}
}

// act applies in to the current wait. The caller holds j.mu.
func (j *Job) act(in flow.Input) {
	v := func(k string) string { return strings.TrimSpace(in.Values[k]) }
	w := j.wait
	if w == nil {
		return
	}
	switch {
	case w.kind == WaitPassword && in.Action == ActPassword:
		// A password is taken exactly as typed: spaces may belong to it.
		pw, pp := in.Values["password"], in.Values["keyPassphrase"]
		if w.needPassphrase && pp == "" {
			j.notice = "Enter the SSH key's passphrase."
			return
		}
		if !w.needPassphrase && pw == "" {
			j.notice = "Enter the SSH password."
			return
		}
		j.noteSecret(pw)
		j.noteSecret(pp)
		j.deliver(reply{password: pw, passphrase: pp})
	case w.kind == WaitConfirm && in.Action == ActConfirm && w.install != "":
		audit := w.auditLog
		if a, ok := in.Values[FieldAuditLog]; ok {
			audit = a
		}
		j.deliver(reply{yes: true, auditLog: audit == "on"})
	case w.kind == WaitConfirm && in.Action == ActConfirm && w.account != "":
		j.deliver(reply{yes: true})
	case w.kind == WaitConfirm && in.Action == ActConfirm:
		// The typed host must equal the job's byte for byte once
		// surrounding spaces are trimmed, as the command line's --confirm
		// must equal --host.
		if v("confirmHost") != w.host {
			j.notice = "Type " + w.host + " exactly to confirm the removal."
			return
		}
		j.deliver(reply{yes: true})
	case w.kind == WaitQuestion && w.question.Kind == "admin-exists":
		switch in.Action {
		case ActAnswerReset:
			j.deliver(reply{answer: "reset"})
		case ActAnswerResetKeepDomain:
			j.deliver(reply{answer: "reset-keep-domain"})
		case ActAnswerCancel:
			j.declined = true
			j.deliver(reply{answer: "cancel"})
		}
	case w.kind == WaitQuestion && in.Action == ActAnswerCode:
		code := v("code")
		if code == "" {
			j.notice = "Enter the code from your authenticator app."
			return
		}
		j.noteSecret(code)
		j.deliver(reply{answer: flow.Answer("code:" + code)})
	case w.kind == WaitQuestion && in.Action == ActAnswerCancel:
		j.declined = true
		j.deliver(reply{answer: "cancel"})
	case w.kind == WaitApproval && in.Action == ActApproved:
		j.deliver(reply{yes: true})
	case w.kind == WaitHostKey && in.Action == ActTrustHostKey:
		j.deliver(reply{yes: true})
	case w.kind == WaitRescue:
		j.actRescue(w, in)
	case w.kind == WaitCredentials && in.Action == ActSaved:
		if in.Values["saved"] != "on" {
			j.notice = "Tick the box once you have saved them; they are shown only this once."
			return
		}
		j.deliver(reply{yes: true})
	}
}

// Answer applies the agent's answer: "approved" to an approval wait, and
// "cancel" anywhere but the credentials wait to cancel the job (at an
// admin-exists question, the job ends as when the page keeps the box as it
// is). A password, a code, a removal's or a two-factor reset's
// confirmation, an account rescue's account, choice, new password and
// confirmation, a new admin password ("reset", "reset-keep-domain") and
// saving the credentials are the person's alone, so any other answer to
// those waits is refused with answer-refused; while the credentials are
// revealed that includes "cancel", since the admin password they show may
// exist nowhere else. No refusal repeats the answer.
func (j *Job) Answer(a string) error {
	a = strings.TrimSpace(a)
	j.mu.Lock()
	w := j.wait
	adminExists := w != nil && w.kind == WaitQuestion && w.question.Kind == "admin-exists"
	switch {
	case adminExists && a == "cancel":
		j.declined = true
		j.deliver(reply{answer: flow.Answer(a)})
		j.mu.Unlock()
		j.changed()
		return nil
	case w != nil && w.kind == WaitApproval && a == "approved":
		j.deliver(reply{yes: true})
		j.mu.Unlock()
		j.changed()
		return nil
	case a == "cancel" && (w == nil || w.kind != WaitCredentials):
		j.mu.Unlock()
		j.Cancel()
		return nil
	case w != nil && (adminExists || w.kind == WaitApproval) && !knownAnswer(a):
		j.mu.Unlock()
		return badAnswer()
	case w != nil:
		j.mu.Unlock()
		// The answer is never echoed: an agent may have put a secret in it.
		return &flow.CodedError{Code: "answer-refused", Message: refusal(w)}
	}
	status := j.status
	j.mu.Unlock()
	if !knownAnswer(a) {
		return badAnswer()
	}
	return &flow.CodedError{Code: "not-waiting", Message: "the job is " + status + " and waits for no answer"}
}

func knownAnswer(a string) bool {
	switch a {
	case "reset", "reset-keep-domain", "cancel", "approved":
		return true
	}
	return false
}

func badAnswer() *flow.CodedError {
	return &flow.CodedError{Code: "bad-answer", Message: "not an answer: use approved or cancel"}
}

// refusal says why the agent cannot answer the wait w.
func refusal(w *pending) string {
	switch w.kind {
	case WaitPassword:
		return "the job waits for a password only the person enters, in the Server Management window"
	case WaitConfirm:
		if w.install != "" {
			return "an install an agent starts is confirmed only by the person, in the Server Management window"
		}
		if w.account != "" {
			return "a two-factor reset is confirmed only by the person, in the Server Management window"
		}
		return "a removal is confirmed only by the person, in the Server Management window"
	case WaitQuestion:
		if w.question.Kind == "admin-exists" {
			return "the person chooses this in Server Management's window"
		}
		return "the job waits for an authenticator code only the person enters, in the Server Management window"
	case WaitApproval:
		return "the approval wait takes approved or cancel"
	case WaitCredentials:
		return "saving the credentials is the person's alone"
	case WaitHostKey:
		return "a new SSH host key is trusted only by the person, in the Server Management window"
	case WaitRescue:
		return "an account rescue is chosen and confirmed only by the person, in the Server Management window"
	}
	return "the job waits for " + string(w.kind) + ", which this answer does not give"
}

// deliver hands r to the current wait and returns the job to running. The
// caller holds j.mu.
func (j *Job) deliver(r reply) {
	w := j.wait
	j.wait = nil
	j.notice = ""
	j.status = StatusRunning
	w.replies <- r
}

// await publishes w as the job's wait and blocks until the page or the
// agent replies, timeout fires (a nil timeout never does), or stop ends.
// A reply that arrives together with the timeout or the stop wins.
func (j *Job) await(w *pending, timeout <-chan time.Time, stop context.Context) (reply, error) {
	w.replies = make(chan reply, 1)
	j.mu.Lock()
	if stop.Err() != nil {
		j.mu.Unlock()
		return reply{}, ErrCancelled
	}
	j.wait = w
	j.status = StatusWaiting
	j.notice = ""
	j.mu.Unlock()
	j.changed()
	if j.onWait != nil {
		go j.onWait(j)
	}

	// leave withdraws w unless a reply already took it; deliver empties the
	// wait and fills the buffered replies under j.mu, so a wait that is no
	// longer w has its reply waiting.
	leave := func() (reply, bool) {
		j.mu.Lock()
		left := j.wait == w
		if left {
			j.wait = nil
			j.notice = ""
			j.status = StatusRunning
		}
		j.mu.Unlock()
		if !left {
			return <-w.replies, false
		}
		j.changed()
		return reply{}, true
	}
	select {
	case r := <-w.replies:
		return r, nil
	case <-stop.Done():
		if r, left := leave(); !left {
			return r, nil
		}
		return reply{}, ErrCancelled
	case <-timeout:
		if r, left := leave(); !left {
			return r, nil
		}
		return reply{timedOut: true}, nil
	}
}

// WaitPassword waits for the page to submit the SSH password, or the key's
// passphrase when needPassphrase is set. Only the page's password action
// answers it.
func (j *Job) WaitPassword(needPassphrase bool) (password, passphrase string, err error) {
	r, err := j.await(&pending{kind: WaitPassword, needPassphrase: needPassphrase}, nil, j.ctx)
	return r.password, r.passphrase, err
}

// WaitConfirm waits for the page to submit host as the removal's
// confirmation. Only the page's confirm action with host typed answers it.
// An empty host is refused with bad-target before anything is awaited.
func (j *Job) WaitConfirm(host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return &flow.CodedError{Code: "bad-target", Message: "a removal is confirmed by typing its host, and it has none"}
	}
	_, err := j.await(&pending{kind: WaitConfirm, host: host}, nil, j.ctx)
	return err
}

// WaitConfirmInstall waits for the person to confirm, on the page, an
// install an agent started on the job's host, which would serve the address
// serves, and answers the audit log choice confirmed with it: the page's
// toggle, ticked as auditLog proposes. Only the page's confirm action
// answers it.
func (j *Job) WaitConfirmInstall(serves string, auditLog bool) (bool, error) {
	w := &pending{kind: WaitConfirm, host: j.Target().Host, install: serves}
	if auditLog {
		w.auditLog = "on"
	}
	r, err := j.await(w, nil, j.ctx)
	return r.auditLog, err
}

// WaitConfirmReset waits for the person to confirm, on the page, turning
// the second factor of account off on host. Only the page's confirm action
// answers it. An empty host or account is refused with bad-target or
// bad-params before anything is awaited.
func (j *Job) WaitConfirmReset(host, account string) error {
	host, account = strings.TrimSpace(host), strings.TrimSpace(account)
	if host == "" {
		return &flow.CodedError{Code: "bad-target", Message: "a two-factor reset needs a host"}
	}
	if account == "" {
		return badParams("a two-factor reset needs the account to reset")
	}
	_, err := j.await(&pending{kind: WaitConfirm, host: host, account: account}, nil, j.ctx)
	return err
}

// WaitRescue shows an account rescue's screens over list, the accounts the
// read pass found on host, with account preselected and setPassword and
// clearTwoFactor ticked as proposed, and waits for the person to pick an
// account, choose what to change and confirm. Only the page answers it; the
// new password is noted as a secret and never reaches State. The answer is
// the confirmed rescue, without ExpectServerID. An empty host is refused
// with bad-target before anything is awaited.
func (j *Job) WaitRescue(host string, list flow.AccountList, account string, setPassword, clearTwoFactor bool) (flow.RescueRequest, error) {
	if strings.TrimSpace(host) == "" {
		return flow.RescueRequest{}, &flow.CodedError{Code: "bad-target", Message: "an account rescue needs a host"}
	}
	rw := &rescueWait{list: list, stage: "pick", errs: map[string]string{}}
	rw.account, rw.other = flow.ProposeRescuePick(list, account)
	if setPassword {
		rw.setPassword = "on"
	}
	if clearTwoFactor {
		rw.clearTwoFactor = "on"
	}
	r, err := j.await(&pending{kind: WaitRescue, host: strings.TrimSpace(host), rescue: rw}, nil, j.ctx)
	return r.rescue, err
}

// actRescue applies a page input to an account rescue's screens. The
// caller holds j.mu.
func (j *Job) actRescue(w *pending, in flow.Input) {
	rw := w.rescue
	rw.errs = map[string]string{}
	switch {
	case rw.stage == "pick" && in.Action == ActRescueNext:
		rw.account, rw.other = strings.TrimSpace(in.Values[flow.FieldRescueAccount]), strings.TrimSpace(in.Values[flow.FieldRescueOther])
		acct, refusal := flow.PickRescueAccount(rw.list, in.Values)
		if refusal != "" {
			j.notice = refusal
			return
		}
		if acct.Unlisted && acct.Name != rw.picked.Name {
			rw.setPassword, rw.clearTwoFactor = "", "on"
		}
		rw.picked, rw.stage = acct, "action"
	case rw.stage == "action" && in.Action == ActRescueBack:
		rw.stage, rw.password = "pick", ""
	case rw.stage == "action" && in.Action == ActRescueNext:
		acct := rw.picked
		c := flow.ReadRescueChoice(in.Values)
		j.noteSecret(c.Password)
		j.noteSecret(c.Again)
		rw.setPassword, rw.clearTwoFactor = in.Values[flow.FieldRescueSetPassword], in.Values[flow.FieldRescueClearFactor]
		if errs := flow.CheckRescueChoice(acct, c); len(errs) > 0 {
			rw.errs = errs
			j.notice = "Check the fields marked below."
			return
		}
		rw.password = ""
		if c.SetPassword {
			rw.password = c.Password
		}
		rw.stage = "confirm"
	case rw.stage == "confirm" && in.Action == ActRescueBack:
		rw.stage, rw.password = "action", ""
	case rw.stage == "confirm" && in.Action == ActConfirm:
		j.deliver(reply{rescue: rescueRequest(rw)})
		return
	default:
		return
	}
	j.notice = ""
}

// rescueRequest is the rescue rw's screens chose.
func rescueRequest(rw *rescueWait) flow.RescueRequest {
	return flow.RescueRequest{Account: rw.picked.Name, NewPassword: rw.password,
		ClearTwoFactor: rw.clearTwoFactor == "on" && rw.picked.TwoFactor != "off"}
}

// WaitHostKey waits for the person to trust presented, the SSH host key
// the box presented in place of recorded, on the page. Only the page's
// trust action answers it; neither key reaches State. An empty presented
// key is refused with bad-target before anything is awaited.
func (j *Job) WaitHostKey(recorded, presented string) error {
	if presented == "" {
		return &flow.CodedError{Code: "bad-target", Message: "no host key was presented to trust"}
	}
	_, err := j.await(&pending{kind: WaitHostKey, recorded: recorded, presented: presented}, nil, j.ctx)
	return err
}

// WaitQuestion waits for q's answer. An admin-exists question shows on
// State, and only the page chooses a new admin password; the agent's Answer
// can only cancel it. A totp question stays off State and only the page
// answers it, with "code:<digits>" or "cancel".
func (j *Job) WaitQuestion(q flow.Question) (flow.Answer, error) {
	r, err := j.await(&pending{kind: WaitQuestion, question: q}, nil, j.ctx)
	return r.answer, err
}

// WaitApproval waits for the person to approve a free name at url: true
// once the agent answers "approved" or the page's "I approved it" is
// pressed, false once the approval deadline passes. The first call fixes
// the deadline (expires, else 15 minutes from then) and later calls keep
// it, since the names service mints a fresh link whenever the last one
// expires.
func (j *Job) WaitApproval(url string, expires time.Time) (approved bool, err error) {
	now := j.clock.Now()
	j.mu.Lock()
	if j.approvalDeadline.IsZero() {
		j.approvalDeadline = now.Add(approvalWait)
		if !expires.IsZero() {
			j.approvalDeadline = expires
		}
	}
	left := j.approvalDeadline.Sub(now)
	j.mu.Unlock()
	if left <= 0 {
		return false, nil
	}
	r, err := j.await(&pending{kind: WaitApproval, approvalURL: url}, j.clock.After(left), j.ctx)
	return r.yes, err
}

// WaitCredentials reveals c on the page and waits for the person to press
// Done with "I have saved" ticked, however long that takes: the admin
// password may exist nowhere else, so nothing times the reveal out. It
// records the outcome as Result["credentialsSaved"] and drops c either way.
// A job cancelled before the reveal still reveals, so a cancel during the
// work that follows an install never loses an admin password nobody has
// seen. Only the page ends the reveal early (its Cancel, through Cancel);
// the agent's Answer("cancel") is refused. Cancel during the reveal, or
// the Manager's context ending (the process that holds the job in memory
// exiting), answers ErrCancelled and drops c unsaved.
func (j *Job) WaitCredentials(c Credentials) (saved bool, err error) {
	j.mu.Lock()
	for _, sec := range []string{c.Password, c.JoinCode, c.JoinLink} {
		j.noteSecret(sec)
	}
	j.creds = c
	j.mu.Unlock()
	r, err := j.await(&pending{kind: WaitCredentials}, nil, j.parent)
	if err == nil && r.cancelled {
		err = ErrCancelled
	}
	j.mu.Lock()
	j.creds = Credentials{}
	if err == nil {
		j.setResult("credentialsSaved", r.yes)
	}
	j.mu.Unlock()
	return r.yes, err
}

// credentials is what the credentials screen reveals; empty outside that
// wait.
func (j *Job) credentials() Credentials {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.creds
}

// SetStep adds the step id, or updates it in place when it is already
// listed; an empty label keeps the listed one. A step added with no label
// is labelled with its id, so every step the panel draws names itself.
func (j *Job) SetStep(id, label, state string) {
	defer j.changed()
	j.mu.Lock()
	defer j.mu.Unlock()
	id, label = j.scrub(id), j.scrub(label)
	for i := range j.steps {
		if j.steps[i].ID == id {
			if label != "" {
				j.steps[i].Label = label
			}
			j.steps[i].State = state
			return
		}
	}
	if label == "" {
		label = id
	}
	j.steps = append(j.steps, Step{ID: id, Label: label, State: state})
}

// AddLog appends one output line, keeping the last 50.
func (j *Job) AddLog(line string) {
	defer j.changed()
	j.mu.Lock()
	defer j.mu.Unlock()
	j.log = append(j.log, j.scrub(line))
	if n := len(j.log); n > logLines {
		j.log = append([]string(nil), j.log[n-logLines:]...)
	}
}

// SetHostKey records the SSH host key fingerprint the target must present:
// the one pinned on the job's target, or the one learned on first contact.
// The password screen shows it in its sub line.
func (j *Job) SetHostKey(fingerprint string) {
	defer j.changed()
	j.mu.Lock()
	defer j.mu.Unlock()
	j.hostKey = fingerprint
}

// SetResult records one non-secret result field.
func (j *Job) SetResult(key string, v any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.setResult(key, v)
}

func (j *Job) setResult(key string, v any) {
	if j.result == nil {
		j.result = map[string]any{}
	}
	j.result[key] = j.scrubAny(v)
}

// SetError records the job's error; a job with one ends failed. nil clears
// it.
func (j *Job) SetError(err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.err = j.codedScrubbed(err)
}

// codedScrubbed is coded(err) with its message scrubbed. The caller holds
// j.mu.
func (j *Job) codedScrubbed(err error) *flow.CodedError {
	ce := coded(err)
	if ce != nil {
		ce.Message = j.scrub(ce.Message)
	}
	return ce
}

// SetNext sets the sentence the agent relays while nothing is awaited.
func (j *Job) SetNext(s string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.next = j.scrub(s)
}

// coded is err as a coded error: its own code, else "failed".
func coded(err error) *flow.CodedError {
	if err == nil {
		return nil
	}
	var ce *flow.CodedError
	if errors.As(err, &ce) {
		e := *ce
		return &e
	}
	return &flow.CodedError{Code: "failed", Message: err.Error()}
}

// runSafely is run's outcome, a panic in it being errInternal.
func runSafely(ctx context.Context, j *Job, run RunFunc) (err error) {
	defer func() {
		if recover() != nil {
			err = errInternal
		}
	}()
	return run(ctx, j)
}

// finish records the run's outcome and drops every secret the job held.
// The page shows the end from here on; State reports it at publish. A run
// ends cancelled when it returns an error after its context ended, returns
// ErrCancelled, or fails after a question was answered cancel.
func (j *Job) finish(runErr error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	// The run's error is scrubbed while the job still holds its secrets,
	// which are dropped once it is recorded.
	defer func() {
		j.secrets = nil
		j.creds = Credentials{}
		j.target.Password = ""
		j.target.KeyPassphrase = ""
	}()
	j.wait = nil
	j.notice = ""
	switch {
	case errors.Is(runErr, errInternal):
		j.err = j.codedScrubbed(runErr)
		j.final = StatusFailed
	case runErr != nil && (j.ctx.Err() != nil || errors.Is(runErr, ErrCancelled) || j.declined):
		j.final = StatusCancelled
	case runErr != nil:
		j.err = j.codedScrubbed(runErr)
		j.final = StatusFailed
	case j.err != nil:
		j.final = StatusFailed
	default:
		j.final = StatusDone
	}
}

// publish makes the job's end its State, once the job has released its
// target and removed its record: a poll that sees the end can start the
// next job on the same target.
func (j *Job) publish() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.status = j.final
}
