package jobs

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/native"
	"hyperdrop/servermanagement/servers"
)

// Runner is what the job runners call; *native.Actions is one.
type Runner interface {
	Check(ctx context.Context, f flow.ConnectForm) (flow.CheckResult, error)
	Provision(ctx context.Context, f flow.InstallForm, onEvent func(flow.Event), ask func(flow.Question) flow.Answer) (flow.Installed, error)
	ClaimName(ctx context.Context, name string, in flow.Installed, code string) (flow.Claim, error)
	SignOut(ctx context.Context, in flow.Installed) error
	JoinCode(ctx context.Context, server, user, password string) (code, link string, err error)
	ResetSecondFactor(ctx context.Context, f flow.ConnectForm, account string, onEvent func(flow.Event)) (flow.ResetResult, error)
	ListAccounts(ctx context.Context, f flow.ConnectForm, onEvent func(flow.Event)) (flow.AccountList, error)
	RescueAccount(ctx context.Context, f flow.ConnectForm, r flow.RescueRequest, onEvent func(flow.Event)) (flow.RescueResult, error)
	Uninstall(ctx context.Context, f flow.ConnectForm, purge bool, onEvent func(flow.Event)) error
	Identity(ctx context.Context, r servers.Row) native.Status
}

var _ Runner = (*native.Actions)(nil)

// Deps is what the runners work with: the actions, the server list the
// changed-server guard reads, the home directory a "~/" key path is
// under, and Confirm, the front end's way to confirm a changed server.
type Deps struct {
	Actions Runner
	Servers servers.Store
	Home    string
	// Confirm is the clause a server-changed refusal of host carries,
	// naming what the reader runs to confirm the server's new identity in
	// the front end that started the job; nil names nothing to run.
	Confirm func(host string) string
}

// Runners are the install, reset-2fa, rescue-account, remove and
// confirm-identity runners over d, for Manager.SetRunners.
func Runners(d Deps) map[Kind]RunFunc {
	return map[Kind]RunFunc{
		KindInstall:         d.install,
		KindResetTwoFactor:  d.resetTwoFactor,
		KindRescueAccount:   d.rescueAccount,
		KindRemove:          d.remove,
		KindConfirmIdentity: d.confirmIdentity,
	}
}

// badParams is the refusal of a job whose parameters cannot run.
func badParams(message string) error {
	return &flow.CodedError{Code: "bad-params", Message: message}
}

// connection is the job's target with the SSH secret it needs: the password
// for password auth, and the passphrase for a key file that has one, each
// waited for on the page unless the target already carries it. The host
// key the dial requires is shown on the page first: the target's pin, else
// the one the listed row stores.
func (d Deps) connection(j *Job) (flow.ConnectForm, error) {
	f := j.Target()
	if key := f.HostKey; key != "" {
		j.SetHostKey(key)
	} else if key := d.rowHostKey(f); key != "" {
		j.SetHostKey(key)
	}
	switch f.Auth {
	case "password":
		if f.Password == "" {
			pw, _, err := j.WaitPassword(false)
			if err != nil {
				return flow.ConnectForm{}, err
			}
			f.Password = pw
		}
	case "key":
		if f.KeyPassphrase == "" && d.keyNeedsPassphrase(f.KeyPath) {
			_, pp, err := j.WaitPassword(true)
			if err != nil {
				return flow.ConnectForm{}, err
			}
			f.KeyPassphrase = pp
		}
	}
	return f, nil
}

// rowHostKey is the host key the listed row for f's host and port stores,
// or "" when there is none or the list cannot be read.
func (d Deps) rowHostKey(f flow.ConnectForm) string {
	rows, err := d.Servers.Load()
	if err != nil {
		return ""
	}
	port := f.Port
	if port == 0 {
		port = 22
	}
	row, ok := servers.Find(rows, net.JoinHostPort(f.Host, strconv.Itoa(port)))
	if !ok {
		return ""
	}
	return row.HostKey
}

// keyNeedsPassphrase reports whether the key file at path (a "~/" path
// under Home) is encrypted. A file that cannot be read or parsed needs
// none: the dial reports it.
func (d Deps) keyNeedsPassphrase(path string) bool {
	if strings.HasPrefix(path, "~/") {
		path = filepath.Join(d.Home, path[2:])
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var missing *ssh.PassphraseMissingError
	_, err = ssh.ParseRawPrivateKey(pem)
	return errors.As(err, &missing)
}

// guard is the changed-server guard (native.GuardChanged) for the job's
// target, run before the job asks the person anything or dials, its
// refusal in the words of d.Confirm. A server list that cannot be read
// refuses the job (server-changed-unknown).
func (d Deps) guard(ctx context.Context, j *Job) error {
	f := j.Target()
	confirm := "if the box was reinstalled on purpose, confirm its new identity"
	if d.Confirm != nil {
		confirm = d.Confirm(f.Host)
	}
	return native.GuardChanged(ctx, d.Actions, d.Servers, f.Host, f.Port, confirm)
}

// progress turns a run's events into the job's steps and log: a phase or a
// step becomes a running step (the previous one done), output and records
// go to the log, a host key learned on first contact is shown on the page.
// Events may arrive from several goroutines.
type progress struct {
	j *Job
	// stepLabel titles a "step" event; empty falls back to "N/Of label".
	stepLabel func(string) string
	// records logs the DNS records the person creates; a free name's are
	// the names service's.
	records bool
	// prefix keeps a second run's step IDs apart from the first's, when
	// one job runs two (an account rescue's list, then its change).
	prefix string

	mu      sync.Mutex
	running string
}

func (p *progress) event(e flow.Event) {
	switch e.Kind {
	case "phase", "step":
		id, label := e.Label, flow.PhaseLabel(e.Label)
		if e.Kind == "step" {
			id = p.prefix + "step-" + strconv.Itoa(e.N)
			label = p.stepLabel(e.Label)
			if label == "" {
				label = fmt.Sprintf("%d/%d %s", e.N, e.Of, e.Label)
			}
		}
		p.start(id, label)
	case "output":
		p.j.AddLog(e.Line)
	case "record":
		if e.Record != nil && p.records {
			p.j.AddLog(fmt.Sprintf("DNS record to create: %s %s %s", e.Record.Type, e.Record.Host, e.Record.Value))
		}
	case "hostkey":
		p.j.SetHostKey(e.Line)
		p.j.AddLog("Host key: " + e.Line)
	case "reconnect":
		p.j.AddLog("Connection lost, reconnecting. The install keeps running on the server.")
	case "dns-pending":
		p.j.AddLog("DNS is still spreading: links work once it reaches everyone, usually within a few minutes.")
	case "done":
		p.end("done")
	}
}

// start marks the running step done and runs id; a repeat of the running
// step (an upload's progress) changes nothing.
func (p *progress) start(id, label string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if id == p.running {
		return
	}
	if p.running != "" {
		p.j.SetStep(p.running, "", "done")
	}
	p.j.SetStep(id, label, "running")
	p.running = id
}

// end marks the running step, if any, as state.
func (p *progress) end(state string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.running != "" {
		p.j.SetStep(p.running, "", state)
		p.running = ""
	}
}

// endWith ends the running step done when err is nil, else failed, and
// answers err.
func (p *progress) endWith(err error) error {
	if err != nil {
		p.end("failed")
	} else {
		p.end("done")
	}
	return err
}
