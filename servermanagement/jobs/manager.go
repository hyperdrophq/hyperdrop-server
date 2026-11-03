package jobs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strconv"
	"sync"
	"time"

	"hyperdrop/servermanagement/flow"
)

// Manager starts and finds the jobs of one Server Management process. Every job
// runs under the Manager's context, so the process ending its context
// cancels them all.
type Manager struct {
	// OpenLink hands a link to the system, which opens a hyperdrop:// link
	// in HyperDrop; the credentials screen's Open in HyperDrop uses it.
	// AppInstalled is whether this computer has an app that opens such a
	// link, and without it the button is not offered. Both are read at
	// Start.
	OpenLink     func(string) error
	AppInstalled bool
	// OnWait, when set, is called on its own goroutine each time a job
	// starts waiting for the person, once State reports the wait; a front
	// end opens the job's window from it. It is read at Start.
	OnWait func(*Job)

	ctx       context.Context
	configDir string
	clock     Clock

	mu      sync.Mutex
	runners map[Kind]RunFunc
	jobs    map[string]*Job
	targets map[string]string // target key to the id of the job holding it
}

// NewManager is the Manager for configDir, whose jobs directory holds the
// target locks. Its jobs are cancelled when ctx ends. A nil clock is the
// system clock.
func NewManager(ctx context.Context, configDir string, clock Clock) *Manager {
	if clock == nil {
		clock = systemClock{}
	}
	return &Manager{
		ctx:       ctx,
		configDir: configDir,
		clock:     clock,
		runners:   map[Kind]RunFunc{},
		jobs:      map[string]*Job{},
		targets:   map[string]string{},
	}
}

// ConfigDir is the config directory the Manager keeps its jobs' records
// and locks under.
func (m *Manager) ConfigDir() string { return m.configDir }

// SetRunners sets the work Start runs for each kind named, replacing any
// runner already set for it; Runners gives the ones over native.
func (m *Manager) SetRunners(rs map[Kind]RunFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, run := range rs {
		m.runners[k] = run
	}
}

// Start runs a new job of kind on target with the kind's runner and
// answers it at once, the runner working on its own goroutine. It takes the
// target's lock for the job's life: a target another job holds, in this
// process or another, is refused with job-running, and so is every job
// while a self-update runs (updating). When the job ends, its
// page shows the final screen and closes, its record is removed and the
// lock is released, all before State reports the end. A kind with no
// runner is refused with bad-kind, and a Manager whose context has ended
// refuses with shutting-down.
func (m *Manager) Start(kind Kind, target flow.ConnectForm, params Params, agent string) (*Job, error) {
	m.mu.Lock()
	run := m.runners[kind]
	m.mu.Unlock()
	if run == nil {
		return nil, badKind(kind)
	}
	return m.start(kind, target, params, agent, run)
}

// start is Start with the runner given.
func (m *Manager) start(kind Kind, target flow.ConnectForm, params Params, agent string, run RunFunc) (*Job, error) {
	switch kind {
	case KindInstall, KindResetTwoFactor, KindRescueAccount, KindRemove, KindConfirmIdentity:
	default:
		return nil, badKind(kind)
	}
	if target.Host == "" {
		return nil, &flow.CodedError{Code: "bad-target", Message: "a job needs a host"}
	}
	if run == nil {
		return nil, errors.New("jobs: Start without a RunFunc")
	}
	if m.ctx.Err() != nil {
		return nil, &flow.CodedError{Code: "shutting-down", Message: "Server Management is shutting down and starts no new job"}
	}

	key := targetKey(target)
	m.mu.Lock()
	defer m.mu.Unlock()
	if id, busy := m.targets[key]; busy {
		return nil, jobRunning(target.Host, id)
	}
	unlock, err := LockTarget(m.configDir, target, Doing(kind, target.Host))
	if err != nil {
		return nil, err
	}
	id, err := m.newID()
	if err != nil {
		unlock()
		return nil, err
	}

	ctx, cancel := context.WithCancel(m.ctx)
	j := &Job{
		id:           id,
		kind:         kind,
		agent:        agent,
		params:       params,
		clock:        m.clock,
		configDir:    m.configDir,
		openLink:     m.OpenLink,
		appInstalled: m.AppInstalled,
		onWait:       m.OnWait,
		parent:       m.ctx,
		ctx:          ctx,
		cancel:       cancel,
		done:         make(chan struct{}),
		target:       target,
		status:       StatusRunning,
	}
	j.noteSecret(target.Password)
	j.noteSecret(target.KeyPassphrase)
	m.jobs[id] = j
	m.targets[key] = id

	// The run's context carries the job's note, so a secret the run creates
	// or learns (the admin password it seeds, a session token) is hidden
	// from the job's public state from then on.
	runCtx := flow.WithSecretNote(ctx, j.NoteSecret)
	go func() {
		j.finish(runSafely(runCtx, j, run))
		cancel()
		j.endPage()
		unlock()
		m.mu.Lock()
		delete(m.targets, key)
		m.mu.Unlock()
		j.publish()
		close(j.done)
	}()
	return j, nil
}

// Get finds a job this Manager started, running or ended.
func (m *Manager) Get(id string) (*Job, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	return j, ok
}

// Wait blocks until every job the Manager started has ended (its page
// closed, its record removed and its target released) or timeout passes,
// and reports whether they all ended. It ends no job itself: the caller
// ends the Manager's context first to cancel the jobs still running.
func (m *Manager) Wait(timeout time.Duration) bool {
	m.mu.Lock()
	all := make([]*Job, 0, len(m.jobs))
	for _, j := range m.jobs {
		all = append(all, j)
	}
	m.mu.Unlock()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for _, j := range all {
		select {
		case <-j.Done():
		case <-deadline.C:
			return false
		}
	}
	return true
}

// newID is a fresh 16 lowercase hex character id. The caller holds m.mu.
func (m *Manager) newID() (string, error) {
	for {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		id := hex.EncodeToString(b[:])
		if _, taken := m.jobs[id]; !taken {
			return id, nil
		}
	}
}

func badKind(kind Kind) *flow.CodedError {
	return &flow.CodedError{Code: "bad-kind", Message: "unknown job kind " + strconv.Quote(string(kind))}
}

// jobRunning is the refusal of a second job on host; id is the running
// job's when this process knows it.
func jobRunning(host, id string) *flow.CodedError {
	msg := "a job for " + host + " is already running"
	if id != "" {
		msg += " (" + id + ")"
	} else {
		msg += " in another Server Management"
	}
	return &flow.CodedError{Code: "job-running", Message: msg}
}
