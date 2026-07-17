// Package provision installs the HyperDrop server on a VPS over SSH: upload the
// server-source tarball + provision.sh, run it, translate the
// HYPERDROP-STEP/DONE/FAIL protocol into events (docs/api.md § Provisioning).
//
// The run itself is DETACHED on the VPS (nohup/setsid, output to a log file,
// exit code to a marker file): a dropped client connection can never kill it
// mid-step, so an interrupted update leaves the server either old or new —
// never absent. The client tails the log by polling, reconnecting with
// backoff after network loss and resuming where it left off.
package provision

import (
	_ "embed"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

//go:embed provision.sh
var Script string

const (
	RemoteTarballPath = "/tmp/hyperdrop-server-src.tar.gz"
	RemoteScriptPath  = "/tmp/hyperdrop-provision.sh"
	// RemoteRunPath wraps the script with env + log/exit bookkeeping; it holds
	// the token, so the launcher chmods it 600 before starting.
	RemoteRunPath  = "/tmp/hyperdrop-run.sh"
	RemoteLogPath  = "/tmp/hyperdrop-provision.log"
	RemoteExitPath = "/tmp/hyperdrop-provision.exit"
	RemotePIDPath  = "/tmp/hyperdrop-provision.pid"
)

// offlineBudget is how long the client keeps trying to reconnect to a run
// that is still going server-side before giving up on WATCHING it (the run
// itself is unaffected).
const offlineBudget = 5 * time.Minute

// ErrWatchLost: the client could not re-reach the VPS, but the detached run
// keeps going and finishes by itself.
var ErrWatchLost = errors.New("connection lost — the update keeps running on the server and finishes by itself; reconnect later and re-run to confirm")

type Auth struct {
	Password      string
	KeyPEM        string
	KeyPassphrase string
}

type Request struct {
	Host   string
	Port   int
	User   string
	Auth   Auth
	Token  string
	AcmeCA string
}

type Event struct {
	Kind  string // "step" | "output" | "done" | "reconnect"
	N     int
	Label string
	Line  string
}

type Session interface {
	Upload(data []byte, remotePath string) error
	Execute(cmd string, onLine func(string)) (exit int, err error)
	Close()
}

type Dialer interface {
	Connect(host string, port int, user string, auth Auth) (Session, error)
}

type ScriptError struct {
	Label string
	Tail  []string
}

func (e *ScriptError) Error() string { return fmt.Sprintf("provisioning failed at %s", e.Label) }

type Provisioner struct {
	Dialer  Dialer
	Tarball []byte
	Script  string
	// PollInterval between log polls (0 = 1 s). Sleep replaces the real
	// sleep in tests.
	PollInterval time.Duration
	Sleep        func(time.Duration)
}

func (p *Provisioner) sleep(d time.Duration) {
	if p.Sleep != nil {
		p.Sleep(d)
		return
	}
	time.Sleep(d)
}

func (p *Provisioner) pollInterval() time.Duration {
	if p.PollInterval > 0 {
		return p.PollInterval
	}
	return time.Second
}

func (p *Provisioner) Provision(req Request, onEvent func(Event)) error {
	port := req.Port
	if port == 0 {
		port = 22
	}
	user := req.User
	if user == "" {
		user = "root"
	}
	script := p.Script
	if script == "" {
		script = Script
	}
	session, err := p.Dialer.Connect(req.Host, port, user, req.Auth)
	if err != nil {
		return err
	}
	defer func() { session.Close() }()

	// Stage everything under .new names so a still-running earlier run never
	// has its files truncated underneath it; the launcher mv's them into
	// place only when it actually starts a fresh run.
	if err := session.Upload(p.Tarball, RemoteTarballPath+".new"); err != nil {
		return err
	}
	if err := session.Upload([]byte(script), RemoteScriptPath+".new"); err != nil {
		return err
	}
	if err := session.Upload([]byte(runScript(req)), RemoteRunPath+".new"); err != nil {
		return err
	}

	mode := ""
	exit, err := session.Execute(LaunchCommand(), func(line string) {
		if line == "STARTED" || line == "ATTACHED" || line == "FAILED" {
			mode = line
		}
	})
	if err != nil {
		return err
	}
	if mode == "FAILED" {
		return errors.New("the provisioning run died immediately on the server — check that /tmp is writable and sh works there")
	}
	if exit != 0 || mode == "" {
		return fmt.Errorf("provision launcher failed (exit %d)", exit)
	}

	// Watch phase: poll the log for new complete lines; the protocol parsing
	// is identical to the old streaming path. Connection loss here cannot
	// hurt the run — reconnect and resume from the same line offset.
	sawDone := false
	failLabel := ""
	var tail []string
	handleLine := func(line string) {
		tail = append(tail, line)
		if len(tail) > 30 {
			tail = tail[1:]
		}
		switch {
		case line == "HYPERDROP-DONE":
			sawDone = true
			return
		case strings.HasPrefix(line, "HYPERDROP-FAIL:"):
			failLabel = strings.TrimPrefix(line, "HYPERDROP-FAIL:")
			return
		}
		if n, label, ok := parseStep(line); ok {
			onEvent(Event{Kind: "step", N: n, Label: label})
		} else {
			onEvent(Event{Kind: "output", Line: line})
		}
	}

	var after int64 // complete log lines already consumed
	var offline time.Duration
	attempt := 0
	for {
		total, status := int64(-1), ""
		exit, err := session.Execute(pollCommand(after), func(line string) {
			if t, s, ok := parsePoll(line); ok {
				total, status = t, s
				return
			}
			handleLine(line)
		})
		if err != nil || exit != 0 || total < 0 {
			// Transport trouble: the run continues server-side. Reconnect
			// with backoff until the offline budget runs out.
			session.Close()
			for {
				if offline >= offlineBudget {
					return ErrWatchLost
				}
				attempt++
				wait := backoffFor(attempt)
				onEvent(Event{Kind: "reconnect"})
				p.sleep(wait)
				offline += wait
				s2, cerr := p.Dialer.Connect(req.Host, port, user, req.Auth)
				if cerr == nil {
					session = s2
					break
				}
			}
			continue
		}
		offline, attempt = 0, 0
		after = total
		if status == "running" {
			p.sleep(p.pollInterval())
			continue
		}
		code, cerr := strconv.Atoi(status)
		if cerr != nil {
			return fmt.Errorf("provision run ended with unreadable exit %q", status)
		}
		if code != 0 || !sawDone {
			label := failLabel
			if label == "" {
				label = fmt.Sprintf("exit %d", code)
			}
			return &ScriptError{Label: label, Tail: tail}
		}
		onEvent(Event{Kind: "done"})
		return nil
	}
}

// backoffFor mirrors the upload retry ladder: 1, 2, 4, 8, then 15 s.
func backoffFor(n int) time.Duration {
	steps := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}
	if n >= 1 && n <= len(steps) {
		return steps[n-1]
	}
	return 15 * time.Second
}

// runScript is the detached wrapper uploaded beside provision.sh: env +
// script, all output to the log, exit code to the marker file.
func runScript(req Request) string {
	return "#!/bin/sh\n" +
		Command(req) + " >>" + RemoteLogPath + " 2>&1\n" +
		"echo $? >" + RemoteExitPath + "\n"
}

// LaunchCommand starts the detached run — or, when one is already going
// (pid alive, no exit file), leaves it alone and reports ATTACHED so the
// client resumes watching it instead of restarting. setsid and nohup are
// each used only when present (redirected fds alone keep a no-PTY exec
// session's children alive); a run that dies within its first second makes
// the launcher report FAILED so the client errors instead of polling a log
// that will never grow.
func LaunchCommand() string {
	return fmt.Sprintf(
		`sh -c 'if [ -f %[1]s ] && [ ! -f %[2]s ] && kill -0 "$(cat %[1]s)" 2>/dev/null; then `+
			`rm -f %[3]s.new %[4]s.new %[5]s.new; echo ATTACHED; else `+
			`mv -f %[3]s.new %[3]s; mv -f %[4]s.new %[4]s; mv -f %[5]s.new %[5]s; chmod 600 %[5]s; `+
			`rm -f %[6]s %[2]s; D=""; command -v setsid >/dev/null 2>&1 && D="setsid"; `+
			`command -v nohup >/dev/null 2>&1 && D="$D nohup"; `+
			`$D sh %[5]s </dev/null >/dev/null 2>&1 & echo $! >%[1]s; sleep 1; `+
			`if kill -0 $! 2>/dev/null || [ -f %[2]s ]; then echo STARTED; else echo FAILED; fi; fi'`,
		RemotePIDPath, RemoteExitPath, RemoteTarballPath, RemoteScriptPath, RemoteRunPath, RemoteLogPath)
}

// pollCommand prints the log's complete lines after line `after` (capturing
// the line count FIRST so nothing is skipped by growth mid-poll, and never
// emitting a half-written final line), then a status marker:
// HYPERDROP-POLL:<total-lines>:<exit-code|running>.
func pollCommand(after int64) string {
	return fmt.Sprintf(
		`sh -c 't=$(wc -l < %[1]s 2>/dev/null || echo 0); `+
			`awk -v a=%[2]d -v b="$t" "NR>a && NR<=b" %[1]s 2>/dev/null; `+
			`if [ -f %[3]s ]; then echo "HYPERDROP-POLL:$t:$(cat %[3]s)"; else echo "HYPERDROP-POLL:$t:running"; fi'`,
		RemoteLogPath, after, RemoteExitPath)
}

// parsePoll extracts the poll status marker: total complete log lines and
// "running" or the run's exit code.
func parsePoll(line string) (total int64, status string, ok bool) {
	rest, found := strings.CutPrefix(line, "HYPERDROP-POLL:")
	if !found {
		return 0, "", false
	}
	totalStr, status, found := strings.Cut(rest, ":")
	if !found {
		return 0, "", false
	}
	t, err := strconv.ParseInt(strings.TrimSpace(totalStr), 10, 64)
	if err != nil {
		return 0, "", false
	}
	return t, strings.TrimSpace(status), true
}

// SudoCheckCommand verifies passwordless sudo without side effects; -n
// makes sudo fail instead of prompting (a prompt would hang a no-PTY exec).
const SudoCheckCommand = "sudo -n true"

// NeedsSudo reports whether provisioning as this SSH user requires
// privilege elevation (anyone but root; empty defaults to root).
func NeedsSudo(user string) bool { return user != "" && user != "root" }

func Command(req Request) string {
	env := []string{"HYPERDROP_TOKEN=" + shellQuote(req.Token)}
	if IsPublicIPv4(req.Host) {
		env = append(env, "HYPERDROP_IP="+shellQuote(req.Host))
	}
	if req.AcmeCA != "" {
		env = append(env, "HYPERDROP_ACME_CA="+shellQuote(req.AcmeCA))
	}
	if NeedsSudo(req.User) {
		// sudo strips the environment, so the vars ride on env(1); -n fails
		// fast if sudo wants a password (the --check preflight catches that
		// with an actionable message before any install starts).
		return "sudo -n env " + strings.Join(env, " ") + " sh " + RemoteScriptPath
	}
	return strings.Join(env, " ") + " sh " + RemoteScriptPath
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func parseStep(line string) (int, string, bool) {
	rest, ok := strings.CutPrefix(line, "HYPERDROP-STEP:")
	if !ok {
		return 0, "", false
	}
	numStr, label, ok := strings.Cut(rest, ":")
	if !ok {
		return 0, "", false
	}
	n, err := strconv.Atoi(numStr)
	if err != nil {
		return 0, "", false
	}
	return n, label, true
}
