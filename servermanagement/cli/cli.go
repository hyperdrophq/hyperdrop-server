// Package cli is Server Management's command line: `hyperdrop-server-management
// <command> [flags]`. It drives the same actions the wizard uses, through
// Jobs, and obeys the secret rule: a password comes in only from stdin on
// request, a no-echo prompt on a terminal, or the Server Management window, and
// a credential goes out only to a terminal, to the window, or on request
// (--reveal).
//
// When install, rescue, reset-2fa or remove has no terminal for a secret
// (the SSH password or a key's passphrase with no stdin flag, a rescue's
// new password, or an install's admin password and join code with stdout
// not a terminal and no --reveal), the command runs as a job (Env.Window) over the runners the
// MCP server uses: its window asks for what the command line could not
// read and shows the credentials, the command prints the job's progress
// on stderr, and its answer carries no secret. The command ends with the
// job, and Ctrl-C cancels it, dropping credentials not yet saved. On a
// machine where no window can open (no display, or no xdg-open), such a
// command is refused window-failed before it dials.
//
// Output follows the client CLI's conventions: with --json exactly one JSON
// object on stdout (the answer, or {"code","message"} on failure), progress
// on stderr (JSON lines with --progress=json, else plain lines), and the
// exit code 0 on success, 1 on failure, 2 on a usage error.
package cli

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/native"
	"hyperdrop/servermanagement/servers"
)

// Jobs is what the CLI drives; *native.Actions satisfies it.
type Jobs interface {
	Check(ctx context.Context, f flow.ConnectForm) (flow.CheckResult, error)
	Provision(ctx context.Context, f flow.InstallForm, onEvent func(flow.Event), ask func(flow.Question) flow.Answer) (flow.Installed, error)
	ClaimName(ctx context.Context, name string, in flow.Installed, code string) (flow.Claim, error)
	SignOut(ctx context.Context, in flow.Installed) error
	JoinCode(ctx context.Context, server, user, password string) (string, string, error)
	ResetSecondFactor(ctx context.Context, f flow.ConnectForm, account string, onEvent func(flow.Event)) (flow.ResetResult, error)
	ListAccounts(ctx context.Context, f flow.ConnectForm, onEvent func(flow.Event)) (flow.AccountList, error)
	RescueAccount(ctx context.Context, f flow.ConnectForm, r flow.RescueRequest, onEvent func(flow.Event)) (flow.RescueResult, error)
	Uninstall(ctx context.Context, f flow.ConnectForm, purge bool, onEvent func(flow.Event)) error
	AutoUpdateOverSSH(ctx context.Context, f flow.ConnectForm, set *bool, onEvent func(flow.Event)) (flow.AutoUpdateState, error)
	// Identity probes a listed server's health alone; LatestRelease names
	// the newest released server, or nothing when that is unknown.
	Identity(ctx context.Context, r servers.Row) native.Status
	LatestRelease(ctx context.Context) string
	AddExisting(ctx context.Context, f flow.ConnectForm) (servers.Row, error)
}

var _ Jobs = (*native.Actions)(nil)

// Env is the process around a command; tests fill it with buffers.
type Env struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	StdinTTY       bool                                // stdin is a terminal (prompts allowed)
	StdoutTTY      bool                                // stdout is a terminal (secrets may be printed)
	ReadSecret     func(prompt string) (string, error) // no-echo prompt; nil when StdinTTY is false
	Home           string
	// ConfigDir is Server Management's config directory, whose jobs directory
	// holds the per-target locks a command takes while it dials a box.
	ConfigDir string
	Now       func() time.Time
	// Window runs a command as a job whose Server Management window takes the
	// secrets the command line has no terminal for; nil when no window can
	// open, which leaves those secrets refused.
	Window Windowed
	// Update is how update replaces this Server Management; nil refuses it
	// update-unavailable.
	Update *SelfUpdate
}

// Commands names the subcommands main routes away from the window: every
// one Run implements, and mcp, the MCP server on stdio, which main serves
// itself.
var Commands = []string{"install", "check", "rescue", "reset-2fa", "remove", "auto-update", "servers", "update", "mcp"}

// command runs one subcommand with the arguments after its name and answers
// the exit code.
type command func(ctx context.Context, jobs Jobs, list servers.Store, env Env, args []string) int

// commands are the subcommands this build implements.
var commands = map[string]command{
	"check":       runCheck,
	"install":     runInstall,
	"rescue":      runRescue,
	"reset-2fa":   runReset,
	"remove":      runRemove,
	"auto-update": runAutoUpdate,
	"servers":     runServers,
	"update":      runUpdate,
}

// Run executes args[0] with the rest as flags and answers the exit code.
func Run(ctx context.Context, jobs Jobs, list servers.Store, env Env, args []string) int {
	env.Stdout, env.Stderr = terminalWriter{env.Stdout}, terminalWriter{env.Stderr}
	if len(args) == 0 {
		return fail(env, false, "usage", usagef("name a command: %s", strings.Join(Commands, ", ")))
	}
	run, ok := commands[args[0]]
	if !ok {
		return fail(env, wantsJSON(args[1:]), "usage",
			usagef("unknown command %q: the commands are %s", args[0], strings.Join(Commands, ", ")))
	}
	return run(ctx, jobs, list, env, args[1:])
}

// The job kinds lockTarget records, named apart from package jobs because
// the commands' own parameter is called jobs.
const (
	jobKindInstall        = jobs.KindInstall
	jobKindResetTwoFactor = jobs.KindResetTwoFactor
	jobKindRemove         = jobs.KindRemove
	jobKindRescueAccount  = jobs.KindRescueAccount
)

// lockTarget takes target's lock (jobs.LockTarget) in env's config
// directory for a command of kind that dials the box itself, so it never
// runs beside a job on the same box (a held target is refused job-running)
// nor beside a self-update (updating). A command that runs as a job takes
// no lock of its own, its job holding the target instead.
func lockTarget(env Env, target flow.ConnectForm, kind jobs.Kind) (unlock func(), err error) {
	if env.ConfigDir == "" {
		return nil, errors.New("no config directory to lock the target in")
	}
	return jobs.LockTarget(env.ConfigDir, target, jobs.Doing(kind, target.Host))
}

// holdBusy holds the busy lock (jobs.HoldBusy) in env's config directory
// for a command that dials host without taking its target, so no
// self-update runs meanwhile.
func holdBusy(env Env, host string) (unlock func(), err error) {
	if env.ConfigDir == "" {
		return nil, errors.New("no config directory to hold the busy lock in")
	}
	return jobs.HoldBusy(env.ConfigDir, jobs.Checking(host))
}
