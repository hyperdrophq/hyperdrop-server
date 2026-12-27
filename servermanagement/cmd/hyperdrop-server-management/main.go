// hyperdrop-server-management is HyperDrop Server Management, a standalone app. Every
// start first finishes or undoes a self-update a crash interrupted
// (update.Recover). Given a known command as its first argument it runs
// Server Management's own command line (or, for mcp, its MCP server on stdio)
// instead of opening the wizard; otherwise it opens the setup window, whose
// door is a hyperdrop-server-management:// URL as the one positional argument.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	servermanagement "hyperdrop/servermanagement"
	"hyperdrop/servermanagement/cli"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/native"
	"hyperdrop/servermanagement/scheme"
	"hyperdrop/servermanagement/servers"
	"hyperdrop/servermanagement/update"
	"hyperdrop/servermanagement/window"
)

func main() {
	exe := executable()
	if exe != "" {
		update.Recover(exe)
	}
	args := os.Args[1:]
	if route(args) {
		if args[0] == "mcp" {
			os.Exit(runMCP(args[1:]))
		}
		os.Exit(runCLI(args, exe))
	}
	runGUI(args, exe)
}

// selfUpdateFor is the SelfUpdate of the program at exe, or nil when its
// path is unknown and it cannot replace itself.
func selfUpdateFor(exe string) *cli.SelfUpdate {
	if exe == "" {
		return nil
	}
	return cli.NewSelfUpdate(exe)
}

// route reports whether args name one of the CLI's own commands
// (cli.Commands), which takes over the process instead of opening the
// window. An empty command line always opens the window.
func route(args []string) bool {
	if len(args) == 0 {
		return false
	}
	for _, c := range cli.Commands {
		if args[0] == c {
			return true
		}
	}
	return false
}

// runCLI runs Server Management's command line against this install's own
// config directory and answers its exit code; exe is the running program,
// which update replaces. A command with no terminal
// for a secret runs as a job whose Server Management window asks for it
// (cli.JobWindow), over the runners the MCP server uses, and is refused
// before it dials on a machine where no window can open.
func runCLI(args []string, exe string) int {
	registerScheme(exe, scheme.RegisterThisUser, os.Stderr)
	home, configDir, err := configPaths()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	go handleSignals(sig, cancel, captureTerminal(), os.Exit)
	list := servers.Store{Path: filepath.Join(configDir, "servers.json")}
	actions := native.New(configDir, home, servermanagement.Build)
	env := cli.TerminalEnv()
	env.ConfigDir = configDir
	env.Update = selfUpdateFor(exe)
	env.Window = cli.JobWindow(configDir, jobs.Deps{Actions: actions, Servers: list, Home: home},
		window.OpenInBrowser, window.CanOpenScheme("hyperdrop"),
		func() bool { return jobs.CanOpenWindow(runtime.GOOS, os.Getenv, exec.LookPath) })
	return cli.Run(ctx, actions, list, env, args)
}

// registerScheme names exe as this user's hyperdrop-server-management:
// handler through register (scheme.RegisterThisUser, which writes only on
// Windows and only when the registry names another path), so the desktop
// app's Remove and "Can't get a code?" reach this program. A failure is a
// line on stderr: the run goes on, and the app then shows Server
// Management's steps instead.
func registerScheme(exe string, register func(string) (bool, error), stderr io.Writer) {
	if !scheme.Registrable(exe) {
		return
	}
	if _, err := register(exe); err != nil {
		fmt.Fprintf(stderr, "could not register the %s: scheme: %v\n", servermanagement.Scheme, err)
	}
}

// usageText is the window's own --help: its flags and, one line each, the
// commands route sends to the CLI, whose own flags are theirs to describe.
const usageText = `Usage: hyperdrop-server-management [--browser] [--version] [hyperdrop-server-management://...]

With no arguments, or a hyperdrop-server-management:// URL, opens the setup window.

  --browser   open the wizard in the default browser instead of a window
  --version   print version and build
  --job <id>  open one agent job's window; jobs.Launch runs this, not a person

Commands:
  install     install the newest server over SSH and hand back its admin password and join code
  check       dial a box over SSH and read its kernel and sudo verdict
  rescue      list a server's accounts, or set one's password or turn its second factor off, over SSH
  reset-2fa   turn an account's second factor off over SSH (rescue --clear-2fa)
  remove      uninstall HyperDrop from a box over SSH
  auto-update print, or turn on or off, whether a box's server installs updates on its own, over SSH
  servers     list, add or forget the servers this install knows
  update      replace this Server Management with the newest signed release
  mcp         serve Server Management's MCP server on stdin and stdout for an AI agent

Without a terminal, install, rescue, reset-2fa and remove ask for the SSH
password in a Server Management window, rescue asks there for the new
password and the confirmation too, and install shows the admin password and
join code there unless --reveal is passed.

Run "hyperdrop-server-management <command> --help" for a command's own flags.
`

// guiFlags is the window's own flag set: --browser, --version and --job.
// Parse errors and usage are left to the caller so a test can drive it
// without exiting the process.
func guiFlags() (fs *flag.FlagSet, browser, version *bool, job *string) {
	fs = flag.NewFlagSet("hyperdrop-server-management", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	browser = fs.Bool("browser", false, "open the wizard in the default browser instead of a window")
	version = fs.Bool("version", false, "print version and build")
	job = fs.String("job", "", "open one agent job's window")
	return fs, browser, version, job
}

// parseArgs is the window's own argument parsing: --browser, --version,
// --job <id>, and at most one hyperdrop-server-management:// URL naming the
// door to open. --job and a URL never come together: jobs.Launch calls
// this process with --job alone, and a hyperdrop-server-management://job/<id>
// URL names the same door another way (an OS opening the link directly).
// Any other flag is a usage error, and -h or --help answers flag.ErrHelp.
func parseArgs(args []string) (browser, version bool, door *servermanagement.Door, err error) {
	fs, b, v, j := guiFlags()
	if err := fs.Parse(args); err != nil {
		return false, false, nil, err
	}
	if *j != "" {
		if len(fs.Args()) > 0 {
			return false, false, nil, errors.New("--job takes no hyperdrop-server-management:// URL")
		}
		return *b, *v, &servermanagement.Door{Flow: "job", Launch: map[string]string{"id": *j}}, nil
	}
	door, err = doorFromArgs(fs.Args())
	return *b, *v, door, err
}

// doorFromArgs is the door the one positional hyperdrop-server-management://
// URL names, or nil when the window opens on its own.
func doorFromArgs(args []string) (*servermanagement.Door, error) {
	if len(args) > 1 {
		return nil, errors.New("at most one hyperdrop-server-management:// URL")
	}
	if len(args) == 1 {
		d, err := servermanagement.ParseDoor(args[0])
		if err != nil {
			return nil, fmt.Errorf("%q: %w", args[0], err)
		}
		return &d, nil
	}
	return nil, nil
}

// runGUI opens the setup window; exe is the running program, which the
// banner's Update now replaces.
func runGUI(args []string, exe string) {
	browser, version, door, err := parseArgs(args)
	if err == flag.ErrHelp {
		fmt.Fprint(os.Stderr, usageText)
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if version {
		fmt.Printf("%s %d\n", servermanagement.Version, servermanagement.Build)
		return
	}
	registerScheme(exe, scheme.RegisterThisUser, os.Stderr)
	home, configDir, err := configPaths()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if door != nil && door.Flow == "job" {
		runJob(configDir, door.Launch["id"], browser, dialJobPort, openJobWindow)
		return
	}
	opts := wizardOptions{configDir: configDir, home: home, door: door, preferBrowser: browser, selfUpdate: selfUpdateFor(exe)}
	if err := runWizard(context.Background(), opts); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// configPaths is the home directory and Server Management's own config
// directory this process runs against.
func configPaths() (home, configDir string, err error) {
	home, err = os.UserHomeDir()
	if err != nil {
		return "", "", fmt.Errorf("no home directory: %w", err)
	}
	configDir = servermanagement.ConfigDir(runtime.GOOS, home, os.Getenv("XDG_CONFIG_HOME"), os.Getenv("APPDATA"))
	return home, configDir, nil
}
