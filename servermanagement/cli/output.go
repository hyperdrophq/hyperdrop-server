package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hyperdrop/core/provision"
	"hyperdrop/core/signinannounce"
	"io"
	"strings"
	"sync"

	"hyperdrop/servermanagement/flow"
)

// usageError is a command line refused before anything runs: exit 2.
type usageError struct{ code, message string }

func (e *usageError) Error() string { return e.message }

// usagef is a usage error with code "usage".
func usagef(format string, a ...any) error {
	return &usageError{code: "usage", message: fmt.Sprintf(format, a...)}
}

// failure is one refusal as --json writes it.
type failure struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// errHelpShown is parse's answer to -h or --help once the command's help
// is written: fail turns it into exit 0 and writes nothing more.
var errHelpShown = errors.New("help shown")

// fail reports err and answers the exit code: 2 for a usage error, else 1,
// and 0 for errHelpShown, which it does not report. The code written is
// err's own when it carries one (a usage error, or a flow.CodedError with a
// code), else code. With --json it is one {"code","message"} object on
// stdout, else "error: <message>" on stderr.
func fail(env Env, jsonMode bool, code string, err error) int {
	if errors.Is(err, errHelpShown) {
		return 0
	}
	var ue *usageError
	var ce *flow.CodedError
	switch {
	case errors.As(err, &ue):
		code = ue.code
	case errors.As(err, &ce) && ce.Code != "":
		code = ce.Code
	}
	if jsonMode {
		writeJSON(env.Stdout, failure{Code: code, Message: err.Error()})
	} else {
		fmt.Fprintf(env.Stderr, "error: %s\n", err.Error())
	}
	if ue != nil || code == "usage" {
		return 2
	}
	return 1
}

// answer writes a command's result: v as one JSON object on stdout with
// --json, else human as a line on stdout. It answers exit code 0.
func answer(env Env, jsonMode bool, v any, human string) int {
	if jsonMode {
		writeJSON(env.Stdout, v)
	} else {
		fmt.Fprintln(env.Stdout, human)
	}
	return 0
}

// warn writes a warning line on stderr, which --json leaves free.
func warn(env Env, format string, a ...any) {
	fmt.Fprintf(env.Stderr, "warning: "+format+"\n", a...)
}

// terminalWriter writes what a person reads. A box's words (its log, an
// error, its domain) pass through it, so what a terminal acts on rather than
// shows is dropped (signinannounce.Printable), all but the newline and the
// tab. Every command writes whole lines or cells, so no character is split
// between two writes.
type terminalWriter struct{ io.Writer }

func (w terminalWriter) Write(p []byte) (int, error) {
	var b strings.Builder
	for i, line := range strings.Split(string(p), "\n") {
		if i > 0 {
			b.WriteByte('\n')
		}
		for j, cell := range strings.Split(line, "\t") {
			if j > 0 {
				b.WriteByte('\t')
			}
			b.WriteString(signinannounce.Printable(cell))
		}
	}
	if _, err := io.WriteString(w.Writer, b.String()); err != nil {
		return 0, err
	}
	return len(p), nil
}

// writeJSON writes v whole: JSON's encoding escapes control characters.
func writeJSON(w io.Writer, v any) {
	if t, ok := w.(terminalWriter); ok {
		w = t.Writer
	}
	data, err := json.Marshal(v)
	if err != nil {
		data, _ = json.Marshal(failure{Code: "internal", Message: err.Error()})
	}
	fmt.Fprintf(w, "%s\n", data)
}

// wantsJSON reports whether args ask for --json, for the refusals written
// before the flags parse.
func wantsJSON(args []string) bool {
	for _, a := range args {
		switch a {
		case "--json", "-json", "--json=true", "-json=true":
			return true
		}
	}
	return false
}

// outputFlags are --json and --progress, which every command takes.
type outputFlags struct {
	json     bool
	progress string
}

func addOutputFlags(fs *flag.FlagSet) *outputFlags {
	o := &outputFlags{}
	fs.BoolVar(&o.json, "json", false, "answer with one JSON object on stdout")
	fs.StringVar(&o.progress, "progress", "", `"json" writes progress as JSON lines on stderr`)
	return o
}

// newFlags is a flag set for command that reports errors to its caller
// rather than printing them.
func newFlags(command string) *flag.FlagSet {
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// synopses are each command's one-line usage, by flag set name.
var synopses = map[string]string{
	"install":        "install [ssh flags] (--domain D | --free-name NAME) [--admin-user N] [--reset-admin] [--no-auto-update] [--no-audit-log] [--reveal] [--json] [--progress=json]",
	"check":          "check [ssh flags] [--json]",
	"rescue":         "rescue [ssh flags] (--list | --account A [--set-password] [--clear-2fa]) [--json] [--progress=json]",
	"reset-2fa":      "reset-2fa [ssh flags] --account A [--json] [--progress=json]",
	"remove":         "remove [ssh flags] [--purge] --confirm HOST [--json] [--progress=json]",
	"auto-update":    "auto-update [on|off] [ssh flags] [--json] [--progress=json]",
	"servers list":   "servers list [--json]",
	"servers add":    "servers add [ssh flags] [--json]",
	"servers forget": "servers forget <id|host> [--json]",
	"update":         "update [--json] [--progress=json]",
}

// windowNote is the help's note for the commands that run as a job when
// the command line has no terminal for a secret.
const windowNote = "Without a terminal and without --password-stdin (or --key-pass-stdin for a key with a passphrase), the Server Management window asks for the SSH password or passphrase, and the command prints its progress on stderr until the job ends. Ctrl-C cancels it."

// notes are each command's help notes after its synopsis, by flag set
// name.
var notes = map[string]string{
	"install":     windowNote + "\nWhen stdout is not a terminal, the Server Management window shows the admin password and join code and the answer only says whether they were saved (credentialsSaved); --reveal prints them instead. Ctrl-C before they are saved drops them.",
	"rescue":      "--list prints every account on the server (administrators only on a server older than " + provision.AccountRescueSince + ") and changes nothing. --account sets a new password, turns two-factor off, or both; the new password is typed twice at a no-echo prompt, never passed as a flag. Without a terminal for it, or for the SSH password or passphrase, the Server Management window asks, shows the accounts and asks you to confirm the rescue, and the command prints its progress on stderr until the job ends. Ctrl-C cancels it.",
	"reset-2fa":   windowNote + "\nThe same as rescue --account A --clear-2fa.",
	"remove":      windowNote + "\nThe window also asks you to confirm the removal by typing the host.",
	"auto-update": "Without on or off it prints whether the server installs each new signed HyperDrop release on its own. It runs the server's own auto-update subcommand over SSH beside the running server, which checks for a release at once when turned on; a server older than " + provision.AutoUpdateSince + " is refused. The SSH password comes from --password-stdin or a terminal prompt. To change it signed in as an administrator instead, use Automatic updates… on the server's row in the Server Management window, or the server's card in HyperDrop.",
	"update":      "Downloads the newest Server Management release when it has a signed build for this computer, checks its signature and replaces this copy with it; otherwise it names the download page. It is refused while a setup job or a check runs. It does not restart the window; open Server Management again to use the new version.",
}

// parse parses args into fs and o; a malformed line, a stray argument or an
// unknown --progress mode is a usage error. -h or --help writes the
// command's synopsis and its flags on stdout and answers errHelpShown.
func parse(env Env, fs *flag.FlagSet, o *outputFlags, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(env.Stdout, "usage: hyperdrop-server-management %s\n", synopses[fs.Name()])
			if n := notes[fs.Name()]; n != "" {
				fmt.Fprintf(env.Stdout, "\n%s\n\n", n)
			}
			fs.SetOutput(env.Stdout)
			fs.PrintDefaults()
			return errHelpShown
		}
		return usagef("%s: %v", fs.Name(), err)
	}
	if fs.NArg() > 0 {
		return usagef("%s: unexpected argument %q", fs.Name(), fs.Arg(0))
	}
	if o.progress != "" && o.progress != "json" {
		return usagef("%s: --progress takes json, not %q", fs.Name(), o.progress)
	}
	return nil
}

// eventJSON is one progress event as --progress=json writes it.
type eventJSON struct {
	Event  string       `json:"event"`
	N      int          `json:"n,omitempty"`
	Of     int          `json:"of,omitempty"`
	Label  string       `json:"label,omitempty"`
	Line   string       `json:"line,omitempty"`
	Done   int64        `json:"done,omitempty"`
	Total  int64        `json:"total,omitempty"`
	Record *flow.Record `json:"record,omitempty"`
}

// progress returns the onEvent a run reports through, writing on stderr:
// with mode "json" each event as a JSON line, else a plain line per step
// ("[n/of] label"), phase ("connecting...", once while it repeats) and
// output ("    <line>"), plus the DNS records, the learnt host key, a
// reconnect and a free name's approval link.
func progress(env Env, mode string) func(flow.Event) {
	var mu sync.Mutex
	if mode == "json" {
		return func(e flow.Event) {
			mu.Lock()
			defer mu.Unlock()
			writeJSON(env.Stderr, eventJSON{Event: e.Kind, N: e.N, Of: e.Of, Label: e.Label, Line: e.Line,
				Done: e.Done, Total: e.Total, Record: e.Record})
		}
	}
	lastPhase := ""
	return func(e flow.Event) {
		mu.Lock()
		defer mu.Unlock()
		if e.Kind != "phase" {
			lastPhase = ""
		}
		switch e.Kind {
		case "step":
			fmt.Fprintf(env.Stderr, "[%d/%d] %s\n", e.N, e.Of, e.Label)
		case "phase":
			if e.Label != lastPhase {
				fmt.Fprintf(env.Stderr, "%s...\n", phaseText(e.Label))
			}
			lastPhase = e.Label
		case "output":
			fmt.Fprintf(env.Stderr, "    %s\n", e.Line)
		case "record":
			if e.Record != nil {
				fmt.Fprintf(env.Stderr, "    DNS record: %s %s %s\n", e.Record.Type, e.Record.Host, e.Record.Value)
			}
		case "hostkey":
			fmt.Fprintf(env.Stderr, "    host key: %s\n", e.Line)
		case "reconnect":
			fmt.Fprintln(env.Stderr, "connection lost, reconnecting (the install keeps running on the server)...")
		case "approve":
			fmt.Fprintf(env.Stderr, "Approve this server for %s: %s\n", e.Label, e.Line)
		}
	}
}

// phaseText is a phase's plain-line wording; an unknown phase is its name.
func phaseText(phase string) string {
	switch phase {
	case "connect":
		return "connecting"
	case "upload":
		return "uploading the server"
	case "dns-record":
		return "DNS records"
	case "dns-wait":
		return "waiting for DNS (usually a few minutes)"
	case "cert":
		return "waiting for the certificate (up to a minute)"
	}
	return phase
}
