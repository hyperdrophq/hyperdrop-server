// Package agents connects AI agents (Claude Code, Claude Desktop, Cursor,
// VS Code, Codex, Gemini CLI, Pi) to an MCP server. Each agent is connected
// the way it supports best: its own CLI, its install link, or a checked edit
// of its config file that keeps every other byte. Plan says exactly what a
// connect or disconnect would do; Apply re-plans and does it.
package agents

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"
)

// Server is the MCP server an agent is connected to.
type Server struct {
	Name       string   // the entry's name: "hyperdrop" or "hyperdrop-server-management"
	Bin        string   // absolute path of the running binary, symlinks resolved
	Args       []string // ["mcp"]
	CodexExtra []string // raw TOML lines added to Codex's table, e.g. `tool_timeout_sec = 86400`
}

// Env carries everything detection, planning and applying depend on, so a
// test can root it in temp directories with fake commands.
type Env struct {
	GOOS         string
	Home         string
	AppData      string // Windows %APPDATA%; "" means <Home>\AppData\Roaming
	LocalAppData string // Windows %LOCALAPPDATA%; "" means <Home>\AppData\Local
	CodexHome    string // "" means <Home>/.codex
	LookPath     func(string) (string, error)
	Run          func(ctx context.Context, name string, args ...string) ([]byte, error)
	OpenURL      func(string) error
	Now          func() time.Time
	UsePath      string // the MCP server's client-use record; "" disables "used"
	// CheckServer starts command with args as an MCP server and answers nil
	// when it initializes and lists at least one tool; nil skips the check,
	// so an entry is never reported verified.
	CheckServer func(ctx context.Context, command string, args []string) error

	// sysRoot prefixes the fixed system paths detection probes
	// (/Applications, /opt/homebrew/bin, /usr/local/bin); "" is the real root.
	sysRoot string
}

// DefaultEnv is the running user's Env: the real home, PATH, commands and
// the platform's URL opener.
func DefaultEnv(usePath string) Env {
	home, _ := os.UserHomeDir()
	return Env{
		GOOS:         runtime.GOOS,
		Home:         home,
		AppData:      os.Getenv("APPDATA"),
		LocalAppData: os.Getenv("LOCALAPPDATA"),
		CodexHome:    os.Getenv("CODEX_HOME"),
		LookPath:     exec.LookPath,
		Run:          runCommand,
		OpenURL:      func(u string) error { return openURL(runtime.GOOS, u) },
		Now:          time.Now,
		UsePath:      usePath,
		CheckServer:  checkServer,
	}
}

// runWaitDelay bounds how long runCommand waits for the command's output to
// close after the command exits or its context ends.
var runWaitDelay = 5 * time.Second

// runCommand runs name with args and answers its combined output. A process
// the command leaves behind holding its output cannot keep runCommand
// waiting past runWaitDelay; when the command itself exited successfully,
// that is not an error.
func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = runWaitDelay
	out, err := cmd.CombinedOutput()
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil
	}
	return out, err
}

// OpenURL hands a link to this system's opener.
func OpenURL(u string) error { return openURL(runtime.GOOS, u) }

// OpenerCommand is the command that hands a link to this system's opener.
func OpenerCommand(u string) *exec.Cmd { return openerCommand(runtime.GOOS, u) }

func openerCommand(goos, u string) *exec.Cmd {
	switch goos {
	case "darwin":
		return darwinOpener(u)
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	}
	return exec.Command("xdg-open", u)
}

// darwinOpener opens u on macOS with the address on the opener's standard
// input, never on its command line: a link can carry a one-time secret (a
// local page's address, a sign-in request), and every user of the Mac can
// read another's command lines. AppleScript's "open location" hands the
// address to the default browser. An address holding a control character
// cannot stand in the script and goes to open(1) as it is.
func darwinOpener(u string) *exec.Cmd {
	for i := 0; i < len(u); i++ {
		if u[i] < 0x20 || u[i] == 0x7f {
			return exec.Command("open", u)
		}
	}
	quoted := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(u)
	cmd := exec.Command("/usr/bin/osascript")
	script := "open location \"" + quoted + "\"\n"
	// The script waits in a pipe before the command starts, so it is read
	// whole even when this process ends the moment the opener has started.
	// One too long for a pipe's buffer is fed while the command runs.
	cmd.Stdin = strings.NewReader(script)
	if len(script) < 8<<10 {
		if r, w, err := os.Pipe(); err == nil {
			w.WriteString(script)
			w.Close()
			cmd.Stdin = r
		}
	}
	return cmd
}

// openURL hands a link to the platform's opener and reaps the opener in the
// background once it exits.
func openURL(goos, u string) error {
	cmd := openerCommand(goos, u)
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}

// WaitOpener runs an opener command and waits up to bound for it to exit,
// so a caller learns whether a window opened: a non-zero exit (xdg-open with
// no browser to hand the link to) is an error at once. An opener still
// running at bound counts as opened and is reaped in the background.
func WaitOpener(cmd *exec.Cmd, bound time.Duration) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case err := <-exited:
		return err
	case <-time.After(bound):
		return nil
	}
}

func (e Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// How is the way a change reaches the agent.
type How string

const (
	HowCLI    How = "cli"    // the agent's own CLI writes its config
	HowLink   How = "link"   // the agent's install link, which asks the person to confirm
	HowConfig How = "config" // a checked edit of the agent's config file
	HowManual How = "manual" // the person adds the entry by hand
)

const (
	opConnect    = "connect"
	opDisconnect = "disconnect"
)

// nothingToRemove is the Display of a disconnect with no entry to remove,
// a change Apply accepts and does nothing for.
const nothingToRemove = "Nothing to remove"

// Change is one planned connect or disconnect, shown in full before Apply.
type Change struct {
	Agent         string   `json:"agent"`
	Op            string   `json:"op"` // "connect" or "disconnect"
	How           How      `json:"how"`
	Command       []string `json:"command,omitempty"` // the argv run (cli); a remove before it shows only in Display
	Display       string   `json:"display"`           // the shell-quoted command line, the link, or the file path
	File          string   `json:"file,omitempty"`    // the file edited (config), or the file the agent's CLI writes
	Entry         string   `json:"entry,omitempty"`   // the entry written (JSON or TOML); a JSON entry takes its file's indent when written
	Backup        bool     `json:"backup,omitempty"`  // Apply writes a backup first
	Restart       string   `json:"restart"`           // the step after, for the agent to load the change
	AsksToConfirm bool     `json:"asksToConfirm,omitempty"`
	Sum           string   `json:"sum,omitempty"` // the config's Snapshot.Sum when planned (config edits)
}

// Status is one agent's row.
type Status struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	How           How        `json:"how"`
	Installed     bool       `json:"installed"`
	State         string     `json:"state"` // "not-connected", "written", "verified", "needs-repair", "manual"
	Detail        string     `json:"detail,omitempty"`
	ConfigPath    string     `json:"configPath,omitempty"`
	Restart       string     `json:"restart,omitempty"`
	UsedAt        *time.Time `json:"usedAt,omitempty"`
	Snippet       string     `json:"snippet,omitempty"`
	AsksToConfirm bool       `json:"asksToConfirm,omitempty"`
}

// agent is one supported agent. how is the way it connects; a disconnect,
// or a connect over an entry already present, may take another way, which
// its plan reports in Change.How.
type agent interface {
	id() string
	name() string
	how() How
	// detect finds the agent: cliPath is its CLI's absolute path when one
	// was found, installed whether the agent is present at all.
	detect(e Env) (cliPath string, installed bool)
	// entryPath is the file the agent keeps our entry in.
	entryPath(e Env) string
	// entryKeys locate our entry in that file: JSON object keys, or for a
	// TOML file the table's dotted name.
	entryKeys(s Server) []string
	// restart is the step after a connect for the agent to start the
	// server; "" when it needs none.
	restart(e Env) string
	plan(e Env, s Server, op string) (planned, error)
}

// planned is a Change with what Apply needs beyond it.
type planned struct {
	Change
	steps [][]string // cli: every argv run in order, the last being Command
	// restore is the argv that puts back an entry the steps before the last
	// remove, run when the last step fails (cli); nil when there is none.
	restore []string
	snap    Snapshot // config: the file as read
	data    []byte   // config: the bytes written
}

func registry() []agent {
	return []agent{claudeCode{}, claudeDesktop{}, cursor{}, vscode{}, codex{}, gemini{}, pi{}}
}

func find(id string) (agent, error) {
	ids := make([]string, 0, len(registry()))
	for _, a := range registry() {
		if a.id() == id {
			return a, nil
		}
		ids = append(ids, a.id())
	}
	sort.Strings(ids)
	return nil, &CodedError{Code: "unknown-agent",
		Message: fmt.Sprintf("unknown agent %q (known: %s)", id, strings.Join(ids, ", "))}
}

// Plan says what connecting or disconnecting agent id would do, without
// running or writing anything.
func Plan(e Env, s Server, id, op string) (Change, error) {
	p, err := plan(e, s, id, op)
	return p.Change, err
}

func plan(e Env, s Server, id, op string) (planned, error) {
	a, err := find(id)
	if err != nil {
		return planned{}, err
	}
	if op != opConnect && op != opDisconnect {
		return planned{}, &CodedError{Code: "unknown-operation",
			Message: fmt.Sprintf("unknown operation %q (connect, disconnect)", op)}
	}
	if op == opConnect && isTranslocated(s.Bin) {
		return planned{}, &CodedError{Code: "translocated",
			Message: "the app is running from a temporary location; move it to Applications, then connect"}
	}
	if a.how() == HowManual {
		return planned{}, &CodedError{Code: "manual-only",
			Message: fmt.Sprintf("%s is connected by hand: follow the steps on its row", a.name())}
	}
	if op == opConnect {
		if _, ok := a.detect(e); !ok {
			return planned{}, notInstalled(a)
		}
	} else {
		ent, err := readEntry(e, s, a)
		if err != nil {
			return planned{}, err
		}
		if !ent.found {
			return planned{Change: Change{Agent: a.id(), Op: op, How: a.how(), Display: nothingToRemove}}, nil
		}
	}
	p, err := a.plan(e, s, op)
	if err != nil {
		return planned{}, err
	}
	p.Agent, p.Op = a.id(), op
	return p, nil
}

func notInstalled(a agent) error {
	return &CodedError{Code: "not-installed", Message: fmt.Sprintf("%s was not found on this computer", a.name())}
}

// Apply re-plans c's agent and operation and carries it out only when the
// fresh plan is the change the person was shown (How, Display, File, Entry,
// Command and the config's Sum all equal); otherwise it answers
// "config-changed" and runs, writes and opens nothing. CLI steps run with a
// 60 s limit each and a failure answers "command-failed" with the output's
// last line; when the last step fails after a remove, the previous entry is
// added back and the message says whether it was restored. A link is handed to OpenURL once. A connect that ran, opened or
// wrote something records the time (Env.Now) beside the use record
// (mcp-connections.json), and a disconnect removes the agent from it; a
// failed record does not fail Apply.
func Apply(ctx context.Context, e Env, s Server, c Change) error {
	changed, err := apply(ctx, e, s, c)
	if err != nil {
		return err
	}
	switch {
	case c.Op == opDisconnect:
		_ = forgetConnection(e.UsePath, c.Agent)
	case changed:
		_ = recordConnection(e.UsePath, c.Agent, e.now())
	}
	return nil
}

// apply carries out c and reports whether it ran, opened or wrote anything.
func apply(ctx context.Context, e Env, s Server, c Change) (bool, error) {
	p, err := plan(e, s, c.Agent, c.Op)
	if err != nil {
		return false, err
	}
	if !sameChange(p.Change, c) {
		what := agentName(c.Agent)
		if c.How == HowConfig && c.File != "" {
			what = c.File
		}
		return false, &CodedError{Code: "config-changed",
			Message: fmt.Sprintf("%s changed since this change was shown; review it again", what)}
	}
	if p.Display == nothingToRemove {
		return false, nil
	}
	switch p.How {
	case HowCLI:
		if e.Run == nil {
			return false, fmt.Errorf("no command runner")
		}
		for i, step := range p.steps {
			if err := runStep(ctx, e, step); err != nil {
				if i > 0 {
					return false, restoreAfter(ctx, e, p.restore, err.(*CodedError))
				}
				return false, err
			}
		}
		return true, nil
	case HowLink:
		if e.OpenURL == nil {
			return false, fmt.Errorf("no link opener")
		}
		return true, e.OpenURL(p.Display)
	case HowConfig:
		if !p.Backup && p.snap.Exists {
			return false, nil // the file already holds exactly this
		}
		_, err := writeChecked(p.snap, p.data, e.now())
		return err == nil, err
	}
	return false, fmt.Errorf("%s cannot be applied", p.How)
}

// sameChange reports whether a fresh plan is the change c describes.
func sameChange(p, c Change) bool {
	return p.How == c.How && p.Display == c.Display && p.File == c.File && p.Entry == c.Entry &&
		p.Sum == c.Sum && slices.Equal(p.Command, c.Command)
}

func agentName(id string) string {
	if a, err := find(id); err == nil {
		return a.name()
	}
	return id
}

// restoreAfter runs restore, the argv that puts back the entry the steps
// before the failed last one removed, and answers failed with the outcome
// added: the previous entry was restored, or it is gone when there is no
// restore or it failed too. The restore runs even when ctx has ended, so a
// cancelled connect still puts the previous entry back.
func restoreAfter(ctx context.Context, e Env, restore []string, failed *CodedError) error {
	msg := "the previous entry was removed, then " + failed.Message
	if len(restore) == 0 {
		return &CodedError{Code: failed.Code, Message: msg + "; the previous entry is gone and could not be restored"}
	}
	if err := runStep(context.WithoutCancel(ctx), e, restore); err != nil {
		return &CodedError{Code: failed.Code,
			Message: msg + "; restoring it failed too (" + err.Error() + "), so the previous entry is gone"}
	}
	return &CodedError{Code: failed.Code, Message: failed.Message + "; the previous entry was restored"}
}

func runStep(ctx context.Context, e Env, argv []string) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	out, err := e.Run(ctx, argv[0], argv[1:]...)
	if err == nil {
		return nil
	}
	msg := lastLine(string(out))
	if msg == "" {
		msg = err.Error()
	}
	return &CodedError{Code: "command-failed", Message: fmt.Sprintf("%s failed: %s", commandLine(e.GOOS, argv), msg)}
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// asksToConfirm reports the agents that ask the person to confirm a new
// server themselves: Cursor's install link and VS Code's trust prompt.
func asksToConfirm(a agent) bool {
	switch a.(type) {
	case cursor, vscode:
		return true
	}
	return false
}

// mcpEntry is the JSON entry written for a stdio server, fields in the order
// agents show them.
type mcpEntry struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

func entryOf(s Server) mcpEntry { return mcpEntry{Command: s.Bin, Args: argsOf(s)} }

func argsOf(s Server) []string {
	if s.Args == nil {
		return []string{}
	}
	return s.Args
}

// GenericSnippet is the mcpServers block for any agent that reads that shape.
func GenericSnippet(s Server) string {
	data, _ := json.MarshalIndent(map[string]any{"mcpServers": map[string]mcpEntry{s.Name: entryOf(s)}}, "", "  ")
	return string(data)
}

func manualSnippet(a agent, e Env, s Server) string {
	return "Install the MCP adapter once:\n  pi install npm:pi-mcp-adapter\nThen add this to " +
		a.entryPath(e) + " and restart Pi:\n" + GenericSnippet(s)
}

// commandLine renders argv as a command line for goos: a POSIX shell's, or on
// Windows the double-quoted form CommandLineToArgvW (so every program built
// on the C runtime, Go's included) reads back and cmd.exe passes through.
// Single quotes mean nothing there: 'C:\…\hyperdrop.exe' mcp names a
// program called 'C:\…\hyperdrop.exe', quotes and all.
func commandLine(goos string, argv []string) string {
	quote := shellQuote
	if goos == "windows" {
		quote = windowsQuote
	}
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = quote(a)
	}
	return strings.Join(parts, " ")
}

// windowsQuote is s as one argument of a Windows command line: bare when
// nothing in it splits the line or means something to cmd.exe, otherwise in
// double quotes, a quote escaped by a backslash and the backslashes before
// a quote (the closing one included) doubled. Backslashes anywhere else are
// literal, so C:\bin\hyperdrop.exe stays as it is.
func windowsQuote(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\"&|<>^") {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			slashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes+1))
			slashes = 0
		default:
			slashes = 0
		}
		b.WriteByte(s[i])
	}
	b.WriteString(strings.Repeat(`\`, slashes))
	b.WriteByte('"')
	return b.String()
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_@%+=:,./-", r)) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// cliPlan is a change made by the agent's CLI: steps run in order, the last
// being the Command the Change carries.
func cliPlan(a agent, e Env, file, restart string, steps ...[]string) (planned, error) {
	cli, _ := a.detect(e)
	if cli == "" {
		return planned{}, notInstalled(a)
	}
	shown := make([]string, len(steps))
	for i := range steps {
		steps[i] = append([]string{cli}, steps[i]...)
		shown[i] = commandLine(e.GOOS, steps[i])
	}
	return planned{
		Change: Change{How: HowCLI, Command: steps[len(steps)-1], Display: strings.Join(shown, " && "),
			File: file, Restart: restart},
		steps: steps,
	}, nil
}

// jsonConfigPlan is a checked edit of a JSON (or JSONC) config: connect sets
// our entry to value, disconnect removes it.
func jsonConfigPlan(a agent, e Env, s Server, op string, value any, restart string) (planned, error) {
	path := a.entryPath(e)
	data, snap, err := readConfig(path)
	if err != nil {
		return planned{}, &CodedError{Code: "config-unreadable", Message: fmt.Sprintf("%s: %v", path, err)}
	}
	keys := a.entryKeys(s)
	var out []byte
	var entry string
	if op == opConnect {
		out, err = setJSONEntry(data, keys, value)
		raw, _ := json.MarshalIndent(value, "", "  ")
		name, _ := json.Marshal(keys[len(keys)-1])
		entry = string(name) + ": " + string(raw)
	} else {
		out, _, err = removeJSONEntry(data, keys)
	}
	if err != nil {
		return planned{}, namePath(err, path)
	}
	return configPlanned(snap, data, out, entry, restart), nil
}

func configPlanned(snap Snapshot, before, after []byte, entry, restart string) planned {
	return planned{
		Change: Change{How: HowConfig, Display: snap.Path, File: snap.Path, Entry: entry,
			Backup: snap.Exists && string(before) != string(after), Restart: restart, Sum: snap.Sum},
		snap: snap,
		data: after,
	}
}

// namePath puts the file's path in front of a coded error's message.
func namePath(err error, path string) error {
	if ce, ok := err.(*CodedError); ok {
		return &CodedError{Code: ce.Code, Message: path + ": " + ce.Message}
	}
	return fmt.Errorf("%s: %w", path, err)
}

// entryState is our entry as an agent's file holds it.
type entryState struct {
	found   bool
	command string
	args    []string
}

// readEntry reads our entry from the agent's file. A missing file holds no
// entry; a file that does not parse answers "config-unreadable" naming it.
func readEntry(e Env, s Server, a agent) (entryState, error) {
	path := a.entryPath(e)
	data, _, err := readConfig(path)
	if err != nil {
		return entryState{}, &CodedError{Code: "config-unreadable", Message: fmt.Sprintf("%s: %v", path, err)}
	}
	keys := a.entryKeys(s)
	if strings.HasSuffix(path, ".toml") {
		doc, err := decodeTOML(data)
		if err != nil {
			return entryState{}, namePath(err, path)
		}
		return tomlEntry(doc, keys), nil
	}
	val, err := parseHuJSON(data)
	if err != nil {
		return entryState{}, namePath(err, path)
	}
	found := val.Find(jsonPointer(keys))
	if found == nil {
		return entryState{}, nil
	}
	v := found.Clone()
	v.Standardize()
	var ent mcpEntry
	_ = json.Unmarshal(v.Pack(), &ent)
	return entryState{found: true, command: ent.Command, args: ent.Args}, nil
}

// tomlEntry reads the command and args of the entry at keys in a decoded
// TOML file, whatever form it was written in: a table, a quoted header or
// an inline table.
func tomlEntry(doc map[string]any, keys []string) entryState {
	v, found := tomlValue(doc, keys)
	if !found {
		return entryState{}
	}
	st := entryState{found: true}
	table, _ := v.(map[string]any)
	st.command, _ = table["command"].(string)
	if args, ok := table["args"].([]any); ok {
		st.args = []string{}
		for _, a := range args {
			st.args = append(st.args, fmt.Sprint(a))
		}
	}
	return st
}

// tomlQuote writes s as a TOML basic string.
func tomlQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
