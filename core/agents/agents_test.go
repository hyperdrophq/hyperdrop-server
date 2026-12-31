package agents

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

// desktopServer is HyperDrop Desktop's entry, with the Codex extras its long
// uploads need.
var desktopServer = Server{
	Name:       "hyperdrop",
	Bin:        "/Applications/HyperDrop.app/Contents/Resources/hyperdrop",
	Args:       []string{"mcp"},
	CodexExtra: []string{"tool_timeout_sec = 86400", `default_tools_approval_mode = "writes"`},
}

// setupServer is Server Management's entry: no Codex extras, and a space in the
// binary's path so shell quoting shows.
var setupServer = Server{
	Name: "hyperdrop-server-management",
	Bin:  "/Applications/HyperDrop Server Management.app/Contents/MacOS/hyperdrop-server-management",
	Args: []string{"mcp"},
}

// recorder captures every command Run and every link OpenURL receives.
type recorder struct {
	mu     sync.Mutex
	runs   [][]string
	opened []string
	out    []byte
	err    error
}

// allRuns is every command run so far.
func (r *recorder) allRuns() [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.runs)
}

var errNotFound = errors.New("not found")

// testEnv is a darwin Env rooted in temp directories: a home, a system root
// for the fixed candidate paths, no CLI findable on PATH, and fakes for Run
// and OpenURL. Nothing here reaches the real home or a real agent CLI.
func testEnv(t *testing.T) (Env, *recorder) {
	t.Helper()
	rec := &recorder{}
	e := Env{
		GOOS:     "darwin",
		Home:     t.TempDir(),
		LookPath: func(string) (string, error) { return "", errNotFound },
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			rec.mu.Lock()
			defer rec.mu.Unlock()
			rec.runs = append(rec.runs, append([]string{name}, args...))
			return rec.out, rec.err
		},
		OpenURL: func(u string) error { rec.opened = append(rec.opened, u); return nil },
		Now:     func() time.Time { return time.Date(2026, 9, 28, 14, 3, 5, 0, time.UTC) },
		SysRoot: t.TempDir(),
	}
	return e, rec
}

// onPath makes LookPath find the named CLIs under /opt/bin.
func onPath(e *Env, names ...string) {
	e.LookPath = func(file string) (string, error) {
		for _, n := range names {
			if n == file {
				return "/opt/bin/" + file, nil
			}
		}
		return "", errNotFound
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func mkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

func codeOf(err error) string {
	var ce *CodedError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func backups(t *testing.T, path string) []string {
	t.Helper()
	got, _ := filepath.Glob(path + ".hyperdrop-backup-*")
	return got
}

func TestListKnowsSevenAgentsInOrder(t *testing.T) {
	e, _ := testEnv(t)
	got := List(context.Background(), e, desktopServer)
	want := []string{"claude-code", "claude-desktop", "cursor", "vscode", "codex", "gemini", "pi"}
	if len(got) != len(want) {
		t.Fatalf("got %d agents: %+v", len(got), got)
	}
	for i, id := range want {
		if got[i].ID != id || got[i].Name == "" || got[i].How == "" {
			t.Fatalf("agent %d = %+v, want id %s with a name and how", i, got[i], id)
		}
		if got[i].Installed {
			t.Fatalf("%s detected in an empty home", id)
		}
	}
}

func TestListStateFromTheEntry(t *testing.T) {
	e, _ := testEnv(t)
	writeFile(t, filepath.Join(e.Home, ".cursor", "mcp.json"),
		`{"mcpServers":{"hyperdrop":{"command":"/x","args":["mcp"]}}}`)
	writeFile(t, filepath.Join(e.Home, ".codex", "config.toml"),
		"[mcp_servers.hyperdrop]\ncommand = \"/x\"\n")
	if err := os.MkdirAll(filepath.Join(e.Home, ".pi"), 0o755); err != nil {
		t.Fatal(err)
	}
	states := map[string]Status{}
	for _, st := range List(context.Background(), e, desktopServer) {
		states[st.ID] = st
	}
	for id, want := range map[string]string{
		"cursor": "needs-repair", "codex": "needs-repair", "claude-code": "not-connected",
		"claude-desktop": "not-connected", "vscode": "not-connected",
		"gemini": "not-connected", "pi": "manual",
	} {
		if states[id].State != want {
			t.Fatalf("%s state %q, want %q", id, states[id].State, want)
		}
	}
	if !states["cursor"].Installed || !states["codex"].Installed {
		t.Fatal("a config dir that exists marks the agent installed")
	}
	if states["cursor"].ConfigPath != filepath.Join(e.Home, ".cursor", "mcp.json") {
		t.Fatalf("cursor configPath %q", states["cursor"].ConfigPath)
	}
	if !states["cursor"].AsksToConfirm || !states["vscode"].AsksToConfirm || states["codex"].AsksToConfirm {
		t.Fatal("Cursor and VS Code ask the person to confirm; Codex does not")
	}
	if states["pi"].Snippet == "" || states["cursor"].Snippet != "" {
		t.Fatalf("only Pi carries a snippet: %+v", states["pi"])
	}
}

func TestListPiWithOurEntryLeavesManual(t *testing.T) {
	e, _ := testEnv(t)
	writeFile(t, filepath.Join(e.Home, ".pi", "agent", "mcp.json"),
		`{"mcpServers":{"hyperdrop-server-management":{"command":"/x","args":["mcp"]}}}`)
	for _, st := range List(context.Background(), e, setupServer) {
		if st.ID == "pi" && st.State != "needs-repair" {
			t.Fatalf("pi with our entry pointing at a missing command reads %q", st.State)
		}
	}
	for _, st := range List(context.Background(), e, desktopServer) {
		if st.ID == "pi" && st.State != "manual" {
			t.Fatalf("pi without our entry reads %q", st.State)
		}
	}
}

func TestGenericSnippet(t *testing.T) {
	got := GenericSnippet(desktopServer)
	want := `{
  "mcpServers": {
    "hyperdrop": {
      "command": "/Applications/HyperDrop.app/Contents/Resources/hyperdrop",
      "args": [
        "mcp"
      ]
    }
  }
}`
	if got != want {
		t.Fatalf("snippet:\n%s\nwant:\n%s", got, want)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestDefaultEnvFillsEverySeam(t *testing.T) {
	e := DefaultEnv("/cfg/mcp-clients.json")
	if e.GOOS != runtime.GOOS || e.UsePath != "/cfg/mcp-clients.json" || e.SysRoot != "" ||
		e.LookPath == nil || e.Run == nil || e.OpenURL == nil || e.Now == nil || e.CheckServer == nil {
		t.Fatalf("env %+v", e)
	}
}

// jsonEntryIn reads the object at keys from a JSONC file.
func jsonEntryIn(t *testing.T, path string, keys ...string) map[string]any {
	t.Helper()
	var cur any = asJSONMap(t, []byte(readFile(t, path)))
	for _, k := range keys {
		m, _ := cur.(map[string]any)
		cur = m[k]
	}
	m, _ := cur.(map[string]any)
	return m
}

// A CLI step that exits while a process it started still holds its output
// returns once runWaitDelay has passed, rather than when that process
// exits.
func TestRunCommandDoesNotWaitOnAGrandchildHoldingItsOutput(t *testing.T) {
	prev := runWaitDelay
	runWaitDelay = 200 * time.Millisecond
	defer func() { runWaitDelay = prev }()
	pidFile := filepath.Join(t.TempDir(), "pid")
	t.Cleanup(func() {
		data, _ := os.ReadFile(pidFile)
		if pid, err := strconv.Atoi(string(data)); err == nil {
			if p, err := os.FindProcess(pid); err == nil {
				p.Kill()
			}
		}
	})
	start := time.Now()
	if _, err := runCommand(context.Background(), testBin(t), "spawn", pidFile); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("took %v", took)
	}
}
