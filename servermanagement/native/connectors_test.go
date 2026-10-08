package native

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"hyperdrop/core/agents"
	"hyperdrop/servermanagement/flow"
)

var _ flow.Connectors = (*Connectors)(nil)

// Server Management connects agents to its own "mcp" subcommand under its own
// entry name, from the running binary with symlinks resolved, and records
// uses where its MCP server does.
func TestConnectorsServeServerManagementsOwnMCPServer(t *testing.T) {
	dir := t.TempDir()
	c, err := NewConnectors(dir)
	if err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe)
	s := c.Server
	if s.Name != "hyperdrop-server-management" || s.Bin != exe || !slices.Equal(s.Args, []string{"mcp"}) || s.CodexExtra != nil {
		t.Fatalf("%+v", s)
	}
	if c.Env.UsePath != filepath.Join(dir, "mcp-clients.json") || c.Env.UsePath != MCPUsePath(dir) {
		t.Fatalf("use path %q", c.Env.UsePath)
	}
	if c.Env.OpenURL == nil || c.Env.CheckServer == nil {
		t.Fatal("not the default Env")
	}
	cmd, snippet := c.Generic()
	if cmd != agents.GenericCommand(c.Env, s) || snippet != agents.GenericSnippet(s) || !strings.Contains(snippet, `"hyperdrop-server-management"`) {
		t.Fatalf("%q %q", cmd, snippet)
	}
}

func TestNewConnectorsResolvesSymlinks(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	os.WriteFile(real, []byte("x"), 0o755)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	c, err := newConnectors(dir, func() (string, error) { return link, nil })
	resolved, _ := filepath.EvalSymlinks(real)
	if err != nil || c.Server.Bin != resolved {
		t.Fatalf("%q %v", c.Server.Bin, err)
	}
	if _, err := newConnectors(dir, func() (string, error) { return "", errors.New("no path") }); err == nil {
		t.Fatal("no executable, no connectors")
	}
}

// The methods run the engine over the Env and Server held: a scratch home
// holds no entry, so every row is not connected or manual, and nothing is
// run or opened.
func TestConnectorsRunTheEngine(t *testing.T) {
	c, err := NewConnectors(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	c.Env = agents.Env{GOOS: "linux", Home: home, CodexHome: filepath.Join(home, ".codex"), UsePath: MCPUsePath(t.TempDir()),
		LookPath: func(string) (string, error) { return "", errors.New("not found") },
		Run: func(context.Context, string, ...string) ([]byte, error) {
			t.Fatal("ran a command")
			return nil, nil
		},
		OpenURL: func(string) error { t.Fatal("opened a link"); return nil }}
	rows := c.List(context.Background())
	if len(rows) == 0 {
		t.Fatal("no rows")
	}
	for _, r := range rows {
		if r.State != "not-connected" && r.State != "manual" {
			t.Fatalf("%+v", r)
		}
	}
	_, err = c.Plan("pi", "connect")
	var ce *agents.CodedError
	if !errors.As(err, &ce) || ce.Code != "manual-only" {
		t.Fatalf("%v", err)
	}
	if err := c.Apply(context.Background(), agents.Change{Agent: "nobody", Op: "connect"}); err == nil {
		t.Fatal("applied an unknown agent")
	}
}

// Connected names the agents whose entry runs this binary, reading files
// only: the self-check never runs, and an entry pointing elsewhere is not
// named.
func TestConnectedNamesAgentsWithOurEntryWithoutASelfCheck(t *testing.T) {
	c, err := NewConnectors(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	c.Env = agents.Env{GOOS: "linux", Home: home, CodexHome: filepath.Join(home, ".codex"), UsePath: MCPUsePath(t.TempDir()),
		LookPath: func(string) (string, error) { return "", errors.New("not found") },
		Run: func(context.Context, string, ...string) ([]byte, error) {
			t.Fatal("ran a command")
			return nil, nil
		},
		CheckServer: func(context.Context, string, []string) error {
			t.Fatal("ran the self-check")
			return nil
		}}
	if got := c.Connected(context.Background()); len(got) != 0 {
		t.Fatalf("a scratch home names %v", got)
	}
	write := func(path, command string) {
		os.MkdirAll(filepath.Dir(path), 0o700)
		body := `{"mcpServers": {"hyperdrop-server-management": {"command": ` + strconv.Quote(command) + `, "args": ["mcp"]}}}`
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(home, ".cursor", "mcp.json"), c.Server.Bin)
	write(filepath.Join(home, ".gemini", "settings.json"), filepath.Join(home, "elsewhere"))
	if got := c.Connected(context.Background()); !slices.Equal(got, []string{"Cursor"}) {
		t.Fatalf("connected %v", got)
	}
}
