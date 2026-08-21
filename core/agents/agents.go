// Package agents connects AI agent clients (Claude Code, Claude Desktop,
// Cursor, Codex, Pi) to HyperDrop's MCP server by writing a `hyperdrop mcp`
// entry into each client's own config, with a backup before every real write.
package agents

import (
	"fmt"
	"sort"
	"strings"
)

// Env carries everything detection and config writing depend on, injectable
// for tests: the user's home, the absolute hyperdrop binary path to write
// into configs, and hooks for PATH lookup / running external commands.
type Env struct {
	Home     string
	BinPath  string
	LookPath func(file string) (string, error)
	RunCmd   func(name string, args ...string) ([]byte, error)
}

// Status is one client's connection state, shaped for `agents list --json`.
type Status struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Installed  bool   `json:"installed"`
	Connected  bool   `json:"connected"`
	ConfigPath string `json:"configPath"`
	Snippet    string `json:"snippet"`
	Hint       string `json:"hint"`
}

type client interface {
	id() string
	name() string
	installed(e Env) bool
	connected(e Env) bool
	configPath(e Env) string
	snippet(e Env) string
	hint() string
	connect(e Env) error
	disconnect(e Env) error
}

func registry() []client {
	return []client{claudeCode{}, claudeDesktop{}, cursor{}, codex{}, pi{}}
}

// FindClaude reports the absolute path of the claude CLI, or "" when it is
// not installed. Exposed for agent-chat, which spawns the same binary the
// connect flow drives.
func FindClaude(e Env) string { return findClaude(e) }

// List reports every known client's state.
func List(e Env) []Status {
	out := make([]Status, 0, 5)
	for _, c := range registry() {
		out = append(out, status(c, e))
	}
	return out
}

// Connect writes the hyperdrop entry into the client's config and returns the
// refreshed status.
func Connect(e Env, id string) (Status, error) {
	c, err := find(id)
	if err != nil {
		return Status{}, err
	}
	if err := c.connect(e); err != nil {
		return Status{}, err
	}
	return status(c, e), nil
}

// Disconnect removes the hyperdrop entry; missing config or entry is a no-op.
func Disconnect(e Env, id string) (Status, error) {
	c, err := find(id)
	if err != nil {
		return Status{}, err
	}
	if err := c.disconnect(e); err != nil {
		return Status{}, err
	}
	return status(c, e), nil
}

// GenericSnippet is the copy-paste config block for any other MCP client.
func GenericSnippet(binPath string) string {
	return fmt.Sprintf(`{
  "mcpServers": {
    "hyperdrop": {
      "command": %q,
      "args": ["mcp"]
    }
  }
}`, binPath)
}

func find(id string) (client, error) {
	ids := make([]string, 0, 5)
	for _, c := range registry() {
		if c.id() == id {
			return c, nil
		}
		ids = append(ids, c.id())
	}
	sort.Strings(ids)
	return nil, fmt.Errorf("unknown agent client %q (known: %s)", id, strings.Join(ids, ", "))
}

func status(c client, e Env) Status {
	return Status{ID: c.id(), Name: c.name(), Installed: c.installed(e),
		Connected: c.connected(e), ConfigPath: c.configPath(e),
		Snippet: c.snippet(e), Hint: c.hint()}
}
