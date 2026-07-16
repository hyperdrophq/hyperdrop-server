package agents

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// claudeCode connects via the `claude` CLI rather than editing ~/.claude.json:
// that file is Claude Code's live state and the CLI is its only safe writer.
type claudeCode struct{}

func (claudeCode) id() string   { return "claude-code" }
func (claudeCode) name() string { return "Claude Code" }
func (claudeCode) configPath(e Env) string {
	return filepath.Join(e.Home, ".claude.json")
}
func (c claudeCode) installed(e Env) bool { return findClaude(e) != "" }
func (c claudeCode) connected(e Env) bool { return hasJSONServer(c.configPath(e)) }
func (c claudeCode) snippet(e Env) string {
	return fmt.Sprintf("claude mcp add --scope user hyperdrop -- %s mcp", e.BinPath)
}
func (claudeCode) hint() string { return "" }

func (c claudeCode) connect(e Env) error {
	return c.runClaude(e, "the claude CLI was not found — install Claude Code, or run manually:\n  "+c.snippet(e),
		"mcp", "add", "--scope", "user", "hyperdrop", "--", e.BinPath, "mcp")
}

func (c claudeCode) disconnect(e Env) error {
	return c.runClaude(e, "the claude CLI was not found — run manually:\n  claude mcp remove --scope user hyperdrop",
		"mcp", "remove", "--scope", "user", "hyperdrop")
}

func (claudeCode) runClaude(e Env, missingMsg string, args ...string) error {
	claude := findClaude(e)
	if claude == "" {
		return fmt.Errorf("%s", missingMsg)
	}
	out, err := e.RunCmd(claude, args...)
	if err != nil {
		return fmt.Errorf("claude %s failed: %v: %s", strings.Join(args[:2], " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// findClaude checks PATH first, then the usual install locations (GUI apps
// see a minimal PATH, so the candidates matter when the app runs us).
func findClaude(e Env) string {
	if e.LookPath != nil {
		if p, err := e.LookPath("claude"); err == nil {
			return p
		}
	}
	for _, p := range []string{
		filepath.Join(e.Home, ".claude", "local", "claude"),
		filepath.Join(e.Home, ".local", "bin", "claude"),
		"/opt/homebrew/bin/claude",
		"/usr/local/bin/claude",
	} {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}
