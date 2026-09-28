package agents

import "path/filepath"

// claudeCode connects through the `claude` CLI: ~/.claude.json is Claude
// Code's live state and the CLI is its only safe writer.
type claudeCode struct{}

func (claudeCode) id() string   { return "claude-code" }
func (claudeCode) name() string { return "Claude Code" }
func (claudeCode) how() How     { return HowCLI }

func (claudeCode) detect(e Env) (string, bool) {
	cli := findCLI(e, "claude",
		[]string{".claude/local/claude", ".local/bin/claude"},
		[]string{"/opt/homebrew/bin/claude", "/usr/local/bin/claude"})
	return cli, cli != ""
}

func (claudeCode) entryPath(e Env) string      { return filepath.Join(e.Home, ".claude.json") }
func (claudeCode) entryKeys(s Server) []string { return []string{"mcpServers", s.Name} }

func (claudeCode) restart(Env) string { return "Start a new Claude Code session or run /mcp" }

// plan connects with `claude mcp add`, which refuses a name already there,
// so a connect over an existing entry removes it first.
func (c claudeCode) plan(e Env, s Server, op string) (planned, error) {
	remove := []string{"mcp", "remove", "--scope", "user", s.Name}
	if op == opDisconnect {
		return cliPlan(c, e, c.entryPath(e), c.restart(e), remove)
	}
	add := append([]string{"mcp", "add", "--scope", "user", s.Name, "--", s.Bin}, argsOf(s)...)
	ent, err := readEntry(e, s, c)
	if err != nil {
		return planned{}, err
	}
	if ent.found {
		return cliPlan(c, e, c.entryPath(e), c.restart(e), remove, add)
	}
	return cliPlan(c, e, c.entryPath(e), c.restart(e), add)
}
