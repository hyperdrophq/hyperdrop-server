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
// so a connect over an existing entry removes it first. The existing
// entry's command and args, read from ~/.claude.json, make the restore
// Apply runs when the add fails after that remove.
func (c claudeCode) plan(e Env, s Server, op string) (planned, error) {
	remove := []string{"mcp", "remove", "--scope", "user", s.Name}
	if op == opDisconnect {
		return cliPlan(c, e, c.entryPath(e), c.restart(e), remove)
	}
	add := claudeAdd(s.Name, s.Bin, argsOf(s))
	ent, err := readEntry(e, s, c)
	if err != nil {
		return planned{}, err
	}
	if !ent.found {
		return cliPlan(c, e, c.entryPath(e), c.restart(e), add)
	}
	p, err := cliPlan(c, e, c.entryPath(e), c.restart(e), remove, add)
	if err == nil && ent.command != "" {
		p.restore = append([]string{p.steps[0][0]}, claudeAdd(s.Name, ent.command, ent.args)...)
	}
	return p, err
}

// claudeAdd is the `claude mcp add` argv, without the CLI, for a user-scope
// stdio entry.
func claudeAdd(name, command string, args []string) []string {
	return append([]string{"mcp", "add", "--scope", "user", name, "--", command}, args...)
}
