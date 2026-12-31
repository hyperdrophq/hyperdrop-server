package agents

import "path/filepath"

// claudeDesktop has no CLI or install link: its config file is edited,
// changing only our entry.
type claudeDesktop struct{}

func (claudeDesktop) id() string   { return "claude-desktop" }
func (claudeDesktop) name() string { return "Claude Desktop" }
func (claudeDesktop) how() How     { return HowConfig }

func (c claudeDesktop) detect(e Env) (string, bool) {
	if e.GOOS == "darwin" && isDir(sysPath(e, "/Applications/Claude.app")) {
		return "", true
	}
	return "", isDir(claudeDesktopDir(e))
}

func (claudeDesktop) entryPath(e Env) string {
	return filepath.Join(claudeDesktopDir(e), "claude_desktop_config.json")
}
func (claudeDesktop) entryKeys(s Server) []string { return []string{"mcpServers", s.Name} }

func (claudeDesktop) restart(e Env) string {
	if e.GOOS == "darwin" {
		return "Quit Claude Desktop (⌘Q) and reopen it"
	}
	return "Quit Claude Desktop fully and reopen it"
}

func (c claudeDesktop) plan(e Env, s Server, op string) (planned, error) {
	return jsonConfigPlan(c, e, s, op, entryOf(s), c.restart(e))
}
