package agents

import (
	"os"
	"path/filepath"
)

type claudeDesktop struct{}

func (claudeDesktop) id() string   { return "claude-desktop" }
func (claudeDesktop) name() string { return "Claude Desktop" }
func (claudeDesktop) configPath(e Env) string {
	return filepath.Join(e.Home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
}
func (c claudeDesktop) installed(e Env) bool {
	if _, err := os.Stat("/Applications/Claude.app"); err == nil {
		return true
	}
	_, err := os.Stat(filepath.Dir(c.configPath(e)))
	return err == nil
}
func (c claudeDesktop) connected(e Env) bool { return hasJSONServer(c.configPath(e)) }
func (c claudeDesktop) snippet(e Env) string { return GenericSnippet(e.BinPath) }
func (claudeDesktop) hint() string           { return "Restart Claude Desktop to load the connection." }
func (c claudeDesktop) connect(e Env) error  { return addJSONServer(c.configPath(e), e.BinPath) }
func (c claudeDesktop) disconnect(e Env) error {
	return removeJSONServer(c.configPath(e))
}
