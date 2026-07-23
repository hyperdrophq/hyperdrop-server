package agents

import (
	"os"
	"path/filepath"
)

// pi is the Pi coding agent (earendil-works/pi, formerly badlogic/pi-mono).
// Pi has no native MCP support by design — the
// pi-mcp-adapter extension adds it and reads the same mcpServers JSON shape
// Cursor uses, from ~/.pi/agent/mcp.json. Writing the entry before the
// adapter is installed is harmless; it's picked up as soon as the adapter runs.
type pi struct{}

func (pi) id() string   { return "pi" }
func (pi) name() string { return "Pi" }
func (pi) configPath(e Env) string {
	return filepath.Join(e.Home, ".pi", "agent", "mcp.json")
}
func (p pi) installed(e Env) bool {
	if e.LookPath != nil {
		if _, err := e.LookPath("pi"); err == nil {
			return true
		}
	}
	_, err := os.Stat(filepath.Join(e.Home, ".pi"))
	return err == nil
}
func (p pi) connected(e Env) bool { return hasJSONServer(p.configPath(e)) }
func (p pi) snippet(e Env) string { return GenericSnippet(e.BinPath) }
func (pi) hint() string {
	return "Pi loads MCP servers through an extension — run “pi install npm:pi-mcp-adapter” once, then restart Pi."
}
func (p pi) connect(e Env) error    { return addJSONServer(p.configPath(e), e.BinPath) }
func (p pi) disconnect(e Env) error { return removeJSONServer(p.configPath(e)) }
