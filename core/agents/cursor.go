package agents

import (
	"os"
	"path/filepath"
)

type cursor struct{}

func (cursor) id() string   { return "cursor" }
func (cursor) name() string { return "Cursor" }
func (cursor) configPath(e Env) string {
	return filepath.Join(e.Home, ".cursor", "mcp.json")
}
func (c cursor) installed(e Env) bool {
	if _, err := os.Stat("/Applications/Cursor.app"); err == nil {
		return true
	}
	_, err := os.Stat(filepath.Join(e.Home, ".cursor"))
	return err == nil
}
func (c cursor) connected(e Env) bool { return hasJSONServer(c.configPath(e)) }
func (c cursor) snippet(e Env) string { return GenericSnippet(e.BinPath) }
func (cursor) hint() string           { return "Reload Cursor (or restart it) to load the connection." }
func (c cursor) connect(e Env) error  { return addJSONServer(c.configPath(e), e.BinPath) }
func (c cursor) disconnect(e Env) error {
	return removeJSONServer(c.configPath(e))
}
