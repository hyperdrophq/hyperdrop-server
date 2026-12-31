package agents

import (
	"fmt"
	"path/filepath"
)

// pi is the Pi coding agent. Pi has no MCP support of its own: the
// pi-mcp-adapter extension adds it and reads the mcpServers shape from
// ~/.pi/agent/mcp.json. The person installs the adapter and adds the entry
// by hand, from the snippet on Pi's row.
type pi struct{}

func (pi) id() string   { return "pi" }
func (pi) name() string { return "Pi" }
func (pi) how() How     { return HowManual }

func (pi) detect(e Env) (string, bool) {
	if e.LookPath != nil {
		if p, err := e.LookPath("pi"); err == nil {
			return p, true
		}
	}
	return "", isDir(filepath.Join(e.Home, ".pi"))
}

func (pi) entryPath(e Env) string      { return filepath.Join(e.Home, ".pi", "agent", "mcp.json") }
func (pi) entryKeys(s Server) []string { return []string{"mcpServers", s.Name} }

// restart is empty: Pi's MCP client name is not known here, so no use of
// it is ever recorded to clear a restart step.
func (pi) restart(Env) string { return "" }

func (p pi) plan(Env, Server, string) (planned, error) {
	return planned{}, &CodedError{Code: "manual-only", Message: fmt.Sprintf("%s is connected by hand", p.name())}
}
