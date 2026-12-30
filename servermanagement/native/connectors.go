package native

import (
	"context"
	"os"
	"path/filepath"

	"hyperdrop/core/agents"
	"hyperdrop/servermanagement"
	"hyperdrop/servermanagement/flow"
)

// MCPUsePath is where Server Management's MCP server records each client's
// session (agents.RecordUse), which the agents screen reads as "used".
func MCPUsePath(configDir string) string { return filepath.Join(configDir, "mcp-clients.json") }

// Connectors is the flow's Connectors over core/agents for the running
// user: Server Management's own MCP server (flow.MCPName, the running binary's
// "mcp" subcommand) connected to each agent in its own way.
type Connectors struct {
	Env    agents.Env
	Server agents.Server
}

// NewConnectors is Connectors for the running binary, its symlinks
// resolved, with the use record in configDir.
func NewConnectors(configDir string) (*Connectors, error) {
	if servermanagement.Package == "flatpak" {
		return &Connectors{
			Env:    agents.DefaultEnv(MCPUsePath(configDir)),
			Server: agents.Server{Name: flow.MCPName, Bin: "flatpak", Args: []string{"run", servermanagement.BundleID, "mcp"}},
		}, nil
	}
	return newConnectors(configDir, os.Executable)
}

func newConnectors(configDir string, executable func() (string, error)) (*Connectors, error) {
	bin, err := executable()
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(bin); err == nil {
		bin = resolved
	}
	return &Connectors{
		Env:    agents.DefaultEnv(MCPUsePath(configDir)),
		Server: agents.Server{Name: flow.MCPName, Bin: bin, Args: []string{"mcp"}},
	}, nil
}

func (c *Connectors) List(ctx context.Context) []agents.Status {
	return agents.List(ctx, c.Env, c.Server)
}

func (c *Connectors) Plan(id, op string) (agents.Change, error) {
	return agents.Plan(c.Env, c.Server, id, op)
}

func (c *Connectors) Apply(ctx context.Context, ch agents.Change) error {
	return agents.Apply(ctx, c.Env, c.Server, ch)
}

func (c *Connectors) Generic() (command, snippet string) {
	return agents.GenericCommand(c.Env, c.Server), agents.GenericSnippet(c.Server)
}

// Connected names the agents whose entry runs this binary's MCP server as
// written ("written" or "verified"; an entry needing repair runs something
// else). It lists without the self-check, so it only reads files.
func (c *Connectors) Connected(ctx context.Context) []string {
	env := c.Env
	env.CheckServer = nil
	var names []string
	for _, st := range agents.List(ctx, env, c.Server) {
		if st.State == "written" || st.State == "verified" {
			names = append(names, st.Name)
		}
	}
	return names
}
