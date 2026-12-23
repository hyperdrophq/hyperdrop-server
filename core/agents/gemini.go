package agents

import "path/filepath"

// gemini connects through the `gemini` CLI, whose `mcp add` replaces an
// entry of the same name.
type gemini struct{}

func (gemini) id() string   { return "gemini" }
func (gemini) name() string { return "Gemini CLI" }
func (gemini) how() How     { return HowCLI }

func (gemini) detect(e Env) (string, bool) {
	home, sys := binCands("gemini")
	cli := findCLI(e, "gemini", home, sys)
	return cli, cli != ""
}

func (gemini) entryPath(e Env) string      { return filepath.Join(e.Home, ".gemini", "settings.json") }
func (gemini) entryKeys(s Server) []string { return []string{"mcpServers", s.Name} }
func (gemini) restart(Env) string          { return "Start a new Gemini CLI session" }

func (g gemini) plan(e Env, s Server, op string) (planned, error) {
	restart := g.restart(e)
	if op == opDisconnect {
		return cliPlan(g, e, g.entryPath(e), restart, []string{"mcp", "remove", "-s", "user", s.Name})
	}
	return cliPlan(g, e, g.entryPath(e), restart,
		append([]string{"mcp", "add", "-s", "user", s.Name, s.Bin}, argsOf(s)...))
}
