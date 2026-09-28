package agents

import (
	"encoding/json"
	"path/filepath"
)

// vscode connects through `code --add-mcp`, after which VS Code asks the
// person to trust the server. A connect over an entry already present, and
// every disconnect, edit the user mcp.json (JSONC) instead, changing only
// our entry.
type vscode struct{}

func (vscode) id() string   { return "vscode" }
func (vscode) name() string { return "VS Code" }
func (vscode) how() How     { return HowCLI }

func (vscode) detect(e Env) (string, bool) {
	cli := findCLI(e, "code", nil, []string{
		"/usr/local/bin/code",
		"/opt/homebrew/bin/code",
		"/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code",
	})
	return cli, cli != ""
}

func (vscode) entryPath(e Env) string      { return filepath.Join(vscodeUserDir(e), "mcp.json") }
func (vscode) entryKeys(s Server) []string { return []string{"servers", s.Name} }

func (vscode) restart(Env) string { return "Trust the server when VS Code asks" }

// vscodeEntry is the stdio entry VS Code's mcp.json holds.
type vscodeEntry struct {
	Type    string   `json:"type"`
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

func (v vscode) plan(e Env, s Server, op string) (planned, error) {
	if op == opConnect {
		ent, err := readEntry(e, s, v)
		if err != nil {
			return planned{}, err
		}
		if !ent.found {
			arg, _ := json.Marshal(struct {
				Name    string   `json:"name"`
				Command string   `json:"command"`
				Args    []string `json:"args"`
			}{s.Name, s.Bin, argsOf(s)})
			p, err := cliPlan(v, e, v.entryPath(e), v.restart(e), []string{"--add-mcp", string(arg)})
			p.AsksToConfirm = true
			return p, err
		}
		p, err := jsonConfigPlan(v, e, s, op, vscodeEntry{Type: "stdio", Command: s.Bin, Args: argsOf(s)}, v.restart(e))
		p.AsksToConfirm = true
		return p, err
	}
	return jsonConfigPlan(v, e, s, op, nil, "")
}
