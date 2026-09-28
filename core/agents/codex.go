package agents

import (
	"fmt"
	"path/filepath"
	"strings"
)

// codex is an edit of its own [mcp_servers.NAME] table in config.toml:
// `codex mcp add` cannot write tool_timeout_sec or
// default_tools_approval_mode, which long uploads need. Everything outside
// the table is kept byte for byte.
type codex struct{}

func (codex) id() string   { return "codex" }
func (codex) name() string { return "Codex" }
func (codex) how() How     { return HowConfig }

func (codex) detect(e Env) (string, bool) {
	home, sys := binCands("codex")
	cli := findCLI(e, "codex", home, sys)
	return cli, cli != "" || isDir(codexHome(e))
}

func (codex) entryPath(e Env) string      { return filepath.Join(codexHome(e), "config.toml") }
func (codex) entryKeys(s Server) []string { return []string{"mcp_servers", s.Name} }
func (codex) restart(Env) string          { return "Start a new Codex session" }

// body is the table's lines after its header.
func (codex) body(s Server) []string {
	quoted := make([]string, len(argsOf(s)))
	for i, a := range argsOf(s) {
		quoted[i] = tomlQuote(a)
	}
	lines := []string{
		"command = " + tomlQuote(s.Bin),
		"args = [" + strings.Join(quoted, ", ") + "]",
	}
	return append(lines, s.CodexExtra...)
}

func (c codex) plan(e Env, s Server, op string) (planned, error) {
	path := c.entryPath(e)
	data, snap, err := readConfig(path)
	if err != nil {
		return planned{}, &CodedError{Code: "config-unreadable", Message: fmt.Sprintf("%s: %v", path, err)}
	}
	header := tomlHeader(c.entryKeys(s))
	var out, entry string
	if op == opConnect {
		body := c.body(s)
		out = setTOMLTable(string(data), header, body)
		entry = header + "\n" + strings.Join(body, "\n") + "\n"
	} else {
		out, _ = removeTOMLTable(string(data), header)
	}
	return configPlanned(snap, data, []byte(out), entry, c.restart(e)), nil
}
