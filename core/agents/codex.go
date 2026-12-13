package agents

import (
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
)

// codex is an edit of its own [mcp_servers.NAME] table in config.toml:
// `codex mcp add` cannot write tool_timeout_sec or
// default_tools_approval_mode, which long uploads need. Everything outside
// the table is kept byte for byte: the header scan skips lines inside
// strings and multi-line values, and the decoded result is compared with
// the decoded file outside our entry before anything is planned.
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

// plan decodes the config before editing it and decodes the edit before it
// is planned: a file that does not parse, an entry in a form the line edit
// cannot replace (a quoted header, an inline table, dotted keys), an edit
// whose result does not hold exactly our entry after a connect or no entry
// after a disconnect, and an edit whose result outside our entry does not
// decode the same as the file did are all refused "config-unreadable".
func (c codex) plan(e Env, s Server, op string) (planned, error) {
	path := c.entryPath(e)
	data, snap, err := readConfig(path)
	if err != nil {
		return planned{}, &CodedError{Code: "config-unreadable", Message: fmt.Sprintf("%s: %v", path, err)}
	}
	keys := c.entryKeys(s)
	doc, err := decodeTOML(data)
	if err != nil {
		return planned{}, namePath(err, path)
	}
	notPlain := &CodedError{Code: "config-unreadable", Message: fmt.Sprintf(
		"edit %s by hand: the %s entry is not a plain %s table", path, s.Name, tomlHeader(keys))}
	if _, found := tomlValue(doc, keys); found && !hasTOMLTable(string(data), keys) {
		return planned{}, notPlain
	}
	var out, entry string
	var want any
	if op == opConnect {
		body := c.body(s)
		out = setTOMLTable(string(data), keys, body)
		entry = tomlHeader(keys) + "\n" + strings.Join(body, "\n") + "\n"
		ours, err := decodeTOML([]byte(entry))
		if err != nil {
			return planned{}, fmt.Errorf("the %s entry is not valid TOML: %w", s.Name, err)
		}
		want, _ = tomlValue(ours, keys)
	} else {
		out, _ = removeTOMLTable(string(data), keys)
	}
	edited, err := decodeTOML([]byte(out))
	if err != nil {
		return planned{}, &CodedError{Code: "config-unreadable", Message: fmt.Sprintf(
			"edit %s by hand: the edit would leave it unreadable (%v)", path, err)}
	}
	if got, found := tomlValue(edited, keys); found != (want != nil) || !reflect.DeepEqual(got, want) {
		return planned{}, notPlain
	}
	if !tomlSameOutside(doc, edited, keys) {
		return planned{}, &CodedError{Code: "config-unreadable", Message: fmt.Sprintf(
			"edit %s by hand: the edit would change more than the %s entry", path, s.Name)}
	}
	return configPlanned(snap, data, []byte(out), entry, c.restart(e)), nil
}
