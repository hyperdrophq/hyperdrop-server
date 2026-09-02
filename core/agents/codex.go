package agents

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type codex struct{}

const codexHeader = "[mcp_servers.hyperdrop]"

func (codex) id() string   { return "codex" }
func (codex) name() string { return "Codex" }
func (codex) configPath(e Env) string {
	return filepath.Join(e.Home, ".codex", "config.toml")
}
func (c codex) installed(e Env) bool {
	if e.LookPath != nil {
		if _, err := e.LookPath("codex"); err == nil {
			return true
		}
	}
	_, err := os.Stat(filepath.Join(e.Home, ".codex"))
	return err == nil
}
func (c codex) connected(e Env) bool {
	data, err := os.ReadFile(c.configPath(e))
	return err == nil && strings.Contains(string(data), codexHeader)
}
func (c codex) snippet(e Env) string {
	return fmt.Sprintf("%s\ncommand = %q\nargs = [\"mcp\"]\ntool_timeout_sec = 86400\ndefault_tools_approval_mode = \"writes\"", codexHeader, e.BinPath)
}
func (codex) hint() string {
	return "Restart Codex or start a new Codex session to load this connection."
}

// connect appends or upgrades our table. Replacing the whole table also moves
// legacy two-line entries onto the current timeout and approval policy while
// preserving every neighboring Codex setting.
func (c codex) connect(e Env) error {
	path := c.configPath(e)
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	content := string(data)
	if strings.Contains(content, codexHeader) {
		content = stripTOMLTable(content, codexHeader)
	}
	content = strings.TrimRight(content, "\n")
	if content != "" {
		content += "\n\n"
	}
	content += c.snippet(e) + "\n"
	if content == string(data) {
		return nil
	}
	return writeConfig(path, []byte(content))
}

func (c codex) disconnect(e Env) error {
	path := c.configPath(e)
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !strings.Contains(string(data), codexHeader) {
		return nil
	}
	return writeConfig(path, []byte(stripTOMLTable(string(data), codexHeader)))
}

// stripTOMLTable removes the named table: its header line and everything up
// to (but not including) the next table header or EOF.
func stripTOMLTable(content, header string) string {
	lines := strings.Split(content, "\n")
	out := make([]string, 0, len(lines))
	skipping := false
	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if trimmed == header {
			skipping = true
			continue
		}
		if skipping && strings.HasPrefix(trimmed, "[") {
			skipping = false
		}
		if !skipping {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
