package agents

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func codexPath(e Env) string { return filepath.Join(e.Home, ".codex", "config.toml") }

func TestCodexConnectCreatesConfig(t *testing.T) {
	e, _ := testEnv(t)
	if _, err := Connect(e, "codex"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(codexPath(e))
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	for _, want := range []string{"[mcp_servers.hyperdrop]", `command = "/apps/hyperdrop"`, `args = ["mcp"]`,
		`tool_timeout_sec = 86400`, `default_tools_approval_mode = "writes"`} {
		if !strings.Contains(got, want) {
			t.Fatalf("config missing %q:\n%s", want, got)
		}
	}
}

func TestCodexConnectUpgradesLegacyEntry(t *testing.T) {
	e, _ := testEnv(t)
	legacy := "model = \"o4\"\n\n[mcp_servers.hyperdrop]\ncommand = \"/old/hyperdrop\"\nargs = [\"mcp\"]\n\n[mcp_servers.other]\ncommand = \"/bin/other\"\n"
	os.MkdirAll(filepath.Dir(codexPath(e)), 0o755)
	os.WriteFile(codexPath(e), []byte(legacy), 0o600)

	if _, err := Connect(e, "codex"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(codexPath(e))
	got := string(data)
	for _, want := range []string{`command = "/apps/hyperdrop"`, `tool_timeout_sec = 86400`,
		`default_tools_approval_mode = "writes"`, "[mcp_servers.other]", `command = "/bin/other"`} {
		if !strings.Contains(got, want) {
			t.Fatalf("upgraded config missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "/old/hyperdrop") || strings.Count(got, codexHeader) != 1 {
		t.Fatalf("legacy table was not replaced exactly once:\n%s", got)
	}
}

func TestCodexHintSaysRestart(t *testing.T) {
	e, _ := testEnv(t)
	st, err := Connect(e, "codex")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st.Hint, "Restart Codex") {
		t.Fatalf("Codex reads MCP servers at startup — hint should say to restart: %q", st.Hint)
	}
}

func TestCodexConnectAppendsAndIsIdempotent(t *testing.T) {
	e, _ := testEnv(t)
	existing := "model = \"o4\"\n\n[mcp_servers.other]\ncommand = \"/bin/other\"\n"
	os.MkdirAll(filepath.Dir(codexPath(e)), 0o755)
	os.WriteFile(codexPath(e), []byte(existing), 0o600)

	if _, err := Connect(e, "codex"); err != nil {
		t.Fatal(err)
	}
	if _, err := Connect(e, "codex"); err != nil { // second connect: no-op
		t.Fatal(err)
	}
	data, _ := os.ReadFile(codexPath(e))
	got := string(data)
	if !strings.HasPrefix(got, "model = \"o4\"") || !strings.Contains(got, "[mcp_servers.other]") {
		t.Fatalf("existing content damaged:\n%s", got)
	}
	if strings.Count(got, "[mcp_servers.hyperdrop]") != 1 {
		t.Fatalf("hyperdrop table should appear exactly once:\n%s", got)
	}
	backups, _ := filepath.Glob(codexPath(e) + ".hyperdrop-backup-*")
	if len(backups) != 1 {
		t.Fatalf("want one backup from the first (real) write, got %v", backups)
	}
}

func TestCodexDisconnectStripsOnlyOurTable(t *testing.T) {
	e, _ := testEnv(t)
	content := "model = \"o4\"\n\n[mcp_servers.hyperdrop]\ncommand = \"/apps/hyperdrop\"\nargs = [\"mcp\"]\n\n[mcp_servers.other]\ncommand = \"/bin/other\"\n"
	os.MkdirAll(filepath.Dir(codexPath(e)), 0o755)
	os.WriteFile(codexPath(e), []byte(content), 0o600)

	st, err := Disconnect(e, "codex")
	if err != nil || st.Connected {
		t.Fatalf("disconnect: %v connected=%v", err, st.Connected)
	}
	data, _ := os.ReadFile(codexPath(e))
	got := string(data)
	if strings.Contains(got, "hyperdrop") {
		t.Fatalf("our table not removed:\n%s", got)
	}
	if !strings.Contains(got, "model = \"o4\"") || !strings.Contains(got, "[mcp_servers.other]") ||
		!strings.Contains(got, `command = "/bin/other"`) {
		t.Fatalf("neighboring content damaged:\n%s", got)
	}
	// Disconnect with no config file is a no-op.
	e2, _ := testEnv(t)
	if _, err := Disconnect(e2, "codex"); err != nil {
		t.Fatal(err)
	}
}
