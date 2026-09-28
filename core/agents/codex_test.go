package agents

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func codexPath(e Env) string { return filepath.Join(e.Home, ".codex", "config.toml") }

func TestCodexConnectEntryPerServer(t *testing.T) {
	for _, tc := range []struct {
		s     Server
		entry string
	}{
		{desktopServer, "[mcp_servers.hyperdrop]\n" +
			"command = \"/Applications/HyperDrop.app/Contents/Resources/hyperdrop\"\n" +
			"args = [\"mcp\"]\n" +
			"tool_timeout_sec = 86400\n" +
			"default_tools_approval_mode = \"writes\"\n"},
		{setupServer, "[mcp_servers.hyperdrop-server-management]\n" +
			"command = \"/Applications/HyperDrop Server Management.app/Contents/MacOS/hyperdrop-server-management\"\n" +
			"args = [\"mcp\"]\n"},
	} {
		e, rec := testEnv(t)
		mkdir(t, filepath.Join(e.Home, ".codex"))
		c, err := Plan(e, tc.s, "codex", "connect")
		if err != nil {
			t.Fatal(err)
		}
		if c.How != HowConfig || c.Entry != tc.entry || c.File != codexPath(e) || c.Display != codexPath(e) ||
			c.Backup || c.Restart != "Start a new Codex session" {
			t.Fatalf("change %+v", c)
		}
		if err := Apply(context.Background(), e, tc.s, c); err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, codexPath(e)); got != tc.entry {
			t.Fatalf("file:\n%s\nwant:\n%s", got, tc.entry)
		}
		if len(rec.runs) != 0 {
			t.Fatalf("ran %v", rec.runs)
		}
	}
}

func TestCodexHomeOverride(t *testing.T) {
	e, _ := testEnv(t)
	e.CodexHome = filepath.Join(t.TempDir(), "codex-home")
	mkdir(t, e.CodexHome)
	c, err := Plan(e, desktopServer, "codex", "connect")
	if err != nil {
		t.Fatal(err)
	}
	if c.File != filepath.Join(e.CodexHome, "config.toml") {
		t.Fatalf("file %s", c.File)
	}
}

func TestCodexReconnectReplacesOurTableOnly(t *testing.T) {
	e, _ := testEnv(t)
	existing := "model = \"o4\"\n\n[mcp_servers.hyperdrop]\ncommand = \"/old/hyperdrop\"\nargs = [\"mcp\"]\n\n[mcp_servers.other]\ncommand = \"/bin/other\"\n"
	writeFile(t, codexPath(e), existing)
	c, err := Plan(e, desktopServer, "codex", "connect")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Backup || c.Sum == "" {
		t.Fatalf("change %+v", c)
	}
	if err := Apply(context.Background(), e, desktopServer, c); err != nil {
		t.Fatal(err)
	}
	got := readFile(t, codexPath(e))
	if strings.Contains(got, "/old/hyperdrop") || strings.Count(got, "[mcp_servers.hyperdrop]") != 1 ||
		!strings.HasPrefix(got, "model = \"o4\"\n") || !strings.Contains(got, "[mcp_servers.other]\ncommand = \"/bin/other\"\n") ||
		!strings.Contains(got, "tool_timeout_sec = 86400") {
		t.Fatalf("file:\n%s", got)
	}
	if b := backups(t, codexPath(e)); len(b) != 1 || readFile(t, b[0]) != existing {
		t.Fatalf("backups %v", b)
	}
}

func TestCodexDisconnectStripsOnlyOurTable(t *testing.T) {
	e, _ := testEnv(t)
	writeFile(t, codexPath(e), "model = \"o4\"\n\n[mcp_servers.hyperdrop-server-management]\ncommand = \"/x\"\nargs = [\"mcp\"]\n\n[mcp_servers.other]\ncommand = \"/bin/other\"\n")
	c, err := Plan(e, setupServer, "codex", "disconnect")
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), e, setupServer, c); err != nil {
		t.Fatal(err)
	}
	got := readFile(t, codexPath(e))
	if strings.Contains(got, "hyperdrop") || !strings.Contains(got, "model = \"o4\"") ||
		!strings.Contains(got, "[mcp_servers.other]\ncommand = \"/bin/other\"") {
		t.Fatalf("file:\n%s", got)
	}
}

func TestCodexWindowsPathIsEscaped(t *testing.T) {
	e, _ := testEnv(t)
	mkdir(t, filepath.Join(e.Home, ".codex"))
	s := setupServer
	s.Bin = `C:\Users\me\AppData\Local\HyperDrop "Setup"\hyperdrop-server-management.exe`
	c, err := Plan(e, s, "codex", "connect")
	if err != nil {
		t.Fatal(err)
	}
	want := `command = "C:\\Users\\me\\AppData\\Local\\HyperDrop \"Setup\"\\hyperdrop-server-management.exe"`
	if !strings.Contains(c.Entry, want+"\n") {
		t.Fatalf("entry:\n%s", c.Entry)
	}
}

func TestCodexDetection(t *testing.T) {
	e, _ := testEnv(t)
	if _, ok := (codex{}).detect(e); ok {
		t.Fatal("nothing present")
	}
	writeFile(t, filepath.Join(e.Home, ".local", "bin", "codex"), "")
	if _, ok := (codex{}).detect(e); !ok {
		t.Fatal("~/.local/bin/codex should mark Codex installed")
	}
	e2, _ := testEnv(t)
	writeFile(t, filepath.Join(e2.sysRoot, "opt", "homebrew", "bin", "codex"), "")
	if _, ok := (codex{}).detect(e2); !ok {
		t.Fatal("/opt/homebrew/bin/codex should mark Codex installed")
	}
}
