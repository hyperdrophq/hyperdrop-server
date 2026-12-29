package agents

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestClaudeDesktopConfigPathPerOS(t *testing.T) {
	e, _ := testEnv(t)
	e.AppData = filepath.Join(e.Home, "AppData", "Roaming")
	e.LocalAppData = filepath.Join(e.Home, "AppData", "Local")
	for goos, want := range map[string]string{
		"darwin":  filepath.Join(e.Home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		"linux":   filepath.Join(e.Home, ".config", "Claude", "claude_desktop_config.json"),
		"windows": filepath.Join(e.AppData, "Claude", "claude_desktop_config.json"),
	} {
		e.GOOS = goos
		if got := (claudeDesktop{}).entryPath(e); got != want {
			t.Fatalf("%s: %s, want %s", goos, got, want)
		}
	}
}

func TestClaudeDesktopWindowsMSIXPath(t *testing.T) {
	e, _ := testEnv(t)
	e.GOOS = "windows"
	e.AppData = filepath.Join(e.Home, "AppData", "Roaming")
	e.LocalAppData = filepath.Join(e.Home, "AppData", "Local")
	msix := filepath.Join(e.LocalAppData, "Packages", "Claude_pzs8sxrjxfjjc", "LocalCache", "Roaming", "Claude")
	mkdir(t, msix)
	want := filepath.Join(msix, "claude_desktop_config.json")
	if got := (claudeDesktop{}).entryPath(e); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	c, err := Plan(e, desktopServer, "claude-desktop", "connect")
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), e, desktopServer, c); err != nil {
		t.Fatal(err)
	}
	if got := jsonEntryIn(t, want, "mcpServers", "hyperdrop"); got["command"] != desktopServer.Bin {
		t.Fatalf("entry not written to the MSIX config: %v", got)
	}
	if c.Restart != "Quit Claude Desktop fully and reopen it" {
		t.Fatalf("restart %q", c.Restart)
	}
}

func TestClaudeDesktopDetectedByApp(t *testing.T) {
	e, _ := testEnv(t)
	mkdir(t, filepath.Join(e.sysRoot, "Applications", "Claude.app"))
	if _, ok := (claudeDesktop{}).detect(e); !ok {
		t.Fatal("/Applications/Claude.app should mark Claude Desktop installed")
	}
}

func TestClaudeDesktopConnectAndDisconnect(t *testing.T) {
	for _, s := range []Server{desktopServer, setupServer} {
		e, rec := testEnv(t)
		path := filepath.Join(e.Home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
		original := "{\n  // mine\n  \"theme\": \"dark\",\n}\n"
		writeFile(t, path, original)
		c, err := Plan(e, s, "claude-desktop", "connect")
		if err != nil {
			t.Fatal(err)
		}
		wantEntry := `"` + s.Name + `": {` + "\n" + `  "command": "` + s.Bin + `",` + "\n" +
			`  "args": [` + "\n" + `    "mcp"` + "\n" + `  ]` + "\n" + `}`
		if c.How != HowConfig || c.File != path || c.Display != path || c.Entry != wantEntry ||
			!c.Backup || c.Sum == "" || c.Restart != "Quit Claude Desktop (⌘Q) and reopen it" {
			t.Fatalf("change %+v", c)
		}
		if err := Apply(context.Background(), e, s, c); err != nil {
			t.Fatal(err)
		}
		got := readFile(t, path)
		if e := jsonEntryIn(t, path, "mcpServers", s.Name); e["command"] != s.Bin || !strings.Contains(got, "// mine") {
			t.Fatalf("file:\n%s", got)
		}
		if b := backups(t, path); len(b) != 1 || readFile(t, b[0]) != original {
			t.Fatalf("backup %v", b)
		}

		d, err := Plan(e, s, "claude-desktop", "disconnect")
		if err != nil {
			t.Fatal(err)
		}
		if d.How != HowConfig || d.File != path || !d.Backup {
			t.Fatalf("disconnect change %+v", d)
		}
		if err := Apply(context.Background(), e, s, d); err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, path); strings.Contains(got, s.Name) || !strings.Contains(got, "// mine") {
			t.Fatalf("after disconnect:\n%s", got)
		}
		if len(rec.runs) != 0 || len(rec.opened) != 0 {
			t.Fatal("a config edit runs nothing")
		}
	}
}

func TestClaudeDesktopConnectNewFileHasNoBackup(t *testing.T) {
	e, _ := testEnv(t)
	dir := filepath.Join(e.Home, "Library", "Application Support", "Claude")
	mkdir(t, dir)
	c, err := Plan(e, desktopServer, "claude-desktop", "connect")
	if err != nil {
		t.Fatal(err)
	}
	if c.Backup || c.Sum != "" {
		t.Fatalf("change %+v", c)
	}
	if err := Apply(context.Background(), e, desktopServer, c); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "claude_desktop_config.json")
	if b := backups(t, path); len(b) != 0 {
		t.Fatalf("backup of a file that did not exist: %v", b)
	}
	if !strings.Contains(readFile(t, path), `"hyperdrop"`) {
		t.Fatal("not written")
	}
}
