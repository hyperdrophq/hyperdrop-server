package agents

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestVSCodeConfigPathPerOS(t *testing.T) {
	e, _ := testEnv(t)
	e.AppData = filepath.Join(e.Home, "AppData", "Roaming")
	for goos, want := range map[string]string{
		"darwin":  filepath.Join(e.Home, "Library", "Application Support", "Code", "User", "mcp.json"),
		"linux":   filepath.Join(e.Home, ".config", "Code", "User", "mcp.json"),
		"windows": filepath.Join(e.AppData, "Code", "User", "mcp.json"),
	} {
		e.GOOS = goos
		if got := (vscode{}).entryPath(e); got != want {
			t.Fatalf("%s: %s, want %s", goos, got, want)
		}
	}
}

func TestVSCodeConnectRunsAddMCP(t *testing.T) {
	for _, tc := range []struct {
		s       Server
		display string
	}{
		{desktopServer, `/opt/bin/code --add-mcp '{"name":"hyperdrop","command":"/Applications/HyperDrop.app/Contents/Resources/hyperdrop","args":["mcp"]}'`},
		{setupServer, `/opt/bin/code --add-mcp '{"name":"hyperdrop-server-management","command":"/Applications/HyperDrop Server Management.app/Contents/MacOS/hyperdrop-server-management","args":["mcp"]}'`},
	} {
		e, rec := testEnv(t)
		onPath(&e, "code")
		c, err := Plan(e, tc.s, "vscode", "connect")
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"/opt/bin/code", "--add-mcp", `{"name":"` + tc.s.Name + `","command":"` + tc.s.Bin + `","args":["mcp"]}`}
		if !reflect.DeepEqual(c.Command, want) || c.Display != tc.display || c.How != HowCLI || !c.AsksToConfirm {
			t.Fatalf("change %+v", c)
		}
		if c.File != filepath.Join(e.Home, "Library", "Application Support", "Code", "User", "mcp.json") {
			t.Fatalf("file %s", c.File)
		}
		if err := Apply(context.Background(), e, tc.s, c); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(rec.runs, [][]string{want}) {
			t.Fatalf("ran %v", rec.runs)
		}
	}
}

func TestVSCodeCandidatePaths(t *testing.T) {
	for _, rel := range []string{
		"usr/local/bin/code",
		"opt/homebrew/bin/code",
		"Applications/Visual Studio Code.app/Contents/Resources/app/bin/code",
	} {
		e, _ := testEnv(t)
		path := filepath.Join(e.sysRoot, filepath.FromSlash(rel))
		writeFile(t, path, "")
		c, err := Plan(e, desktopServer, "vscode", "connect")
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		if c.Command[0] != path {
			t.Fatalf("%s: plans %s", rel, c.Command[0])
		}
	}
}

const vscodeFixture = `{
  // my servers
  "servers": {
    "other": {"command": "/o"},
    "hyperdrop": {"command": "/old", "args": ["mcp"]},
  },
}
`

func TestVSCodeReconnectReplacesTheEntry(t *testing.T) {
	e, rec := testEnv(t)
	onPath(&e, "code")
	path := filepath.Join(e.Home, "Library", "Application Support", "Code", "User", "mcp.json")
	writeFile(t, path, vscodeFixture)
	c, err := Plan(e, desktopServer, "vscode", "connect")
	if err != nil {
		t.Fatal(err)
	}
	if c.How != HowConfig || c.File != path || !c.Backup {
		t.Fatalf("change %+v", c)
	}
	if err := Apply(context.Background(), e, desktopServer, c); err != nil {
		t.Fatal(err)
	}
	got := readFile(t, path)
	ent := jsonEntryIn(t, path, "servers", "hyperdrop")
	if ent["type"] != "stdio" || ent["command"] != desktopServer.Bin ||
		!strings.Contains(got, "// my servers") || strings.Contains(got, "/old") {
		t.Fatalf("file %s", got)
	}
	if len(rec.runs) != 0 {
		t.Fatalf("ran %v", rec.runs)
	}
}

func TestVSCodeDisconnectRemovesOnlyOurKey(t *testing.T) {
	e, rec := testEnv(t)
	path := filepath.Join(e.Home, "Library", "Application Support", "Code", "User", "mcp.json")
	writeFile(t, path, vscodeFixture)
	c, err := Plan(e, desktopServer, "vscode", "disconnect")
	if err != nil {
		t.Fatal(err)
	}
	if c.How != HowConfig || c.File != path {
		t.Fatalf("change %+v", c)
	}
	if err := Apply(context.Background(), e, desktopServer, c); err != nil {
		t.Fatal(err)
	}
	got := readFile(t, path)
	if strings.Contains(got, "hyperdrop") || !strings.Contains(got, "// my servers") || !strings.Contains(got, `"other": {"command": "/o"}`) {
		t.Fatalf("file %s", got)
	}
	if len(rec.runs) != 0 {
		t.Fatalf("ran %v", rec.runs)
	}
}
