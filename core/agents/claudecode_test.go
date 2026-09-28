package agents

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestClaudeCodeConnect(t *testing.T) {
	for _, tc := range []struct {
		s       Server
		display string
	}{
		{desktopServer, "/opt/bin/claude mcp add --scope user hyperdrop -- /Applications/HyperDrop.app/Contents/Resources/hyperdrop mcp"},
		{setupServer, "/opt/bin/claude mcp add --scope user hyperdrop-server-management -- '/Applications/HyperDrop Server Management.app/Contents/MacOS/hyperdrop-server-management' mcp"},
	} {
		e, rec := testEnv(t)
		onPath(&e, "claude")
		c, err := Plan(e, tc.s, "claude-code", "connect")
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"/opt/bin/claude", "mcp", "add", "--scope", "user", tc.s.Name, "--", tc.s.Bin, "mcp"}
		if !reflect.DeepEqual(c.Command, want) || c.Display != tc.display || c.How != HowCLI {
			t.Fatalf("change %+v", c)
		}
		if c.File != filepath.Join(e.Home, ".claude.json") || c.Restart != "Start a new Claude Code session or run /mcp" {
			t.Fatalf("file %q restart %q", c.File, c.Restart)
		}
		if err := Apply(context.Background(), e, tc.s, c); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(rec.runs, [][]string{want}) {
			t.Fatalf("ran %v", rec.runs)
		}
	}
}

func TestClaudeCodeReconnectRemovesThenAdds(t *testing.T) {
	e, rec := testEnv(t)
	onPath(&e, "claude")
	writeFile(t, filepath.Join(e.Home, ".claude.json"),
		`{"mcpServers":{"hyperdrop":{"command":"/old/hyperdrop","args":["mcp"]}}}`)
	c, err := Plan(e, desktopServer, "claude-code", "connect")
	if err != nil {
		t.Fatal(err)
	}
	remove := []string{"/opt/bin/claude", "mcp", "remove", "--scope", "user", "hyperdrop"}
	add := []string{"/opt/bin/claude", "mcp", "add", "--scope", "user", "hyperdrop", "--", desktopServer.Bin, "mcp"}
	if c.Display != "/opt/bin/claude mcp remove --scope user hyperdrop && "+
		"/opt/bin/claude mcp add --scope user hyperdrop -- /Applications/HyperDrop.app/Contents/Resources/hyperdrop mcp" {
		t.Fatalf("display %q", c.Display)
	}
	if err := Apply(context.Background(), e, desktopServer, c); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rec.runs, [][]string{remove, add}) {
		t.Fatalf("ran %v", rec.runs)
	}
}

func TestClaudeCodeDisconnect(t *testing.T) {
	e, rec := testEnv(t)
	onPath(&e, "claude")
	writeFile(t, filepath.Join(e.Home, ".claude.json"),
		`{"mcpServers":{"hyperdrop-server-management":{"command":"/x","args":["mcp"]}}}`)
	c, err := Plan(e, setupServer, "claude-code", "disconnect")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/opt/bin/claude", "mcp", "remove", "--scope", "user", "hyperdrop-server-management"}
	if !reflect.DeepEqual(c.Command, want) {
		t.Fatalf("command %v", c.Command)
	}
	if err := Apply(context.Background(), e, setupServer, c); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rec.runs, [][]string{want}) {
		t.Fatalf("ran %v", rec.runs)
	}
}

func TestClaudeCodeDisconnectWithoutCLI(t *testing.T) {
	e, _ := testEnv(t)
	writeFile(t, filepath.Join(e.Home, ".claude.json"),
		`{"mcpServers":{"hyperdrop":{"command":"/x","args":["mcp"]}}}`)
	if _, err := Plan(e, desktopServer, "claude-code", "disconnect"); codeOf(err) != "not-installed" {
		t.Fatalf("err = %v", err)
	}
}

func TestClaudeCodeCandidatePaths(t *testing.T) {
	for _, candidate := range []func(e Env) string{
		func(e Env) string { return filepath.Join(e.Home, ".claude", "local", "claude") },
		func(e Env) string { return filepath.Join(e.Home, ".local", "bin", "claude") },
		func(e Env) string { return filepath.Join(e.sysRoot, "opt", "homebrew", "bin", "claude") },
		func(e Env) string { return filepath.Join(e.sysRoot, "usr", "local", "bin", "claude") },
	} {
		e, rec := testEnv(t)
		path := candidate(e)
		writeFile(t, path, "#!/bin/sh\n")
		c, err := Plan(e, desktopServer, "claude-code", "connect")
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if c.Command[0] != path {
			t.Fatalf("%s: plans %s", path, c.Command[0])
		}
		if len(rec.runs) != 0 {
			t.Fatalf("ran %v", rec.runs)
		}
	}
}

func TestClaudeCodeWindowsCandidateHasExe(t *testing.T) {
	e, _ := testEnv(t)
	e.GOOS = "windows"
	path := filepath.Join(e.Home, ".local", "bin", "claude.exe")
	writeFile(t, path, "")
	if cli, ok := (claudeCode{}).detect(e); !ok || cli != path {
		t.Fatalf("detect = %q %v", cli, ok)
	}
}

func TestClaudeCodeAddFailingAfterRemoveSaysSo(t *testing.T) {
	e, _ := testEnv(t)
	onPath(&e, "claude")
	writeFile(t, filepath.Join(e.Home, ".claude.json"),
		`{"mcpServers":{"hyperdrop":{"command":"/old/hyperdrop","args":["mcp"]}}}`)
	e.Run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if args[1] == "add" {
			return []byte("Error: disk full\n"), errors.New("exit status 1")
		}
		return nil, nil
	}
	c, err := Plan(e, desktopServer, "claude-code", "connect")
	if err != nil {
		t.Fatal(err)
	}
	err = Apply(context.Background(), e, desktopServer, c)
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if codeOf(err) != "command-failed" || !strings.Contains(msg, "the previous entry was removed") ||
		!strings.Contains(msg, "/opt/bin/claude mcp add --scope user hyperdrop") || !strings.Contains(msg, "Error: disk full") {
		t.Fatalf("err = %v", err)
	}
}
