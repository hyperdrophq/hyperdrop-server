package agents

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"
)

func TestGeminiConnect(t *testing.T) {
	for _, s := range []Server{desktopServer, setupServer} {
		e, rec := testEnv(t)
		onPath(&e, "gemini")
		c, err := Plan(e, s, "gemini", "connect")
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"/opt/bin/gemini", "mcp", "add", "-s", "user", s.Name, s.Bin, "mcp"}
		if !reflect.DeepEqual(c.Command, want) || c.How != HowCLI ||
			c.File != filepath.Join(e.Home, ".gemini", "settings.json") || c.Restart != "Start a new Gemini CLI session" {
			t.Fatalf("change %+v", c)
		}
		if err := Apply(context.Background(), e, s, c); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(rec.runs, [][]string{want}) {
			t.Fatalf("ran %v", rec.runs)
		}
	}
}

func TestGeminiDisconnect(t *testing.T) {
	e, rec := testEnv(t)
	onPath(&e, "gemini")
	writeFile(t, filepath.Join(e.Home, ".gemini", "settings.json"),
		`{"mcpServers":{"hyperdrop":{"command":"/x","args":["mcp"]}}}`)
	c, err := Plan(e, desktopServer, "gemini", "disconnect")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/opt/bin/gemini", "mcp", "remove", "-s", "user", "hyperdrop"}
	if !reflect.DeepEqual(c.Command, want) || c.Display != "/opt/bin/gemini mcp remove -s user hyperdrop" {
		t.Fatalf("change %+v", c)
	}
	if err := Apply(context.Background(), e, desktopServer, c); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rec.runs, [][]string{want}) {
		t.Fatalf("ran %v", rec.runs)
	}
}

func TestGeminiCandidatePaths(t *testing.T) {
	for _, candidate := range []func(e Env) string{
		func(e Env) string { return filepath.Join(e.sysRoot, "opt", "homebrew", "bin", "gemini") },
		func(e Env) string { return filepath.Join(e.sysRoot, "usr", "local", "bin", "gemini") },
		func(e Env) string { return filepath.Join(e.Home, ".local", "bin", "gemini") },
	} {
		e, _ := testEnv(t)
		path := candidate(e)
		writeFile(t, path, "")
		c, err := Plan(e, desktopServer, "gemini", "connect")
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if c.Command[0] != path {
			t.Fatalf("plans %s, want %s", c.Command[0], path)
		}
	}
}
