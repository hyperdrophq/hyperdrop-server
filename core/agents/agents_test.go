package agents

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testEnv returns an Env rooted in a temp home with no claude/codex binaries
// findable and a RunCmd that records invocations.
func testEnv(t *testing.T) (Env, *[][]string) {
	t.Helper()
	var calls [][]string
	e := Env{
		Home:     t.TempDir(),
		BinPath:  "/apps/hyperdrop",
		LookPath: func(string) (string, error) { return "", errors.New("not found") },
		RunCmd: func(name string, args ...string) ([]byte, error) {
			calls = append(calls, append([]string{name}, args...))
			return nil, nil
		},
	}
	return e, &calls
}

func TestListKnowsAllClientsInOrder(t *testing.T) {
	e, _ := testEnv(t)
	got := List(e)
	want := []string{"claude-code", "claude-desktop", "cursor", "codex", "pi"}
	if len(got) != len(want) {
		t.Fatalf("got %d agents", len(got))
	}
	for i, id := range want {
		if got[i].ID != id {
			t.Fatalf("agent %d = %s, want %s", i, got[i].ID, id)
		}
		if got[i].Name == "" || got[i].ConfigPath == "" || got[i].Snippet == "" {
			t.Fatalf("agent %s has empty fields: %+v", id, got[i])
		}
		if !strings.Contains(got[i].Snippet, "/apps/hyperdrop") {
			t.Fatalf("agent %s snippet lacks bin path: %s", id, got[i].Snippet)
		}
	}
}

func TestConnectDesktopAndCursorRoundTrip(t *testing.T) {
	e, _ := testEnv(t)
	for id, rel := range map[string]string{
		"claude-desktop": "Library/Application Support/Claude/claude_desktop_config.json",
		"cursor":         ".cursor/mcp.json",
		"pi":             ".pi/agent/mcp.json",
	} {
		st, err := Connect(e, id)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if !st.Connected {
			t.Fatalf("%s: not connected after Connect", id)
		}
		path := filepath.Join(e.Home, filepath.FromSlash(rel))
		if st.ConfigPath != path {
			t.Fatalf("%s: configPath %s, want %s", id, st.ConfigPath, path)
		}
		if !hasJSONServer(path) {
			t.Fatalf("%s: config not written", id)
		}
		st, err = Disconnect(e, id)
		if err != nil || st.Connected {
			t.Fatalf("%s: disconnect: %v connected=%v", id, err, st.Connected)
		}
	}
}

func TestConnectUnknownClient(t *testing.T) {
	e, _ := testEnv(t)
	if _, err := Connect(e, "emacs"); err == nil {
		t.Fatal("want error for unknown client")
	}
}

func TestInstalledDetectionFromHome(t *testing.T) {
	e, _ := testEnv(t)
	// Fresh home, no lookups succeed: cursor/codex home markers absent.
	os.MkdirAll(filepath.Join(e.Home, ".cursor"), 0o755)
	os.MkdirAll(filepath.Join(e.Home, ".codex"), 0o755)
	os.MkdirAll(filepath.Join(e.Home, ".pi"), 0o755)
	os.MkdirAll(filepath.Join(e.Home, "Library", "Application Support", "Claude"), 0o755)
	for _, st := range List(e) {
		if st.ID == "claude-code" {
			continue // depends on the claude binary, covered in claudecode_test.go
		}
		if !st.Installed {
			t.Fatalf("%s should be detected via home markers", st.ID)
		}
	}
}

func TestGenericSnippetIsValidJSONShape(t *testing.T) {
	s := GenericSnippet("/apps/hyperdrop")
	for _, want := range []string{`"mcpServers"`, `"hyperdrop"`, `"command": "/apps/hyperdrop"`, `"args": ["mcp"]`} {
		if !strings.Contains(s, want) {
			t.Fatalf("snippet missing %s:\n%s", want, s)
		}
	}
}
