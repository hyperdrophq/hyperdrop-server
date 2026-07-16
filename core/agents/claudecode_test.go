package agents

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClaudeCodeConnectRunsClaudeCLI(t *testing.T) {
	e, calls := testEnv(t)
	e.LookPath = func(file string) (string, error) { return "/opt/bin/" + file, nil }

	if _, err := Connect(e, "claude-code"); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 {
		t.Fatalf("want 1 command, got %v", *calls)
	}
	want := []string{"/opt/bin/claude", "mcp", "add", "--scope", "user", "hyperdrop", "--", "/apps/hyperdrop", "mcp"}
	got := (*calls)[0]
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("argv = %v, want %v", got, want)
	}
}

func TestClaudeCodeDisconnectRunsClaudeCLI(t *testing.T) {
	e, calls := testEnv(t)
	e.LookPath = func(file string) (string, error) { return "/opt/bin/" + file, nil }

	if _, err := Disconnect(e, "claude-code"); err != nil {
		t.Fatal(err)
	}
	want := "/opt/bin/claude mcp remove --scope user hyperdrop"
	if len(*calls) != 1 || strings.Join((*calls)[0], " ") != want {
		t.Fatalf("calls = %v", *calls)
	}
}

func TestClaudeCodeConnectWithoutBinaryFailsWithManualCommand(t *testing.T) {
	e, calls := testEnv(t) // LookPath always fails, no candidate files exist
	_, err := Connect(e, "claude-code")
	if err == nil {
		t.Fatal("want error when claude is missing")
	}
	if !strings.Contains(err.Error(), "claude mcp add --scope user hyperdrop -- /apps/hyperdrop mcp") {
		t.Fatalf("error should carry the manual command: %v", err)
	}
	if len(*calls) != 0 {
		t.Fatalf("nothing should run: %v", *calls)
	}
}

func TestClaudeCodeFindsBinaryInCandidateDirs(t *testing.T) {
	e, calls := testEnv(t)
	bin := filepath.Join(e.Home, ".local", "bin", "claude")
	os.MkdirAll(filepath.Dir(bin), 0o755)
	os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755)

	if _, err := Connect(e, "claude-code"); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 || (*calls)[0][0] != bin {
		t.Fatalf("should run the candidate-path binary: %v", *calls)
	}
}

func TestClaudeCodeConnectedReadsUserConfig(t *testing.T) {
	e, _ := testEnv(t)
	os.WriteFile(filepath.Join(e.Home, ".claude.json"),
		[]byte(`{"mcpServers":{"hyperdrop":{"command":"/apps/hyperdrop","args":["mcp"]}}}`), 0o600)
	for _, st := range List(e) {
		if st.ID == "claude-code" && !st.Connected {
			t.Fatal("connected should be read from ~/.claude.json")
		}
	}
}

func TestClaudeCodeRunErrorIncludesOutput(t *testing.T) {
	e, _ := testEnv(t)
	e.LookPath = func(file string) (string, error) { return "/opt/bin/" + file, nil }
	e.RunCmd = func(string, ...string) ([]byte, error) {
		return []byte("boom detail"), os.ErrPermission
	}
	_, err := Connect(e, "claude-code")
	if err == nil || !strings.Contains(err.Error(), "boom detail") {
		t.Fatalf("error should include command output: %v", err)
	}
}
