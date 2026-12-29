package agents

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestRecordUseRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfg", "mcp-clients.json")
	t1 := time.Date(2026, 9, 28, 10, 0, 0, 123456789, time.UTC)
	t2 := t1.Add(time.Hour)
	if err := RecordUse(path, "claude-code", t1); err != nil {
		t.Fatal(err)
	}
	if err := RecordUse(path, "cursor-vscode", t1); err != nil {
		t.Fatal(err)
	}
	if err := RecordUse(path, "claude-code", t2); err != nil {
		t.Fatal(err)
	}
	got := ReadUse(path)
	if len(got) != 2 || !got["claude-code"].Equal(t2) || !got["cursor-vscode"].Equal(t1) {
		t.Fatalf("uses %v", got)
	}
	var raw map[string]string
	if err := json.Unmarshal([]byte(readFile(t, path)), &raw); err != nil {
		t.Fatal(err)
	}
	if _, err := time.Parse(time.RFC3339, raw["claude-code"]); err != nil {
		t.Fatalf("not RFC 3339: %q", raw["claude-code"])
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), "*tmp*")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

func TestRecordUseIgnoresTheSelfCheckAndNoName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcp-clients.json")
	if err := RecordUse(path, CheckClient, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := RecordUse(path, "  ", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the self-check and a nameless client must not be recorded")
	}
}

func TestReadUseOfMissingOrGarbledFile(t *testing.T) {
	dir := t.TempDir()
	if got := ReadUse(filepath.Join(dir, "none.json")); len(got) != 0 {
		t.Fatalf("missing file: %v", got)
	}
	bad := filepath.Join(dir, "bad.json")
	writeFile(t, bad, `{"claude-code":`)
	if got := ReadUse(bad); len(got) != 0 {
		t.Fatalf("garbled file: %v", got)
	}
	if got := ReadUse(""); len(got) != 0 {
		t.Fatalf("no path: %v", got)
	}
	// A garbled file is replaced by the next record.
	if err := RecordUse(bad, "claude-code", time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := ReadUse(bad); len(got) != 1 {
		t.Fatalf("after record: %v", got)
	}
}

func TestConcurrentRecordUseLeavesValidJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcp-clients.json")
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := RecordUse(path, fmt.Sprintf("client-%d", i), time.Now()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	var raw map[string]string
	if err := json.Unmarshal([]byte(readFile(t, path)), &raw); err != nil {
		t.Fatalf("invalid JSON after concurrent records: %v", err)
	}
	if len(raw) != 20 {
		t.Fatalf("records in one process are serialized; got %d of 20", len(raw))
	}
}

func TestInitializedHandlerRecordsTheClient(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcp-clients.json")
	for _, name := range []string{"claude-code", CheckClient} {
		s := mcp.NewServer(&mcp.Implementation{Name: "s", Version: "0"},
			&mcp.ServerOptions{InitializedHandler: InitializedHandler(path)})
		st, ct := mcp.NewInMemoryTransports()
		ss, err := s.Connect(context.Background(), st, nil)
		if err != nil {
			t.Fatal(err)
		}
		cs, err := mcp.NewClient(&mcp.Implementation{Name: name, Version: "1"}, nil).Connect(context.Background(), ct, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := cs.Ping(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
		cs.Close()
		ss.Wait()
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(ReadUse(path)) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	got := ReadUse(path)
	if len(got) != 1 || got["claude-code"].IsZero() {
		t.Fatalf("uses %v", got)
	}
}

func TestInitializedHandlerWithoutAPathRecordsNothing(t *testing.T) {
	if InitializedHandler("") != nil {
		t.Fatal("no use path means no handler")
	}
}

func TestAgentForClient(t *testing.T) {
	for name, want := range map[string]string{
		"claude-code":           "claude-code",
		"claude-ai":             "claude-desktop",
		"cursor-vscode":         "cursor",
		"Visual Studio Code":    "vscode",
		"codex-mcp-client":      "codex",
		"gemini-cli-mcp-client": "gemini",
		CheckClient:             "",
		"something-else":        "",
		"":                      "",
	} {
		if got := agentForClient(name); got != want {
			t.Fatalf("agentForClient(%q) = %q, want %q", name, got, want)
		}
	}
}
