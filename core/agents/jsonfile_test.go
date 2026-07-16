package agents

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readMap(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{}
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("invalid JSON in %s: %v", path, err)
	}
	return m
}

func serverEntry(t *testing.T, path string) map[string]any {
	t.Helper()
	servers, _ := readMap(t, path)["mcpServers"].(map[string]any)
	entry, _ := servers["hyperdrop"].(map[string]any)
	return entry
}

func TestAddJSONServerCreatesFileAndDirs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deep", "nested", "config.json")
	if err := addJSONServer(path, "/apps/hyperdrop"); err != nil {
		t.Fatal(err)
	}
	entry := serverEntry(t, path)
	if entry["command"] != "/apps/hyperdrop" {
		t.Fatalf("command = %v", entry["command"])
	}
	args, _ := entry["args"].([]any)
	if len(args) != 1 || args[0] != "mcp" {
		t.Fatalf("args = %v", entry["args"])
	}
	if !hasJSONServer(path) {
		t.Fatal("hasJSONServer should be true after add")
	}
}

func TestAddJSONServerMergesAndBacksUp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	existing := `{"theme":"dark","mcpServers":{"other":{"command":"/bin/other"}}}`
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := addJSONServer(path, "/apps/hyperdrop"); err != nil {
		t.Fatal(err)
	}
	m := readMap(t, path)
	if m["theme"] != "dark" {
		t.Fatal("unrelated top-level key lost")
	}
	servers := m["mcpServers"].(map[string]any)
	if _, ok := servers["other"]; !ok {
		t.Fatal("other MCP server lost")
	}
	if _, ok := servers["hyperdrop"]; !ok {
		t.Fatal("hyperdrop entry missing")
	}
	backups, _ := filepath.Glob(filepath.Join(dir, "config.json.hyperdrop-backup-*"))
	if len(backups) != 1 {
		t.Fatalf("want exactly one backup, got %v", backups)
	}
	bak, _ := os.ReadFile(backups[0])
	if string(bak) != existing {
		t.Fatalf("backup content = %s", bak)
	}
}

func TestAddJSONServerIdempotent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := addJSONServer(path, "/apps/hyperdrop"); err != nil {
		t.Fatal(err)
	}
	if err := addJSONServer(path, "/apps/hyperdrop"); err != nil {
		t.Fatal(err)
	}
	backups, _ := filepath.Glob(filepath.Join(dir, "config.json.hyperdrop-backup-*"))
	if len(backups) != 0 {
		t.Fatalf("re-adding an identical entry must not rewrite (backups: %v)", backups)
	}
}

func TestAddJSONServerRefusesCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := addJSONServer(path, "/apps/hyperdrop")
	if err == nil || !strings.Contains(err.Error(), "not valid JSON") {
		t.Fatalf("want parse error, got %v", err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "{not json" {
		t.Fatal("corrupt file must be left untouched")
	}
}

func TestRemoveJSONServer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path,
		[]byte(`{"mcpServers":{"hyperdrop":{"command":"/x"},"other":{"command":"/y"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeJSONServer(path); err != nil {
		t.Fatal(err)
	}
	m := readMap(t, path)
	servers := m["mcpServers"].(map[string]any)
	if _, ok := servers["hyperdrop"]; ok {
		t.Fatal("hyperdrop entry still present")
	}
	if _, ok := servers["other"]; !ok {
		t.Fatal("other server lost")
	}
	// Removing again (or from a missing file) is a no-op, not an error.
	if err := removeJSONServer(path); err != nil {
		t.Fatal(err)
	}
	if err := removeJSONServer(filepath.Join(t.TempDir(), "nope.json")); err != nil {
		t.Fatal(err)
	}
}
