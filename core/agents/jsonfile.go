package agents

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"time"
)

// readJSONMap parses path into a generic map; a missing or empty file yields
// an empty map. A file that exists but doesn't parse is an error — we never
// overwrite a config we can't read.
func readJSONMap(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]any{}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return map[string]any{}, nil
	}
	m := map[string]any{}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON (fix or remove it, then retry): %v", path, err)
	}
	return m, nil
}

func hasJSONServer(path string) bool {
	m, err := readJSONMap(path)
	if err != nil {
		return false
	}
	servers, _ := m["mcpServers"].(map[string]any)
	_, ok := servers["hyperdrop"]
	return ok
}

func addJSONServer(path, binPath string) error {
	m, err := readJSONMap(path)
	if err != nil {
		return err
	}
	servers, _ := m["mcpServers"].(map[string]any)
	if servers == nil {
		servers = map[string]any{}
		m["mcpServers"] = servers
	}
	entry := map[string]any{"command": binPath, "args": []any{"mcp"}}
	if reflect.DeepEqual(servers["hyperdrop"], entry) {
		return nil // already connected exactly like this — don't rewrite
	}
	servers["hyperdrop"] = entry
	return writeConfig(path, marshalJSON(m))
}

func removeJSONServer(path string) error {
	m, err := readJSONMap(path)
	if err != nil {
		return err
	}
	servers, _ := m["mcpServers"].(map[string]any)
	if _, ok := servers["hyperdrop"]; !ok {
		return nil
	}
	delete(servers, "hyperdrop")
	return writeConfig(path, marshalJSON(m))
}

func marshalJSON(m map[string]any) []byte {
	data, _ := json.MarshalIndent(m, "", "  ")
	return append(data, '\n')
}

// writeConfig backs up an existing file, then writes via temp+rename so a
// crash can't leave a half-written config behind.
func writeConfig(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if old, err := os.ReadFile(path); err == nil {
		bak := path + ".hyperdrop-backup-" + time.Now().Format("20060102-150405")
		if err := os.WriteFile(bak, old, 0o600); err != nil {
			return err
		}
	}
	tmp := path + ".hyperdrop-tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
