package agents

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tailscale/hujson"
)

// renameFile is os.Rename, replaced in tests to exercise writeChecked's
// cleanup when the final rename fails.
var renameFile = os.Rename

// Snapshot is a config file as Plan read it; Apply refuses when the file no
// longer matches it.
type Snapshot struct {
	Path   string
	Exists bool
	Sum    string // hex SHA-256 of the bytes read; "" when the file does not exist
}

// readConfig reads path together with a Snapshot of what was read, so a
// later writeChecked can tell whether the file moved under us. A missing
// file is not an error: Snapshot.Exists is false and data is nil.
func readConfig(path string) ([]byte, Snapshot, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, Snapshot{Path: path}, nil
	}
	if err != nil {
		return nil, Snapshot{Path: path}, err
	}
	return data, Snapshot{Path: path, Exists: true, Sum: sha256Hex(data)}, nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// jsonPointer builds an RFC 6901 pointer from plain key segments, escaping
// "~" and "/" as the pointer syntax requires.
func jsonPointer(keys []string) string {
	var b strings.Builder
	for _, k := range keys {
		b.WriteByte('/')
		k = strings.ReplaceAll(k, "~", "~0")
		k = strings.ReplaceAll(k, "/", "~1")
		b.WriteString(k)
	}
	return b.String()
}

type jsonPatchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

// parseHuJSON parses data as HuJSON (JSON plus comments and trailing
// commas), treating a missing or empty file as an empty object. A file that
// does not parse answers a CodedError "config-unreadable" so a caller never
// writes over a config it could not read.
func parseHuJSON(data []byte) (hujson.Value, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		data = []byte("{}")
	}
	val, err := hujson.Parse(data)
	if err != nil {
		return hujson.Value{}, &CodedError{Code: "config-unreadable", Message: fmt.Sprintf("not valid JSON: %v", err)}
	}
	return val, nil
}

// setJSONEntry sets obj[keys[0]]...[keys[n-1]] = entry, creating missing
// objects along the way, and returns the new bytes. Comments, trailing
// commas, key order and formatting outside the entry are kept.
func setJSONEntry(data []byte, keys []string, entry any) ([]byte, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("setJSONEntry: no keys")
	}
	val, err := parseHuJSON(data)
	if err != nil {
		return nil, err
	}
	var ops []jsonPatchOp
	for i := range keys[:len(keys)-1] {
		p := jsonPointer(keys[:i+1])
		found := val.Find(p)
		if found == nil {
			ops = append(ops, jsonPatchOp{Op: "add", Path: p, Value: map[string]any{}})
			continue
		}
		if _, ok := found.Value.(*hujson.Object); !ok {
			return nil, &CodedError{Code: "config-unreadable",
				Message: fmt.Sprintf("%s is not an object", strings.Join(keys[:i+1], "."))}
		}
	}
	ops = append(ops, jsonPatchOp{Op: "add", Path: jsonPointer(keys), Value: entry})
	patch, err := json.Marshal(ops)
	if err != nil {
		return nil, err
	}
	if err := val.Patch(patch); err != nil {
		return nil, fmt.Errorf("setting %s: %w", jsonPointer(keys), err)
	}
	return val.Pack(), nil
}

// removeJSONEntry deletes obj[keys[0]]...[keys[n-1]]; removed is false when
// it was absent, in which case data is returned unchanged.
func removeJSONEntry(data []byte, keys []string) ([]byte, bool, error) {
	if len(keys) == 0 {
		return nil, false, fmt.Errorf("removeJSONEntry: no keys")
	}
	val, err := parseHuJSON(data)
	if err != nil {
		return nil, false, err
	}
	p := jsonPointer(keys)
	if val.Find(p) == nil {
		return data, false, nil
	}
	patch, err := json.Marshal([]jsonPatchOp{{Op: "remove", Path: p}})
	if err != nil {
		return nil, false, err
	}
	if err := val.Patch(patch); err != nil {
		return nil, false, fmt.Errorf("removing %s: %w", p, err)
	}
	return val.Pack(), true, nil
}

// setTOMLTable replaces or appends `[header]` with body lines. It is line
// based: everything outside the table is kept byte for byte.
func setTOMLTable(content, header string, body []string) string {
	content, _ = removeTOMLTable(content, header)
	content = strings.TrimRight(content, "\n")
	if content != "" {
		content += "\n\n"
	}
	content += header + "\n"
	for _, line := range body {
		content += line + "\n"
	}
	return content
}

// removeTOMLTable strips the named table: its header line and every line up
// to (but not including) the next table header or EOF. removed is false when
// the header was not present, in which case content is returned unchanged.
func removeTOMLTable(content, header string) (string, bool) {
	lines := strings.Split(content, "\n")
	out := make([]string, 0, len(lines))
	skipping := false
	removed := false
	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if trimmed == header {
			skipping = true
			removed = true
			continue
		}
		if skipping && strings.HasPrefix(trimmed, "[") {
			skipping = false
		}
		if !skipping {
			out = append(out, l)
		}
	}
	if !removed {
		return content, false
	}
	return strings.Join(out, "\n"), true
}

// writeChecked re-reads snap.Path and refuses "config-changed" when its
// existence or hash differs from snap; otherwise it writes a backup when the
// file existed, then writes data to a temp file in the same directory (the
// old file's mode, 0600 for a new file, parent dirs 0700) and renames it
// into place. backup is "" when no file existed to back up. The temp file is
// removed on any failure after it is created, so a failed chmod or rename
// leaves nothing behind.
func writeChecked(snap Snapshot, data []byte, now time.Time) (string, error) {
	cur, err := os.ReadFile(snap.Path)
	exists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	if exists != snap.Exists || (exists && sha256Hex(cur) != snap.Sum) {
		return "", &CodedError{Code: "config-changed", Message: fmt.Sprintf("%s changed since it was read", snap.Path)}
	}

	mode := os.FileMode(0o600)
	if exists {
		if fi, err := os.Stat(snap.Path); err == nil {
			mode = fi.Mode().Perm()
		}
	}
	if err := os.MkdirAll(filepath.Dir(snap.Path), 0o700); err != nil {
		return "", err
	}

	var backup string
	if exists {
		backup = snap.Path + ".hyperdrop-backup-" + now.Format("20060102-150405")
		if err := os.WriteFile(backup, cur, 0o600); err != nil {
			return "", err
		}
	}

	tmp := snap.Path + ".hyperdrop-tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		os.Remove(tmp)
		return backup, err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return backup, err
	}
	if err := renameFile(tmp, snap.Path); err != nil {
		os.Remove(tmp)
		return backup, err
	}
	return backup, nil
}
