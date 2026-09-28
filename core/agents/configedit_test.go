package agents

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tailscale/hujson"
)

// asJSONMap standardizes HuJSON (which may carry comments and trailing
// commas) into a plain map, the way a consumer that only wants the parsed
// values would.
func asJSONMap(t *testing.T, data []byte) map[string]any {
	t.Helper()
	// Standardize mutates its argument's backing array in place (it blanks
	// comments with spaces to keep offsets stable), so it gets its own copy
	// rather than the caller's bytes.
	std, err := hujson.Standardize(append([]byte(nil), data...))
	if err != nil {
		t.Fatalf("output does not parse as HuJSON: %v\n%s", err, data)
	}
	var m map[string]any
	if err := json.Unmarshal(std, &m); err != nil {
		t.Fatalf("standardized output does not parse as JSON: %v\n%s", err, std)
	}
	return m
}

// jsoncFixture has a line comment, a block comment, a trailing comma (after
// "theme") and an existing server. TestSetJSONEntryMatchesTheFileLayout
// covers a trailing comma right where our entry is appended.
const jsoncFixture = `{
  // keep me
  "mcpServers": {
    /* block comment */
    "other": {
      "command": "/bin/other"
    },
    "another": {
      "command": "/bin/another"
    }
  },
  "theme": "dark",
}
`

func hyperdropEntry() map[string]any {
	return map[string]any{"command": "/apps/hyperdrop", "args": []string{"mcp"}}
}

// (a) a JSONC file with a line comment, a block comment, a trailing comma
// and another server gains mcpServers.hyperdrop, and the bytes before and
// after our entry are unchanged.
func TestSetJSONEntryKeepsCommentsAndOtherServer(t *testing.T) {
	out, err := setJSONEntry([]byte(jsoncFixture), []string{"mcpServers", "hyperdrop"}, hyperdropEntry())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"other"`) || !strings.Contains(string(out), `"another"`) ||
		!strings.Contains(string(out), `"theme": "dark"`) {
		t.Fatalf("neighboring content lost: %s", out)
	}
	if !strings.Contains(string(out), `// keep me`) || !strings.Contains(string(out), `/* block comment */`) {
		t.Fatalf("comments lost: %s", out)
	}
	servers, _ := asJSONMap(t, out)["mcpServers"].(map[string]any)
	if _, ok := servers["hyperdrop"]; !ok {
		t.Fatalf("hyperdrop entry missing: %s", out)
	}

	back, removed, err := removeJSONEntry(out, []string{"mcpServers", "hyperdrop"})
	if err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Fatal("expected removed to be true")
	}
	if string(back) != jsoncFixture {
		t.Fatalf("bytes outside our entry changed:\ngot:  %q\nwant: %q", back, jsoncFixture)
	}
}

// (b) the same for "servers", VS Code's key.
func TestSetJSONEntryServersKey(t *testing.T) {
	src := strings.ReplaceAll(jsoncFixture, "mcpServers", "servers")
	out, err := setJSONEntry([]byte(src), []string{"servers", "hyperdrop"}, hyperdropEntry())
	if err != nil {
		t.Fatal(err)
	}
	servers, _ := asJSONMap(t, out)["servers"].(map[string]any)
	if _, ok := servers["hyperdrop"]; !ok {
		t.Fatalf("hyperdrop entry missing: %s", out)
	}

	back, removed, err := removeJSONEntry(out, []string{"servers", "hyperdrop"})
	if err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Fatal("expected removed to be true")
	}
	if string(back) != src {
		t.Fatalf("bytes outside our entry changed:\ngot:  %q\nwant: %q", back, src)
	}
}

// (c) removeJSONEntry on that file restores the original bytes exactly.
func TestRemoveJSONEntryRestoresOriginalBytes(t *testing.T) {
	withEntry, err := setJSONEntry([]byte(jsoncFixture), []string{"mcpServers", "hyperdrop"}, hyperdropEntry())
	if err != nil {
		t.Fatal(err)
	}
	restored, removed, err := removeJSONEntry(withEntry, []string{"mcpServers", "hyperdrop"})
	if err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Fatal("expected removed to be true")
	}
	if string(restored) != jsoncFixture {
		t.Fatalf("restore mismatch:\ngot:  %q\nwant: %q", restored, jsoncFixture)
	}

	// Removing again is a no-op, not an error.
	again, removedAgain, err := removeJSONEntry(restored, []string{"mcpServers", "hyperdrop"})
	if err != nil {
		t.Fatal(err)
	}
	if removedAgain {
		t.Fatal("expected removed to be false the second time")
	}
	if string(again) != string(restored) {
		t.Fatalf("no-op remove changed bytes:\ngot:  %q\nwant: %q", again, restored)
	}
}

// (d) missing file: setJSONEntry(nil, ...) yields a parseable object holding
// our entry.
func TestSetJSONEntryMissingFile(t *testing.T) {
	out, err := setJSONEntry(nil, []string{"mcpServers", "hyperdrop"}, hyperdropEntry())
	if err != nil {
		t.Fatal(err)
	}
	servers, _ := asJSONMap(t, out)["mcpServers"].(map[string]any)
	if _, ok := servers["hyperdrop"]; !ok {
		t.Fatalf("hyperdrop entry missing: %s", out)
	}
}

// (e) an unparsable file answers config-unreadable.
func TestSetJSONEntryRefusesUnparsableFile(t *testing.T) {
	_, err := setJSONEntry([]byte("{not json"), []string{"mcpServers", "hyperdrop"}, hyperdropEntry())
	var ce *CodedError
	if !errors.As(err, &ce) || ce.Code != "config-unreadable" {
		t.Fatalf("want config-unreadable, got %v", err)
	}

	_, _, err = removeJSONEntry([]byte("{not json"), []string{"mcpServers", "hyperdrop"})
	if !errors.As(err, &ce) || ce.Code != "config-unreadable" {
		t.Fatalf("want config-unreadable from removeJSONEntry, got %v", err)
	}
}

// setJSONEntry refuses a parent that already holds something other than an
// object, rather than passing a raw hujson pointer error through, and never
// writes: the caller still has the exact bytes it started with.
func TestSetJSONEntryRefusesNonObjectParent(t *testing.T) {
	shapes := map[string]string{
		"null":   `{"mcpServers": null}`,
		"array":  `{"mcpServers": []}`,
		"string": `{"mcpServers": "x"}`,
	}
	for name, src := range shapes {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.json")
			if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			_, err = setJSONEntry(data, []string{"mcpServers", "hyperdrop"}, hyperdropEntry())
			var ce *CodedError
			if !errors.As(err, &ce) || ce.Code != "config-unreadable" {
				t.Fatalf("want config-unreadable, got %v", err)
			}
			if !strings.Contains(ce.Message, "mcpServers") || !strings.Contains(ce.Message, "not an object") {
				t.Fatalf("message %q does not say mcpServers is not an object", ce.Message)
			}

			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != src {
				t.Fatalf("file changed: got %q, want %q", after, src)
			}
		})
	}
}

// A key containing "/" and "~" round-trips through the JSON pointer escaping
// setJSONEntry and removeJSONEntry use.
func TestSetJSONEntryEscapesPointerSpecialChars(t *testing.T) {
	key := "weird/key~name"
	src := []byte(`{"a":1}`)
	out, err := setJSONEntry(src, []string{key}, map[string]any{"v": float64(1)})
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := asJSONMap(t, out)[key].(map[string]any)
	if !ok {
		t.Fatalf("entry for %q missing: %s", key, out)
	}
	if entry["v"] != float64(1) {
		t.Fatalf("entry value = %v", entry["v"])
	}

	back, removed, err := removeJSONEntry(out, []string{key})
	if err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Fatal("expected removed to be true")
	}
	if string(back) != string(src) {
		t.Fatalf("round trip mismatch:\ngot:  %q\nwant: %q", back, src)
	}
}

// (f) writeChecked after the file changed on disk answers config-changed,
// leaves the new content in place, and writes no backup.
func TestWriteCheckedRefusesChangedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	original := []byte(`{"a":1}`)
	if err := os.WriteFile(path, original, 0o644); err != nil {
		t.Fatal(err)
	}
	_, snap, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}

	changed := []byte(`{"a":2}`)
	if err := os.WriteFile(path, changed, 0o644); err != nil {
		t.Fatal(err)
	}

	_, err = writeChecked(snap, []byte(`{"a":3}`), time.Now())
	var ce *CodedError
	if !errors.As(err, &ce) || ce.Code != "config-changed" {
		t.Fatalf("want config-changed, got %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != string(changed) {
		t.Fatalf("file content = %s, want the change left untouched: %s", data, changed)
	}
	backups, _ := filepath.Glob(path + ".hyperdrop-backup-*")
	if len(backups) != 0 {
		t.Fatalf("must not write a backup, got %v", backups)
	}
}

// writeChecked removes its temp file when the rename into place fails,
// rather than leaving <file>.hyperdrop-tmp behind. It replaces the package's
// renameFile seam to force that failure deterministically: a directory
// permission that blocks rename would block the cleanup Remove call too,
// since both modify the same directory's entries, so that is not a reliable
// way to isolate this from the outside.
func TestWriteCheckedRemovesTempFileOnRenameFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	original := []byte(`{"a":1}`)
	if err := os.WriteFile(path, original, 0o644); err != nil {
		t.Fatal(err)
	}
	_, snap, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}

	prevRename := renameFile
	renameFile = func(oldpath, newpath string) error {
		return errors.New("simulated rename failure")
	}
	defer func() { renameFile = prevRename }()

	_, err = writeChecked(snap, []byte(`{"a":2}`), time.Now())
	if err == nil {
		t.Fatal("expected an error from a failed rename")
	}
	tmpPath := path + ".hyperdrop-tmp"
	if _, statErr := os.Lstat(tmpPath); !os.IsNotExist(statErr) {
		t.Fatalf("temp file left behind after a failed rename: stat error = %v", statErr)
	}
}

// (g) writeChecked over an existing file writes exactly one backup holding
// the original bytes and keeps the file's mode.
func TestWriteCheckedBacksUpAndKeepsMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	original := []byte(`{"a":1}`)
	if err := os.WriteFile(path, original, 0o640); err != nil {
		t.Fatal(err)
	}
	_, snap, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC)
	backup, err := writeChecked(snap, []byte(`{"a":2}`), now)
	if err != nil {
		t.Fatal(err)
	}
	if backup == "" {
		t.Fatal("expected a non-empty backup path")
	}
	bak, err := os.ReadFile(backup)
	if err != nil {
		t.Fatal(err)
	}
	if string(bak) != string(original) {
		t.Fatalf("backup content = %s, want %s", bak, original)
	}
	backups, _ := filepath.Glob(path + ".hyperdrop-backup-*")
	if len(backups) != 1 {
		t.Fatalf("want exactly one backup, got %v", backups)
	}

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %v, want 0640", fi.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"a":2}` {
		t.Fatalf("file content = %s", data)
	}
}

// writeChecked over a file that did not exist writes no backup, creates
// parent directories and uses mode 0600.
func TestWriteCheckedNewFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "deep", "nested", "config.json")
	_, snap, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := writeChecked(snap, []byte(`{"a":1}`), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if backup != "" {
		t.Fatalf("want no backup for a new file, got %q", backup)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
	}
}

const tomlFixture = `# top comment
[other]
value = 1

[mcp_servers.hyperdrop]
command = "/old/path"
args = ["mcp"]

[below]
value = 2
`

// (h) the TOML table replace keeps a comment above and a table below, and
// removes only our table.
func TestSetTOMLTableKeepsCommentAndOtherTable(t *testing.T) {
	out := setTOMLTable(tomlFixture, []string{"mcp_servers", "hyperdrop"},
		[]string{`command = "/apps/hyperdrop"`, `args = ["mcp"]`})
	if !strings.Contains(out, "# top comment") {
		t.Fatalf("comment above lost: %s", out)
	}
	if !strings.Contains(out, "[below]") || !strings.Contains(out, "value = 2") {
		t.Fatalf("table below lost: %s", out)
	}
	if !strings.Contains(out, `"/apps/hyperdrop"`) {
		t.Fatalf("new command missing: %s", out)
	}
	if strings.Contains(out, "/old/path") {
		t.Fatalf("old command still present: %s", out)
	}

	stripped, removed := removeTOMLTable(out, []string{"mcp_servers", "hyperdrop"})
	if !removed {
		t.Fatal("expected removed to be true")
	}
	if strings.Contains(stripped, "mcp_servers.hyperdrop") {
		t.Fatalf("table not removed: %s", stripped)
	}
	if !strings.Contains(stripped, "# top comment") || !strings.Contains(stripped, "[below]") {
		t.Fatalf("neighboring content lost: %s", stripped)
	}

	_, removedAgain := removeTOMLTable(stripped, []string{"mcp_servers", "hyperdrop"})
	if removedAgain {
		t.Fatal("expected removed to be false when the table is already gone")
	}
}

type layoutEntry struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

// setJSONEntry lays our entry out like its siblings, in the file's indent
// unit, and removeJSONEntry gives back the original bytes.
func TestSetJSONEntryMatchesTheFileLayout(t *testing.T) {
	entry := layoutEntry{Command: "/apps/hyperdrop", Args: []string{"mcp"}}
	for _, tc := range []struct{ name, src, want string }{
		{"two spaces",
			"{\n  \"mcpServers\": {\n    \"other\": {\n      \"command\": \"/o\"\n    }\n  }\n}\n",
			"{\n  \"mcpServers\": {\n    \"other\": {\n      \"command\": \"/o\"\n    },\n    \"hyperdrop\": {\n      \"command\": \"/apps/hyperdrop\",\n      \"args\": [\n        \"mcp\"\n      ]\n    }\n  }\n}\n"},
		{"tabs",
			"{\n\t\"mcpServers\": {\n\t\t\"other\": {\"command\": \"/o\"}\n\t}\n}\n",
			"{\n\t\"mcpServers\": {\n\t\t\"other\": {\"command\": \"/o\"},\n\t\t\"hyperdrop\": {\n\t\t\t\"command\": \"/apps/hyperdrop\",\n\t\t\t\"args\": [\n\t\t\t\t\"mcp\"\n\t\t\t]\n\t\t}\n\t}\n}\n"},
		{"trailing commas",
			"{\n  \"servers\": {\n    \"other\": {\"command\": \"/o\"},\n  },\n}\n",
			"{\n  \"servers\": {\n    \"other\": {\"command\": \"/o\"},\n    \"hyperdrop\": {\n      \"command\": \"/apps/hyperdrop\",\n      \"args\": [\n        \"mcp\"\n      ]\n    },\n  },\n}\n"},
		{"new parent",
			"{\n    \"theme\": \"dark\"\n}\n",
			"{\n    \"theme\": \"dark\",\n    \"mcpServers\": {\n        \"hyperdrop\": {\n            \"command\": \"/apps/hyperdrop\",\n            \"args\": [\n                \"mcp\"\n            ]\n        }\n    }\n}\n"},
		{"empty parent",
			"{\n\t\"mcpServers\": {}\n}\n",
			"{\n\t\"mcpServers\": {\n\t\t\"hyperdrop\": {\n\t\t\t\"command\": \"/apps/hyperdrop\",\n\t\t\t\"args\": [\n\t\t\t\t\"mcp\"\n\t\t\t]\n\t\t}\n\t}\n}\n"},
		{"compact",
			`{"mcpServers":{"other":{"command":"/o"}}}`,
			`{"mcpServers":{"other":{"command":"/o"},"hyperdrop":{"command":"/apps/hyperdrop","args":["mcp"]}}}`},
		{"empty file",
			"",
			"{\n  \"mcpServers\": {\n    \"hyperdrop\": {\n      \"command\": \"/apps/hyperdrop\",\n      \"args\": [\n        \"mcp\"\n      ]\n    }\n  }\n}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys := []string{"mcpServers", "hyperdrop"}
			if strings.Contains(tc.src, "servers\"") && !strings.Contains(tc.src, "mcpServers") {
				keys[0] = "servers"
			}
			out, err := setJSONEntry([]byte(tc.src), keys, entry)
			if err != nil {
				t.Fatal(err)
			}
			if string(out) != tc.want {
				t.Fatalf("set:\n%s\nwant:\n%s", out, tc.want)
			}
			if tc.name == "new parent" || tc.name == "empty file" {
				return // our key goes, the parent we created stays
			}
			back, removed, err := removeJSONEntry(out, keys)
			if err != nil || !removed {
				t.Fatalf("remove: %v %v", removed, err)
			}
			if string(back) != tc.src {
				t.Fatalf("round trip:\n%q\nwant:\n%q", back, tc.src)
			}
		})
	}
}

// Replacing an entry keeps its key where it is and lays the value out at
// the key's indent.
func TestSetJSONEntryReplacesInPlace(t *testing.T) {
	src := "{\n  \"mcpServers\": {\n    \"hyperdrop\": {\"command\": \"/old\"}, // ours\n    \"other\": {\"command\": \"/o\"}\n  }\n}\n"
	want := "{\n  \"mcpServers\": {\n    \"hyperdrop\": {\n      \"command\": \"/new\",\n      \"args\": [\n        \"mcp\"\n      ]\n    }, // ours\n    \"other\": {\"command\": \"/o\"}\n  }\n}\n"
	out, err := setJSONEntry([]byte(src), []string{"mcpServers", "hyperdrop"}, layoutEntry{Command: "/new", Args: []string{"mcp"}})
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
}

func TestSetJSONEntryRefusesANonObjectFile(t *testing.T) {
	_, err := setJSONEntry([]byte(`[1]`), []string{"mcpServers", "hyperdrop"}, layoutEntry{})
	var ce *CodedError
	if !errors.As(err, &ce) || ce.Code != "config-unreadable" {
		t.Fatalf("err = %v", err)
	}
}

// Removing or replacing our table keeps the comment and blank lines
// directly above the next table's header; a comment inside our table goes
// with it.
func TestRemoveTOMLTableKeepsTheNextTablesLeadingComment(t *testing.T) {
	keys := []string{"mcp_servers", "hyperdrop"}
	src := "model = \"o4\"\n\n[mcp_servers.hyperdrop]\ncommand = \"/x\"\n# ours\nargs = [\"mcp\"]\n\n" +
		"# my other server, keep this note\n[mcp_servers.other]\ncommand = \"/bin/other\"\n"
	out, removed := removeTOMLTable(src, keys)
	want := "model = \"o4\"\n\n# my other server, keep this note\n[mcp_servers.other]\ncommand = \"/bin/other\"\n"
	if !removed || out != want {
		t.Fatalf("removed %v:\n%q\nwant:\n%q", removed, out, want)
	}
	set := setTOMLTable(src, keys, []string{`command = "/y"`, `args = ["mcp"]`})
	if want := want + "\n[mcp_servers.hyperdrop]\ncommand = \"/y\"\nargs = [\"mcp\"]\n"; set != want {
		t.Fatalf("set:\n%q\nwant:\n%q", set, want)
	}
	first := "[mcp_servers.hyperdrop]\ncommand = \"/x\"\n\n# note\n[other]\n"
	if out, _ := removeTOMLTable(first, keys); out != "# note\n[other]\n" {
		t.Fatalf("first table:\n%q", out)
	}
}

// Two writes in the same second keep two backups: the first keeps its
// timestamped name and the original bytes, the second takes a -2 suffix.
func TestWriteCheckedNeverOverwritesABackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC)
	var got []string
	for _, next := range []string{"second", "third"} {
		_, snap, err := readConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		backup, err := writeChecked(snap, []byte(next), now)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, backup)
	}
	base := path + ".hyperdrop-backup-20260928-120000"
	if got[0] != base || got[1] != base+"-2" {
		t.Fatalf("backups %v", got)
	}
	if readFile(t, got[0]) != "original" || readFile(t, got[1]) != "second" {
		t.Fatalf("contents %q %q", readFile(t, got[0]), readFile(t, got[1]))
	}
}
