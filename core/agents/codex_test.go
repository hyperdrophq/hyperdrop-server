package agents

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

func codexPath(e Env) string { return filepath.Join(e.Home, ".codex", "config.toml") }

func TestCodexConnectEntryPerServer(t *testing.T) {
	for _, tc := range []struct {
		s     Server
		entry string
	}{
		{desktopServer, "[mcp_servers.hyperdrop]\n" +
			"command = \"/Applications/HyperDrop.app/Contents/Resources/hyperdrop\"\n" +
			"args = [\"mcp\"]\n" +
			"tool_timeout_sec = 86400\n" +
			"default_tools_approval_mode = \"writes\"\n"},
		{setupServer, "[mcp_servers.hyperdrop-server-management]\n" +
			"command = \"/Applications/HyperDrop Server Management.app/Contents/MacOS/hyperdrop-server-management\"\n" +
			"args = [\"mcp\"]\n"},
	} {
		e, rec := testEnv(t)
		mkdir(t, filepath.Join(e.Home, ".codex"))
		c, err := Plan(e, tc.s, "codex", "connect")
		if err != nil {
			t.Fatal(err)
		}
		if c.How != HowConfig || c.Entry != tc.entry || c.File != codexPath(e) || c.Display != codexPath(e) ||
			c.Backup || c.Restart != "Start a new Codex session" {
			t.Fatalf("change %+v", c)
		}
		if err := Apply(context.Background(), e, tc.s, c); err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, codexPath(e)); got != tc.entry {
			t.Fatalf("file:\n%s\nwant:\n%s", got, tc.entry)
		}
		if len(rec.runs) != 0 {
			t.Fatalf("ran %v", rec.runs)
		}
	}
}

func TestCodexHomeOverride(t *testing.T) {
	e, _ := testEnv(t)
	e.CodexHome = filepath.Join(t.TempDir(), "codex-home")
	mkdir(t, e.CodexHome)
	c, err := Plan(e, desktopServer, "codex", "connect")
	if err != nil {
		t.Fatal(err)
	}
	if c.File != filepath.Join(e.CodexHome, "config.toml") {
		t.Fatalf("file %s", c.File)
	}
}

func TestCodexReconnectReplacesOurTableOnly(t *testing.T) {
	e, _ := testEnv(t)
	existing := "model = \"o4\"\n\n[mcp_servers.hyperdrop]\ncommand = \"/old/hyperdrop\"\nargs = [\"mcp\"]\n\n[mcp_servers.other]\ncommand = \"/bin/other\"\n"
	writeFile(t, codexPath(e), existing)
	c, err := Plan(e, desktopServer, "codex", "connect")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Backup || c.Sum == "" {
		t.Fatalf("change %+v", c)
	}
	if err := Apply(context.Background(), e, desktopServer, c); err != nil {
		t.Fatal(err)
	}
	got := readFile(t, codexPath(e))
	if strings.Contains(got, "/old/hyperdrop") || strings.Count(got, "[mcp_servers.hyperdrop]") != 1 ||
		!strings.HasPrefix(got, "model = \"o4\"\n") || !strings.Contains(got, "[mcp_servers.other]\ncommand = \"/bin/other\"\n") ||
		!strings.Contains(got, "tool_timeout_sec = 86400") {
		t.Fatalf("file:\n%s", got)
	}
	if b := backups(t, codexPath(e)); len(b) != 1 || readFile(t, b[0]) != existing {
		t.Fatalf("backups %v", b)
	}
}

func TestCodexDisconnectStripsOnlyOurTable(t *testing.T) {
	e, _ := testEnv(t)
	writeFile(t, codexPath(e), "model = \"o4\"\n\n[mcp_servers.hyperdrop-server-management]\ncommand = \"/x\"\nargs = [\"mcp\"]\n\n[mcp_servers.other]\ncommand = \"/bin/other\"\n")
	c, err := Plan(e, setupServer, "codex", "disconnect")
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), e, setupServer, c); err != nil {
		t.Fatal(err)
	}
	got := readFile(t, codexPath(e))
	if strings.Contains(got, "hyperdrop") || !strings.Contains(got, "model = \"o4\"") ||
		!strings.Contains(got, "[mcp_servers.other]\ncommand = \"/bin/other\"") {
		t.Fatalf("file:\n%s", got)
	}
}

func TestCodexWindowsPathIsEscaped(t *testing.T) {
	e, _ := testEnv(t)
	mkdir(t, filepath.Join(e.Home, ".codex"))
	s := setupServer
	s.Bin = `C:\Users\me\AppData\Local\HyperDrop "Setup"\hyperdrop-server-management.exe`
	c, err := Plan(e, s, "codex", "connect")
	if err != nil {
		t.Fatal(err)
	}
	want := `command = "C:\\Users\\me\\AppData\\Local\\HyperDrop \"Setup\"\\hyperdrop-server-management.exe"`
	if !strings.Contains(c.Entry, want+"\n") {
		t.Fatalf("entry:\n%s", c.Entry)
	}
}

func TestCodexDetection(t *testing.T) {
	e, _ := testEnv(t)
	if _, ok := (codex{}).detect(e); ok {
		t.Fatal("nothing present")
	}
	writeFile(t, filepath.Join(e.Home, ".local", "bin", "codex"), "")
	if _, ok := (codex{}).detect(e); !ok {
		t.Fatal("~/.local/bin/codex should mark Codex installed")
	}
	e2, _ := testEnv(t)
	writeFile(t, filepath.Join(e2.sysRoot, "opt", "homebrew", "bin", "codex"), "")
	if _, ok := (codex{}).detect(e2); !ok {
		t.Fatal("/opt/homebrew/bin/codex should mark Codex installed")
	}
}

// decodeTOML decodes a config the way Codex does, failing the test when
// it does not parse.
func mustDecodeTOML(t *testing.T, content string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := toml.Unmarshal([]byte(content), &doc); err != nil {
		t.Fatalf("not valid TOML: %v\n%s", err, content)
	}
	return doc
}

// codexServer is our entry in a decoded Codex config, or nil.
func codexServer(doc map[string]any, name string) map[string]any {
	servers, _ := doc["mcp_servers"].(map[string]any)
	entry, _ := servers[name].(map[string]any)
	return entry
}

// A header with a trailing comment is our table: the row finds it and a
// connect replaces it in place rather than appending a second one.
func TestCodexHeaderWithATrailingComment(t *testing.T) {
	e, _ := testEnv(t)
	existing := "[mcp_servers.hyperdrop] # mine\ncommand = \"/old/hyperdrop\"\nargs = [\"mcp\"]\n\n[mcp_servers.other]\ncommand = \"/bin/other\"\n"
	writeFile(t, codexPath(e), existing)
	if st := rows(e, desktopServer)["codex"]; st.State != "needs-repair" || !strings.Contains(st.Detail, "/old/hyperdrop") {
		t.Fatalf("row %+v", st)
	}
	c, err := Plan(e, desktopServer, "codex", "connect")
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), e, desktopServer, c); err != nil {
		t.Fatal(err)
	}
	got := readFile(t, codexPath(e))
	doc := mustDecodeTOML(t, got)
	if codexServer(doc, "hyperdrop")["command"] != desktopServer.Bin || codexServer(doc, "other")["command"] != "/bin/other" ||
		strings.Contains(got, "/old/hyperdrop") {
		t.Fatalf("file:\n%s", got)
	}
}

// An entry written in a form the line edit cannot replace (a quoted header
// or an inline table) is found for the row, and connect and disconnect
// refuse it rather than write a second definition.
func TestCodexEntryInAnotherFormIsFoundAndRefused(t *testing.T) {
	for _, existing := range []string{
		"[mcp_servers.\"hyperdrop\"]\ncommand = \"/old/hyperdrop\"\nargs = [\"mcp\"]\n",
		"[mcp_servers]\nhyperdrop = { command = \"/old/hyperdrop\", args = [\"mcp\"] }\n",
	} {
		e, _ := testEnv(t)
		writeFile(t, codexPath(e), existing)
		if st := rows(e, desktopServer)["codex"]; st.State != "needs-repair" || !strings.Contains(st.Detail, "/old/hyperdrop") {
			t.Fatalf("row %+v for\n%s", st, existing)
		}
		want := "edit " + codexPath(e) + " by hand: the hyperdrop entry is not a plain [mcp_servers.hyperdrop] table"
		for _, op := range []string{"connect", "disconnect"} {
			_, err := Plan(e, desktopServer, "codex", op)
			var ce *CodedError
			if !errors.As(err, &ce) || ce.Code != "config-unreadable" || ce.Message != want {
				t.Fatalf("%s: err = %v for\n%s", op, err, existing)
			}
		}
		if got := readFile(t, codexPath(e)); got != existing || len(backups(t, codexPath(e))) != 0 {
			t.Fatalf("file touched:\n%s", got)
		}
	}
}

// A config that does not parse is refused, naming the file, and the row
// says so.
func TestCodexRefusesAnUnparsableConfig(t *testing.T) {
	e, _ := testEnv(t)
	broken := "model = \n[mcp_servers.other\n"
	writeFile(t, codexPath(e), broken)
	for _, op := range []string{"connect", "disconnect"} {
		_, err := Plan(e, desktopServer, "codex", op)
		if codeOf(err) != "config-unreadable" || !strings.Contains(err.Error(), codexPath(e)) {
			t.Fatalf("%s: err = %v", op, err)
		}
	}
	if st := rows(e, desktopServer)["codex"]; !strings.Contains(st.Detail, codexPath(e)) {
		t.Fatalf("row %+v", st)
	}
	if got := readFile(t, codexPath(e)); got != broken {
		t.Fatalf("file touched:\n%s", got)
	}
}

// Disconnect removes our table's subtables too, which would otherwise
// still define the server, now with no command.
func TestCodexDisconnectRemovesOurSubtables(t *testing.T) {
	e, _ := testEnv(t)
	writeFile(t, codexPath(e), "[mcp_servers.hyperdrop]\ncommand = \"/x\"\nargs = [\"mcp\"]\n\n"+
		"[mcp_servers.hyperdrop.env]\nTOKEN = \"t\"\n\n[mcp_servers.hyperdrop.tools.upload]\napproval = \"auto\"\n\n"+
		"[mcp_servers.other]\ncommand = \"/bin/other\"\n")
	c, err := Plan(e, desktopServer, "codex", "disconnect")
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), e, desktopServer, c); err != nil {
		t.Fatal(err)
	}
	got := readFile(t, codexPath(e))
	doc := mustDecodeTOML(t, got)
	if codexServer(doc, "hyperdrop") != nil || strings.Contains(got, "hyperdrop") || codexServer(doc, "other")["command"] != "/bin/other" {
		t.Fatalf("file:\n%s", got)
	}
}

// The edited file is decoded before it is written: a result that does not
// parse, or that does not hold exactly our entry after a connect and no
// entry after a disconnect, is refused and nothing is written.
func TestCodexRefusesAnEditThatDoesNotCheckOut(t *testing.T) {
	for _, tc := range []struct {
		name, existing string
		ops            []string
	}{
		// The header line inside a multi-line string is not a table; the line
		// edit would cut the string open.
		{"header inside a string", "note = \"\"\"\n[mcp_servers.hyperdrop]\n\"\"\"\n", []string{"connect"}},
		// mcp_servers is not a table, so a table under it does not parse.
		{"mcp_servers is a value", "mcp_servers = 5\n", []string{"connect"}},
		// A quoted subtable is left by the line edit and still defines the entry.
		{"quoted subtable", "[mcp_servers.hyperdrop]\ncommand = \"/x\"\nargs = [\"mcp\"]\n\n[mcp_servers.hyperdrop.\"env\"]\nTOKEN = \"t\"\n",
			[]string{"connect", "disconnect"}},
	} {
		e, _ := testEnv(t)
		mkdir(t, filepath.Join(e.Home, ".codex"))
		writeFile(t, codexPath(e), tc.existing)
		for _, op := range tc.ops {
			_, err := Plan(e, desktopServer, "codex", op)
			if codeOf(err) != "config-unreadable" || !strings.Contains(err.Error(), codexPath(e)) {
				t.Fatalf("%s %s: err = %v", tc.name, op, err)
			}
		}
		if got := readFile(t, codexPath(e)); got != tc.existing || len(backups(t, codexPath(e))) != 0 {
			t.Fatalf("%s: file touched:\n%s", tc.name, got)
		}
	}
}

// A config file that is a symlink (a dotfiles repo) stays one: connect and
// disconnect edit the file it points at, with the backups beside that
// file. A link to a missing file is refused rather than replaced.
func TestCodexEditsThroughASymlink(t *testing.T) {
	e, _ := testEnv(t)
	target := filepath.Join(t.TempDir(), "dotfiles", "codex.toml")
	writeFile(t, target, "model = \"o4\"\n")
	mkdir(t, filepath.Join(e.Home, ".codex"))
	if err := os.Symlink(target, codexPath(e)); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"connect", "disconnect"} {
		c, err := Plan(e, desktopServer, "codex", op)
		if err != nil {
			t.Fatal(err)
		}
		if err := Apply(context.Background(), e, desktopServer, c); err != nil {
			t.Fatal(err)
		}
		if dest, err := os.Readlink(codexPath(e)); err != nil || dest != target {
			t.Fatalf("%s: link %q %v", op, dest, err)
		}
		if has := strings.Contains(readFile(t, target), "[mcp_servers.hyperdrop]"); has != (op == "connect") {
			t.Fatalf("%s: target:\n%s", op, readFile(t, target))
		}
	}
	if b := backups(t, target); len(b) != 2 || readFile(t, b[0]) != "model = \"o4\"\n" {
		t.Fatalf("backups beside the target %v", b)
	}
	if b := backups(t, codexPath(e)); len(b) != 0 {
		t.Fatalf("backups beside the link %v", b)
	}

	os.Remove(target)
	if _, err := Plan(e, desktopServer, "codex", "connect"); codeOf(err) != "config-unreadable" {
		t.Fatalf("dangling link: err = %v", err)
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("dangling link target written: %v", err)
	}
}
