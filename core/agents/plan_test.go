package agents

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// installAll makes every agent detectable: its CLI on PATH and its config
// directory present.
func installAll(t *testing.T, e *Env) {
	t.Helper()
	onPath(e, "claude", "code", "gemini", "codex", "pi")
	mkdir(t, filepath.Join(e.Home, "Library", "Application Support", "Claude"))
	mkdir(t, filepath.Join(e.Home, ".cursor"))
}

func TestPlanUnknownAgent(t *testing.T) {
	e, _ := testEnv(t)
	_, err := Plan(e, desktopServer, "emacs", "connect")
	if codeOf(err) != "unknown-agent" {
		t.Fatalf("err = %v", err)
	}
	if err := Apply(context.Background(), e, desktopServer, Change{Agent: "emacs", Op: "connect"}); codeOf(err) != "unknown-agent" {
		t.Fatalf("apply err = %v", err)
	}
}

func TestPlanUnknownOp(t *testing.T) {
	e, _ := testEnv(t)
	if _, err := Plan(e, desktopServer, "cursor", "frobnicate"); codeOf(err) != "unknown-operation" {
		t.Fatalf("an unknown op must be refused with unknown-operation, got %v", err)
	}
}

func TestConnectRefusedWhileTranslocated(t *testing.T) {
	e, rec := testEnv(t)
	installAll(t, &e)
	s := desktopServer
	s.Bin = "/private/var/folders/x/T/AppTranslocation/ABC/d/HyperDrop.app/Contents/Resources/hyperdrop"
	for _, id := range []string{"claude-code", "claude-desktop", "cursor", "vscode", "codex", "gemini"} {
		if _, err := Plan(e, s, id, "connect"); codeOf(err) != "translocated" {
			t.Fatalf("%s plan: %v", id, err)
		}
		if err := Apply(context.Background(), e, s, Change{Agent: id, Op: "connect"}); codeOf(err) != "translocated" {
			t.Fatalf("%s apply: %v", id, err)
		}
	}
	if len(rec.runs) != 0 || len(rec.opened) != 0 {
		t.Fatalf("nothing may run while translocated: %v %v", rec.runs, rec.opened)
	}
	for _, p := range []string{
		filepath.Join(e.Home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		filepath.Join(e.Home, ".cursor", "mcp.json"),
		filepath.Join(e.Home, ".codex", "config.toml"),
	} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s written while translocated", p)
		}
	}
}

func TestDisconnectAllowedWhileTranslocated(t *testing.T) {
	e, _ := testEnv(t)
	path := filepath.Join(e.Home, ".cursor", "mcp.json")
	writeFile(t, path, `{"mcpServers":{"hyperdrop":{"command":"/x","args":["mcp"]}}}`)
	s := desktopServer
	s.Bin = "/private/var/folders/x/T/AppTranslocation/ABC/d/HyperDrop.app/Contents/Resources/hyperdrop"
	c, err := Plan(e, s, "cursor", "disconnect")
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), e, s, c); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(readFile(t, path), "hyperdrop") {
		t.Fatal("entry not removed")
	}
}

func TestConnectNotInstalled(t *testing.T) {
	e, rec := testEnv(t) // LookPath finds nothing, no candidate exists, no config dir
	for _, id := range []string{"claude-code", "claude-desktop", "cursor", "vscode", "codex", "gemini"} {
		if _, err := Plan(e, desktopServer, id, "connect"); codeOf(err) != "not-installed" {
			t.Fatalf("%s: %v", id, err)
		}
	}
	if len(rec.runs) != 0 {
		t.Fatalf("ran %v", rec.runs)
	}
}

func TestPiIsManualOnly(t *testing.T) {
	e, _ := testEnv(t)
	onPath(&e, "pi")
	for _, op := range []string{"connect", "disconnect"} {
		if _, err := Plan(e, desktopServer, "pi", op); codeOf(err) != "manual-only" {
			t.Fatalf("pi %s: %v", op, err)
		}
	}
}

func TestDisconnectWithoutEntryIsANoOp(t *testing.T) {
	e, rec := testEnv(t)
	installAll(t, &e)
	cursorPath := filepath.Join(e.Home, ".cursor", "mcp.json")
	writeFile(t, cursorPath, `{"mcpServers":{"other":{"command":"/bin/other"}}}`)
	for _, id := range []string{"claude-code", "claude-desktop", "cursor", "vscode", "codex", "gemini"} {
		c, err := Plan(e, desktopServer, id, "disconnect")
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if c.Display != "Nothing to remove" || c.Backup || len(c.Command) != 0 {
			t.Fatalf("%s: %+v", id, c)
		}
		if err := Apply(context.Background(), e, desktopServer, c); err != nil {
			t.Fatalf("%s apply: %v", id, err)
		}
	}
	if len(rec.runs) != 0 || len(rec.opened) != 0 {
		t.Fatalf("a no-op ran something: %v %v", rec.runs, rec.opened)
	}
	if b := backups(t, cursorPath); len(b) != 0 {
		t.Fatalf("a no-op wrote a backup: %v", b)
	}
	if _, err := os.Stat(filepath.Join(e.Home, ".codex", "config.toml")); !os.IsNotExist(err) {
		t.Fatal("a no-op created a file")
	}
}

func TestApplyRefusesAConfigChangedSincePlan(t *testing.T) {
	e, _ := testEnv(t)
	dir := filepath.Join(e.Home, "Library", "Application Support", "Claude")
	path := filepath.Join(dir, "claude_desktop_config.json")
	writeFile(t, path, `{"theme":"dark"}`)
	c, err := Plan(e, desktopServer, "claude-desktop", "connect")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, `{"theme":"light"}`)
	if err := Apply(context.Background(), e, desktopServer, c); codeOf(err) != "config-changed" {
		t.Fatalf("err = %v", err)
	}
	if got := readFile(t, path); got != `{"theme":"light"}` {
		t.Fatalf("file written: %s", got)
	}
	if b := backups(t, path); len(b) != 0 {
		t.Fatalf("backup written: %v", b)
	}
}

func TestApplyRefusesAConfigCreatedSincePlan(t *testing.T) {
	e, _ := testEnv(t)
	mkdir(t, filepath.Join(e.Home, ".codex"))
	path := filepath.Join(e.Home, ".codex", "config.toml")
	c, err := Plan(e, desktopServer, "codex", "connect")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, "model = \"o4\"\n")
	if err := Apply(context.Background(), e, desktopServer, c); codeOf(err) != "config-changed" {
		t.Fatalf("err = %v", err)
	}
}

func TestPlanNamesAnUnreadableConfig(t *testing.T) {
	e, _ := testEnv(t)
	path := filepath.Join(e.Home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
	writeFile(t, path, `{"mcpServers": [`)
	_, err := Plan(e, desktopServer, "claude-desktop", "connect")
	if codeOf(err) != "config-unreadable" || !strings.Contains(err.Error(), path) {
		t.Fatalf("err = %v", err)
	}
}

func TestApplyCommandFailedCarriesTheLastLine(t *testing.T) {
	e, rec := testEnv(t)
	onPath(&e, "claude")
	rec.out = []byte("Adding server\nError: something went wrong\n\n")
	rec.err = errors.New("exit status 1")
	c, err := Plan(e, desktopServer, "claude-code", "connect")
	if err != nil {
		t.Fatal(err)
	}
	err = Apply(context.Background(), e, desktopServer, c)
	if codeOf(err) != "command-failed" || !strings.Contains(err.Error(), "Error: something went wrong") ||
		strings.Contains(err.Error(), "Adding server") {
		t.Fatalf("err = %v", err)
	}
}

func TestApplyRunsWithADeadline(t *testing.T) {
	e, _ := testEnv(t)
	onPath(&e, "gemini")
	var left time.Duration
	e.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		d, ok := ctx.Deadline()
		if !ok {
			t.Fatal("no deadline")
		}
		left = time.Until(d)
		return nil, nil
	}
	c, err := Plan(e, desktopServer, "gemini", "connect")
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), e, desktopServer, c); err != nil {
		t.Fatal(err)
	}
	if left <= 50*time.Second || left > 60*time.Second {
		t.Fatalf("deadline %v away, want 60 s", left)
	}
}

func TestChangeJSONNames(t *testing.T) {
	e, _ := testEnv(t)
	onPath(&e, "claude")
	c, err := Plan(e, desktopServer, "claude-code", "connect")
	if err != nil {
		t.Fatal(err)
	}
	data := mustJSON(t, c)
	for _, k := range []string{`"agent":`, `"op":`, `"how":"cli"`, `"command":`, `"display":`, `"file":`, `"restart":`} {
		if !strings.Contains(data, k) {
			t.Fatalf("%s missing from %s", k, data)
		}
	}
	for _, k := range []string{`"sum"`, `"backup"`, `"entry"`, `"asksToConfirm"`} {
		if strings.Contains(data, k) {
			t.Fatalf("%s should be omitted when empty: %s", k, data)
		}
	}
	st := List(context.Background(), e, desktopServer)[0]
	sdata := mustJSON(t, st)
	for _, k := range []string{`"id":"claude-code"`, `"name":`, `"how":"cli"`, `"installed":true`, `"state":"not-connected"`} {
		if !strings.Contains(sdata, k) {
			t.Fatalf("%s missing from %s", k, sdata)
		}
	}
	if strings.Contains(sdata, `"usedAt"`) {
		t.Fatalf("usedAt should be omitted when unset: %s", sdata)
	}
}

// Apply refuses a change that no longer matches what the person was shown,
// and runs, writes and opens nothing then.
func TestApplyRefusesAChangeThePersonWasNotShown(t *testing.T) {
	t.Run("vscode repair, entry removed meanwhile", func(t *testing.T) {
		e, rec := testEnv(t)
		onPath(&e, "code")
		path := filepath.Join(e.Home, "Library", "Application Support", "Code", "User", "mcp.json")
		writeFile(t, path, `{"servers":{"hyperdrop":{"command":"/old"}}}`)
		c, err := Plan(e, desktopServer, "vscode", "connect")
		if err != nil || c.How != HowConfig {
			t.Fatalf("%v %+v", err, c)
		}
		writeFile(t, path, `{"servers":{}}`)
		if err := Apply(context.Background(), e, desktopServer, c); codeOf(err) != "config-changed" {
			t.Fatalf("err = %v", err)
		}
		if len(rec.runs) != 0 || readFile(t, path) != `{"servers":{}}` {
			t.Fatalf("ran %v, file %s", rec.runs, readFile(t, path))
		}
	})
	t.Run("cursor repair, entry removed meanwhile", func(t *testing.T) {
		e, rec := testEnv(t)
		path := filepath.Join(e.Home, ".cursor", "mcp.json")
		writeFile(t, path, `{"mcpServers":{"hyperdrop":{"command":"/old"}}}`)
		c, err := Plan(e, desktopServer, "cursor", "connect")
		if err != nil || c.How != HowConfig {
			t.Fatalf("%v %+v", err, c)
		}
		writeFile(t, path, `{"mcpServers":{}}`)
		if err := Apply(context.Background(), e, desktopServer, c); codeOf(err) != "config-changed" {
			t.Fatalf("err = %v", err)
		}
		if len(rec.opened) != 0 || readFile(t, path) != `{"mcpServers":{}}` {
			t.Fatalf("opened %v, file %s", rec.opened, readFile(t, path))
		}
	})
	t.Run("nothing to remove, then connected meanwhile", func(t *testing.T) {
		e, rec := testEnv(t)
		onPath(&e, "claude")
		c, err := Plan(e, desktopServer, "claude-code", "disconnect")
		if err != nil || c.Display != "Nothing to remove" {
			t.Fatalf("%v %+v", err, c)
		}
		writeFile(t, filepath.Join(e.Home, ".claude.json"), `{"mcpServers":{"hyperdrop":{"command":"/x"}}}`)
		if err := Apply(context.Background(), e, desktopServer, c); codeOf(err) != "config-changed" {
			t.Fatalf("err = %v", err)
		}
		if len(rec.runs) != 0 {
			t.Fatalf("ran %v", rec.runs)
		}
	})
	t.Run("claude code add shown, entry appeared meanwhile", func(t *testing.T) {
		e, rec := testEnv(t)
		onPath(&e, "claude")
		c, err := Plan(e, desktopServer, "claude-code", "connect")
		if err != nil || strings.Contains(c.Display, "remove") {
			t.Fatalf("%v %+v", err, c)
		}
		writeFile(t, filepath.Join(e.Home, ".claude.json"), `{"mcpServers":{"hyperdrop":{"command":"/x"}}}`)
		if err := Apply(context.Background(), e, desktopServer, c); codeOf(err) != "config-changed" {
			t.Fatalf("err = %v", err)
		}
		if len(rec.runs) != 0 {
			t.Fatalf("ran %v", rec.runs)
		}
	})
	t.Run("claude desktop MSIX dir appeared meanwhile", func(t *testing.T) {
		e, _ := testEnv(t)
		e.GOOS = "windows"
		e.AppData = filepath.Join(e.Home, "AppData", "Roaming")
		e.LocalAppData = filepath.Join(e.Home, "AppData", "Local")
		mkdir(t, filepath.Join(e.AppData, "Claude"))
		c, err := Plan(e, desktopServer, "claude-desktop", "connect")
		if err != nil {
			t.Fatal(err)
		}
		mkdir(t, filepath.Join(e.LocalAppData, "Packages", "Claude_x", "LocalCache", "Roaming", "Claude"))
		if err := Apply(context.Background(), e, desktopServer, c); codeOf(err) != "config-changed" {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestApplyAcceptsTheChangeAsShown(t *testing.T) {
	e, rec := testEnv(t)
	onPath(&e, "claude")
	writeFile(t, filepath.Join(e.Home, ".claude.json"), `{"mcpServers":{"hyperdrop":{"command":"/old"}}}`)
	c, err := Plan(e, desktopServer, "claude-code", "connect")
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), e, desktopServer, c); err != nil {
		t.Fatal(err)
	}
	if len(rec.runs) != 2 {
		t.Fatalf("ran %v", rec.runs)
	}
}
