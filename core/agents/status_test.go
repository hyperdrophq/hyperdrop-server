package agents

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// checkEnv is a testEnv whose self-check is the real one, counted, with a
// use record in the temp home, and the server the test binary serving one
// tool.
func checkEnv(t *testing.T) (Env, *recorder, Server, *int) {
	t.Helper()
	e, rec := testEnv(t)
	e.UsePath = filepath.Join(e.Home, ".config", "hyperdrop", "mcp-clients.json")
	var mu sync.Mutex
	n := new(int)
	e.CheckServer = func(ctx context.Context, command string, args []string) error {
		mu.Lock()
		*n++
		mu.Unlock()
		return checkServer(ctx, command, args)
	}
	s := Server{Name: "hyperdrop", Bin: testBin(t), Args: []string{"serve"}}
	return e, rec, s, n
}

func rows(e Env, s Server) map[string]Status {
	out := map[string]Status{}
	for _, st := range List(context.Background(), e, s) {
		out[st.ID] = st
	}
	return out
}

func jsonEntry(command string, args ...string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = `"` + a + `"`
	}
	return `{"mcpServers":{"hyperdrop":{"command":"` + command + `","args":[` + strings.Join(quoted, ",") + `]}}}`
}

func desktopConfig(e Env) string {
	return filepath.Join(e.Home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
}

func TestListNotConnectedWithoutAnEntry(t *testing.T) {
	e, _, s, n := checkEnv(t)
	for id, st := range rows(e, s) {
		want := "not-connected"
		if id == "pi" {
			want = "manual"
		}
		if st.State != want || st.Restart != "" || st.UsedAt != nil {
			t.Fatalf("%s: %+v", id, st)
		}
	}
	if *n != 0 {
		t.Fatalf("no entry, no self-check; ran %d", *n)
	}
}

func TestListNeedsRepairWhenTheCommandIsMissing(t *testing.T) {
	e, _, s, n := checkEnv(t)
	writeFile(t, desktopConfig(e), jsonEntry("/old/path/hyperdrop", "serve"))
	st := rows(e, s)["claude-desktop"]
	if st.State != "needs-repair" || !strings.Contains(st.Detail, "/old/path/hyperdrop") {
		t.Fatalf("row %+v", st)
	}
	if st.Restart != "" {
		t.Fatalf("a row needing repair asks for the repair, not a restart: %+v", st)
	}
	if *n != 0 {
		t.Fatal("an entry needing repair is not self-checked")
	}
	c, err := Plan(e, s, "claude-desktop", "connect")
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), e, s, c); err != nil {
		t.Fatal(err)
	}
	if st := rows(e, s)["claude-desktop"]; st.State != "verified" {
		t.Fatalf("after repair: %+v", st)
	}
}

func TestListNeedsRepairWhenTheCommandIsAnotherFile(t *testing.T) {
	e, _, s, _ := checkEnv(t)
	other := filepath.Join(t.TempDir(), "HyperDrop.app", "hyperdrop")
	writeFile(t, other, "#!/bin/sh\n")
	writeFile(t, filepath.Join(e.Home, ".cursor", "mcp.json"), jsonEntry(other, "serve"))
	st := rows(e, s)["cursor"]
	if st.State != "needs-repair" || st.Detail != "points at "+other {
		t.Fatalf("row %+v", st)
	}
}

func TestListVerifiedWhenTheSelfCheckPasses(t *testing.T) {
	e, _, s, n := checkEnv(t)
	writeFile(t, desktopConfig(e), jsonEntry(s.Bin, "serve"))
	writeFile(t, filepath.Join(e.Home, ".cursor", "mcp.json"), jsonEntry(s.Bin, "serve"))
	writeFile(t, filepath.Join(e.Home, ".pi", "agent", "mcp.json"), jsonEntry(s.Bin, "serve"))
	r := rows(e, s)
	for _, id := range []string{"claude-desktop", "cursor", "pi"} {
		if r[id].State != "verified" || r[id].Detail != "" {
			t.Fatalf("%s: %+v", id, r[id])
		}
	}
	if *n != 1 {
		t.Fatalf("one command, one self-check per List; ran %d", *n)
	}
}

func TestListFollowsSymlinksToTheSameBinary(t *testing.T) {
	e, _, s, _ := checkEnv(t)
	link := filepath.Join(t.TempDir(), "hyperdrop")
	if err := os.Symlink(s.Bin, link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	writeFile(t, desktopConfig(e), jsonEntry(link, "serve"))
	if st := rows(e, s)["claude-desktop"]; st.State != "verified" {
		t.Fatalf("a symlink to the running binary is ours: %+v", st)
	}
	s2 := s
	s2.Bin = link
	writeFile(t, desktopConfig(e), jsonEntry(testBin(t), "serve"))
	if st := rows(e, s2)["claude-desktop"]; st.State != "verified" {
		t.Fatalf("the running binary through a symlink is ours: %+v", st)
	}
}

func TestListWrittenWhenTheCommandDoesNotAnswer(t *testing.T) {
	e, _, s, n := checkEnv(t)
	writeFile(t, desktopConfig(e), jsonEntry(s.Bin, "exit"))
	writeFile(t, filepath.Join(e.Home, ".cursor", "mcp.json"), jsonEntry(s.Bin, "notools"))
	writeFile(t, filepath.Join(e.Home, ".pi", "agent", "mcp.json"), jsonEntry(s.Bin, "serve"))
	r := rows(e, s)
	if st := r["claude-desktop"]; st.State != "written" || st.Detail != "the command did not answer" {
		t.Fatalf("exits at once: %+v", st)
	}
	if st := r["cursor"]; st.State != "written" || st.Detail != "the command answered no tools" {
		t.Fatalf("no tools: %+v", st)
	}
	if st := r["pi"]; st.State != "verified" {
		t.Fatalf("pi: %+v", st)
	}
	if *n != 3 {
		t.Fatalf("three distinct command lines, three self-checks; ran %d", *n)
	}
}

func TestSelfCheckTimesOut(t *testing.T) {
	old := checkTimeout
	checkTimeout = 300 * time.Millisecond
	t.Cleanup(func() { checkTimeout = old })
	start := time.Now()
	err := checkServer(context.Background(), testBin(t), []string{"hang"})
	if err == nil || err.Error() != "the command did not answer" {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("the check took %v", time.Since(start))
	}
}

func TestListWithoutASelfCheckReadsWritten(t *testing.T) {
	e, _, s, _ := checkEnv(t)
	e.CheckServer = nil
	writeFile(t, desktopConfig(e), jsonEntry(s.Bin, "serve"))
	if st := rows(e, s)["claude-desktop"]; st.State != "written" || st.Detail == "" {
		t.Fatalf("row %+v", st)
	}
}

func TestListCLIAgentsAlsoAskTheirCLI(t *testing.T) {
	e, rec, s, _ := checkEnv(t)
	onPath(&e, "claude", "codex", "gemini")
	writeFile(t, filepath.Join(e.Home, ".claude.json"), jsonEntry(s.Bin, "serve"))
	writeFile(t, filepath.Join(e.Home, ".gemini", "settings.json"), jsonEntry(s.Bin, "serve"))
	writeFile(t, filepath.Join(e.Home, ".codex", "config.toml"),
		"model = \"o3\"\n\n[mcp_servers.hyperdrop]\ncommand = "+tomlQuote(s.Bin)+"\nargs = [\"serve\"]\ntool_timeout_sec = 86400\n")
	r := rows(e, s)
	for _, id := range []string{"claude-code", "codex", "gemini"} {
		if r[id].State != "verified" {
			t.Fatalf("%s: %+v", id, r[id])
		}
	}
	want := [][]string{
		{"/opt/bin/claude", "mcp", "get", "hyperdrop"},
		{"/opt/bin/codex", "mcp", "get", "hyperdrop"},
		{"/opt/bin/gemini", "mcp", "get", "hyperdrop"},
	}
	got := rec.allRuns()
	slices.SortFunc(got, func(a, b []string) int { return strings.Compare(a[0], b[0]) })
	if len(got) != len(want) {
		t.Fatalf("runs %v", got)
	}
	for i := range want {
		if !slices.Equal(got[i], want[i]) {
			t.Fatalf("runs %v, want %v", got, want)
		}
	}
}

func TestListCLICheckFailureReadsWritten(t *testing.T) {
	e, rec, s, _ := checkEnv(t)
	onPath(&e, "claude")
	rec.out = []byte("Checking...\nNo MCP server found with name: hyperdrop\n")
	rec.err = errors.New("exit status 1")
	writeFile(t, filepath.Join(e.Home, ".claude.json"), jsonEntry(s.Bin, "serve"))
	st := rows(e, s)["claude-code"]
	if st.State != "written" || st.Detail != "claude mcp get failed: No MCP server found with name: hyperdrop" {
		t.Fatalf("row %+v", st)
	}
}

func TestListCLIAgentWithoutItsCLIReadsWritten(t *testing.T) {
	e, rec, s, _ := checkEnv(t)
	writeFile(t, filepath.Join(e.Home, ".claude.json"), jsonEntry(s.Bin, "serve"))
	writeFile(t, filepath.Join(e.Home, ".codex", "config.toml"),
		"[mcp_servers.hyperdrop]\ncommand = "+tomlQuote(s.Bin)+"\nargs = [\"serve\"]\n")
	r := rows(e, s)
	if st := r["claude-code"]; st.State != "written" || !strings.Contains(st.Detail, "not found") {
		t.Fatalf("claude-code without claude: %+v", st)
	}
	if st := r["codex"]; st.State != "verified" {
		t.Fatalf("Codex without its CLI (the app) rests on the self-check: %+v", st)
	}
	if len(rec.allRuns()) != 0 {
		t.Fatalf("runs %v", rec.allRuns())
	}
}

func TestListUsedAtAndRestart(t *testing.T) {
	e, _, s, _ := checkEnv(t)
	path := desktopConfig(e)
	writeFile(t, path, jsonEntry(s.Bin, "serve"))
	written := time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC)
	if err := os.Chtimes(path, written, written); err != nil {
		t.Fatal(err)
	}

	st := rows(e, s)["claude-desktop"]
	if st.UsedAt != nil || st.Restart != "Quit Claude Desktop (⌘Q) and reopen it" {
		t.Fatalf("never used: %+v", st)
	}

	if err := RecordUse(e.UsePath, "claude-ai", written.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	st = rows(e, s)["claude-desktop"]
	if st.UsedAt == nil || !st.UsedAt.Equal(written.Add(-time.Minute)) || st.Restart == "" {
		t.Fatalf("used before the entry was written: %+v", st)
	}

	if err := RecordUse(e.UsePath, "claude-ai", written.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	st = rows(e, s)["claude-desktop"]
	if st.UsedAt == nil || !st.UsedAt.Equal(written.Add(time.Minute)) || st.Restart != "" {
		t.Fatalf("used since: %+v", st)
	}
	if other := rows(e, s)["cursor"]; other.UsedAt != nil {
		t.Fatalf("Claude Desktop's use is not Cursor's: %+v", other)
	}
}

func TestListRestartForAWrittenRow(t *testing.T) {
	e, _, s, _ := checkEnv(t)
	writeFile(t, filepath.Join(e.Home, ".codex", "config.toml"),
		"[mcp_servers.hyperdrop]\ncommand = "+tomlQuote(s.Bin)+"\nargs = [\"exit\"]\n")
	st := rows(e, s)["codex"]
	if st.State != "written" || st.Restart != "Start a new Codex session" {
		t.Fatalf("row %+v", st)
	}
}

func TestTOMLEntryReadsArgs(t *testing.T) {
	got := tomlEntry("[mcp_servers.x]\ncommand = 'C:\\bin\\h.exe'\nargs = [\"mcp\", 'a,b', \"q\\\"x\"]\n", "[mcp_servers.x]")
	if !got.found || got.command != `C:\bin\h.exe` || !slices.Equal(got.args, []string{"mcp", "a,b", `q"x`}) {
		t.Fatalf("entry %+v", got)
	}
}

func TestGenericCommand(t *testing.T) {
	if got := GenericCommand(setupServer); got != `'/Applications/HyperDrop Server Management.app/Contents/MacOS/hyperdrop-server-management' mcp` {
		t.Fatalf("command %s", got)
	}
}
