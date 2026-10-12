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
	for variant, detail := range map[string]string{
		"exit":    "the command did not answer",
		"notools": "the command answered no tools",
	} {
		e, _, s, n := checkEnv(t)
		s.Args = []string{variant}
		writeFile(t, desktopConfig(e), jsonEntry(s.Bin, variant))
		writeFile(t, filepath.Join(e.Home, ".cursor", "mcp.json"), jsonEntry(s.Bin, variant))
		r := rows(e, s)
		for _, id := range []string{"claude-desktop", "cursor"} {
			if st := r[id]; st.State != "written" || st.Detail != detail {
				t.Fatalf("%s %s: %+v", variant, id, st)
			}
		}
		if *n != 1 {
			t.Fatalf("%s: one self-check per List; ran %d", variant, *n)
		}
	}
}

func TestListNeedsRepairWhenTheEntryRunsOtherArguments(t *testing.T) {
	e, _, s, n := checkEnv(t)
	writeFile(t, desktopConfig(e), jsonEntry(s.Bin, "/Users/me/Documents"))
	writeFile(t, filepath.Join(e.Home, ".cursor", "mcp.json"), jsonEntry(s.Bin))
	writeFile(t, filepath.Join(e.Home, ".codex", "config.toml"),
		"[mcp_servers.hyperdrop]\ncommand = "+tomlQuote(s.Bin)+"\nargs = [\"install\", \"--host\", \"x\"]\n")
	r := rows(e, s)
	for _, id := range []string{"claude-desktop", "cursor", "codex"} {
		if st := r[id]; st.State != "needs-repair" || st.Detail != "runs other arguments" {
			t.Fatalf("%s: %+v", id, st)
		}
	}
	if *n != 0 {
		t.Fatalf("an entry with other arguments is never run; ran %d", *n)
	}
}

func TestSelfCheckRunsOurCommandLine(t *testing.T) {
	e, _, s, _ := checkEnv(t)
	var got [][]string
	var mu sync.Mutex
	e.CheckServer = func(_ context.Context, command string, args []string) error {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, append([]string{command}, args...))
		return nil
	}
	link := filepath.Join(t.TempDir(), "hyperdrop")
	if err := os.Symlink(s.Bin, link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	writeFile(t, desktopConfig(e), jsonEntry(link, "serve"))
	if st := rows(e, s)["claude-desktop"]; st.State != "verified" {
		t.Fatalf("row %+v", st)
	}
	if len(got) != 1 || !slices.Equal(got[0], []string{s.Bin, "serve"}) {
		t.Fatalf("self-check ran %v, want only s.Bin with s.Args", got)
	}
}

func TestListNeedsRepairWhenTheCommandIsADirectory(t *testing.T) {
	e, _, s, n := checkEnv(t)
	dir := t.TempDir()
	writeFile(t, desktopConfig(e), jsonEntry(dir, "serve"))
	st := rows(e, s)["claude-desktop"]
	if st.State != "needs-repair" || st.Detail != "points at "+dir+", which is not a file" {
		t.Fatalf("row %+v", st)
	}
	if *n != 0 {
		t.Fatal("a directory is never run")
	}
}

func TestListMatchesTheSameFileByAnotherName(t *testing.T) {
	e, _, s, _ := checkEnv(t)
	upper := filepath.Join(filepath.Dir(s.Bin), strings.ToUpper(filepath.Base(s.Bin)))
	if upper != s.Bin {
		if _, err := os.Stat(upper); err == nil {
			writeFile(t, desktopConfig(e), jsonEntry(upper, "serve"))
			if st := rows(e, s)["claude-desktop"]; st.State != "verified" {
				t.Fatalf("a case difference on a case-insensitive disk: %+v", st)
			}
		} else {
			t.Log("case-sensitive filesystem: case check skipped")
		}
	}
	hard := filepath.Join(filepath.Dir(s.Bin), "hyperdrop-hardlink")
	if err := os.Link(s.Bin, hard); err != nil {
		t.Skip("no hard link here:", err)
	}
	t.Cleanup(func() { os.Remove(hard) })
	writeFile(t, desktopConfig(e), jsonEntry(hard, "serve"))
	if st := rows(e, s)["claude-desktop"]; st.State != "verified" {
		t.Fatalf("a hard link to the running binary: %+v", st)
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

func TestListRunsNoAgentCLI(t *testing.T) {
	e, rec, s, _ := checkEnv(t)
	writeFile(t, filepath.Join(e.Home, ".claude.json"), jsonEntry(s.Bin, "serve"))
	writeFile(t, filepath.Join(e.Home, ".gemini", "settings.json"), jsonEntry(s.Bin, "serve"))
	writeFile(t, filepath.Join(e.Home, ".codex", "config.toml"),
		"model = \"o3\"\n\n[mcp_servers.hyperdrop]\ncommand = "+tomlQuote(s.Bin)+"\nargs = [\"serve\"]\ntool_timeout_sec = 86400\n")
	for _, found := range []bool{false, true} {
		if found {
			onPath(&e, "claude", "codex", "gemini", "code", "pi")
		}
		r := rows(e, s)
		for _, id := range []string{"claude-code", "codex", "gemini"} {
			if r[id].State != "verified" {
				t.Fatalf("%s (CLI found %v): %+v", id, found, r[id])
			}
		}
	}
	if runs := rec.allRuns(); len(runs) != 0 {
		t.Fatalf("List ran %v", runs)
	}
}

func connectionsFile(e Env) string {
	return filepath.Join(filepath.Dir(e.UsePath), "mcp-connections.json")
}

func TestConnectRecordsTheWriteAndRestartShowsUntilAUse(t *testing.T) {
	e, _, s, _ := checkEnv(t)
	mkdir(t, filepath.Dir(desktopConfig(e)))
	c, err := Plan(e, s, "claude-desktop", "connect")
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), e, s, c); err != nil {
		t.Fatal(err)
	}
	wrote := e.now()
	if got := readTimes(connectionsFile(e))["claude-desktop"]; !got.Equal(wrote) {
		t.Fatalf("connection record %v, want %v", readTimes(connectionsFile(e)), wrote)
	}
	const restart = "Quit Claude Desktop (⌘Q) and reopen it"
	if st := rows(e, s)["claude-desktop"]; st.State != "verified" || st.UsedAt != nil || st.Restart != restart {
		t.Fatalf("never used: %+v", st)
	}

	if err := RecordUse(e.UsePath, "claude-ai", wrote.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	st := rows(e, s)["claude-desktop"]
	if st.UsedAt == nil || !st.UsedAt.Equal(wrote.Add(-time.Minute)) || st.Restart != restart {
		t.Fatalf("used before the write: %+v", st)
	}

	// The agent rewriting its own file later does not bring the step back.
	later := wrote.Add(time.Hour)
	if err := os.Chtimes(desktopConfig(e), later, later); err != nil {
		t.Fatal(err)
	}
	if err := RecordUse(e.UsePath, "claude-ai", wrote.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	st = rows(e, s)["claude-desktop"]
	if st.UsedAt == nil || !st.UsedAt.Equal(wrote.Add(time.Minute)) || st.Restart != "" {
		t.Fatalf("used since the write: %+v", st)
	}
	if other := rows(e, s)["cursor"]; other.UsedAt != nil {
		t.Fatalf("Claude Desktop's use is not Cursor's: %+v", other)
	}
}

func TestDisconnectRemovesTheWriteRecord(t *testing.T) {
	e, _, s, _ := checkEnv(t)
	mkdir(t, filepath.Dir(desktopConfig(e)))
	onPath(&e, "claude")
	for _, id := range []string{"claude-desktop", "claude-code"} {
		c, err := Plan(e, s, id, "connect")
		if err != nil {
			t.Fatal(err)
		}
		if err := Apply(context.Background(), e, s, c); err != nil {
			t.Fatal(err)
		}
	}
	if got := readTimes(connectionsFile(e)); len(got) != 2 {
		t.Fatalf("record %v", got)
	}
	c, err := Plan(e, s, "claude-desktop", "disconnect")
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), e, s, c); err != nil {
		t.Fatal(err)
	}
	got := readTimes(connectionsFile(e))
	if _, ok := got["claude-desktop"]; ok || got["claude-code"].IsZero() {
		t.Fatalf("after disconnect %v", got)
	}
}

func TestFailedConnectRecordsNothing(t *testing.T) {
	e, rec, s, _ := checkEnv(t)
	onPath(&e, "claude")
	rec.err = errors.New("exit status 1")
	c, err := Plan(e, s, "claude-code", "connect")
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), e, s, c); err == nil {
		t.Fatal("the add failed")
	}
	if _, err := os.Stat(connectionsFile(e)); !os.IsNotExist(err) {
		t.Fatal("a failed connect is not a write")
	}
}

func TestNoWriteRecordMeansNoRestart(t *testing.T) {
	for variant, state := range map[string]string{"serve": "verified", "exit": "written"} {
		e, _, s, _ := checkEnv(t)
		s.Args = []string{variant}
		writeFile(t, filepath.Join(e.Home, ".codex", "config.toml"),
			"[mcp_servers.hyperdrop]\ncommand = "+tomlQuote(s.Bin)+"\nargs = [\""+variant+"\"]\n")
		if st := rows(e, s)["codex"]; st.State != state || st.Restart != "" {
			t.Fatalf("entry written elsewhere: %+v", st)
		}
	}
}

func TestRestartOnAWrittenRow(t *testing.T) {
	e, _, s, _ := checkEnv(t)
	s.Args = []string{"exit"}
	writeFile(t, filepath.Join(e.Home, ".codex", "config.toml"),
		"[mcp_servers.hyperdrop]\ncommand = "+tomlQuote(s.Bin)+"\nargs = [\"exit\"]\n")
	if err := recordConnection(e.UsePath, "codex", e.now()); err != nil {
		t.Fatal(err)
	}
	st := rows(e, s)["codex"]
	if st.State != "written" || st.Restart != "Start a new Codex session" {
		t.Fatalf("row %+v", st)
	}
}

func TestWriteRecordNeverFailsApply(t *testing.T) {
	e, _, s, _ := checkEnv(t)
	mkdir(t, filepath.Dir(desktopConfig(e)))
	blocker := filepath.Join(e.Home, "blocker")
	writeFile(t, blocker, "a file where the record's directory would be")
	e.UsePath = filepath.Join(blocker, "mcp-clients.json")
	c, err := Plan(e, s, "claude-desktop", "connect")
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), e, s, c); err != nil {
		t.Fatalf("a failed record failed Apply: %v", err)
	}
	e.UsePath = ""
	c, err = Plan(e, s, "claude-desktop", "disconnect")
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(context.Background(), e, s, c); err != nil {
		t.Fatal(err)
	}
	if found, _ := filepath.Glob(filepath.Join(e.Home, "*", "mcp-connections.json")); len(found) != 0 {
		t.Fatalf("recorded without a use path: %v", found)
	}
}

func TestTOMLEntryReadsArgs(t *testing.T) {
	doc := mustDecodeTOML(t, "[mcp_servers.x]\ncommand = 'C:\\bin\\h.exe'\nargs = [\"mcp\", 'a,b', \"q\\\"x\"]\n")
	got := tomlEntry(doc, []string{"mcp_servers", "x"})
	if !got.found || got.command != `C:\bin\h.exe` || !slices.Equal(got.args, []string{"mcp", "a,b", `q"x`}) {
		t.Fatalf("entry %+v", got)
	}
}

func TestGenericCommand(t *testing.T) {
	if got := GenericCommand(Env{GOOS: "darwin"}, setupServer); got != `'/Applications/HyperDrop Server Management.app/Contents/MacOS/hyperdrop-server-management' mcp` {
		t.Fatalf("command %s", got)
	}
	// Windows has no single quotes: a path with a space is double-quoted, a
	// path without one is left bare, backslashes and all.
	for bin, want := range map[string]string{
		`C:\Program Files\HyperDrop\hyperdrop.exe`: `"C:\Program Files\HyperDrop\hyperdrop.exe" mcp`,
		`C:\Users\me\bin\hyperdrop.exe`:            `C:\Users\me\bin\hyperdrop.exe mcp`,
	} {
		if got := GenericCommand(Env{GOOS: "windows"}, Server{Bin: bin, Args: []string{"mcp"}}); got != want {
			t.Fatalf("command %s, want %s", got, want)
		}
	}
}

// Each argument comes back from a Windows command line as it went in
// (CommandLineToArgvW's rules: backslashes are literal except before a
// quote, where they and the quote are escaped).
func TestWindowsQuote(t *testing.T) {
	for in, want := range map[string]string{
		``:              `""`,
		`mcp`:           `mcp`,
		`C:\a\b.exe`:    `C:\a\b.exe`,
		`C:\a b\`:       `"C:\a b\\"`,
		`say "hi"`:      `"say \"hi\""`,
		`a\"b`:          `"a\\\"b"`,
		`Tom&Jerry.exe`: `"Tom&Jerry.exe"`,
	} {
		if got := windowsQuote(in); got != want {
			t.Errorf("windowsQuote(%q) = %s, want %s", in, got, want)
		}
	}
}

// An entry whose command is a bare name (as `claude mcp add hyperdrop --
// hyperdrop mcp` writes) is resolved through LookPath before it is
// compared, so the row says what that name actually runs.
func TestListResolvesABareCommandThroughLookPath(t *testing.T) {
	other := filepath.Join(t.TempDir(), "hyperdrop")
	writeFile(t, other, "#!/bin/sh\n")
	for _, tc := range []struct {
		resolved string
		state    string
		detail   string
	}{
		{"", "needs-repair", "points at hyperdrop, which is not on PATH"},
		{other, "needs-repair", "points at hyperdrop (" + other + ")"},
		{"bin", "verified", ""},
	} {
		e, _, s, _ := checkEnv(t)
		resolved := tc.resolved
		if resolved == "bin" {
			resolved = s.Bin
		}
		e.LookPath = func(file string) (string, error) {
			if file == "hyperdrop" && resolved != "" {
				return resolved, nil
			}
			return "", errNotFound
		}
		writeFile(t, desktopConfig(e), jsonEntry("hyperdrop", "serve"))
		if st := rows(e, s)["claude-desktop"]; st.State != tc.state || st.Detail != tc.detail {
			t.Fatalf("resolved %q: row %+v", resolved, st)
		}
	}
}
