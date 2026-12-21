package cli

import (
	"os"
	"strings"
	"testing"

	"hyperdrop/servermanagement/native"
)

func TestResetRequiresAnAccount(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run("reset-2fa", "--ssh-agent", "--host", "h", "--json"); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "usage" {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.resets) != 0 {
		t.Fatal("dialed without an account")
	}
}

func TestResetAnswersJSON(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run("reset-2fa", "--ssh-agent", "--host", "h", "--account", "carol", "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	got := oneObject(t, h.stdout)
	if got["account"] != "carol" || got["alreadyOff"] != false {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.resets) != 1 {
		t.Fatalf("resets = %d", len(h.jobs.resets))
	}
}

func TestResetPrintsTheWizardsDoneWording(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run("reset-2fa", "--ssh-agent", "--host", "h", "--account", "carol"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	want := "Two-factor is off for carol. Sign in with just the password, then set up a fresh second factor.\n"
	if got := h.stdout.String(); got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}

	h = newHarness(t, "")
	h.jobs.resetAlreadyOff = true
	if code := h.run("reset-2fa", "--ssh-agent", "--host", "h", "--account", "carol"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	want = "carol has no second factor on this server; there was nothing to reset.\n"
	if got := h.stdout.String(); got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
}

// auto-update with nothing prints the switch, with on or off turns it, and
// answers the box's switch as JSON; anything else is a usage error.
func TestAutoUpdateReadsAndTurnsTheSwitchOverSSH(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run("auto-update", "--ssh-agent", "--host", "h"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if got := h.stdout.String(); got != "Automatic updates are off: an administrator installs each update of the server (1.1.1) from HyperDrop.\n" {
		t.Fatalf("stdout = %q", got)
	}
	h.stdout.Reset()
	if code := h.run("auto-update", "on", "--ssh-agent", "--host", "h", "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if got := oneObject(t, h.stdout); got["autoUpdate"] != true || got["version"] != "1.1.1" {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.autoSets) != 1 || !h.jobs.autoSets[0] || h.jobs.autoForms[1].Host != "h" {
		t.Fatalf("sets %v forms %v", h.jobs.autoSets, h.jobs.autoForms)
	}
	h.stdout.Reset()
	if code := h.run("auto-update", "maybe", "--ssh-agent", "--host", "h", "--json"); code != 2 {
		t.Fatalf("exit = %d", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "usage" || len(h.jobs.autoForms) != 2 {
		t.Fatalf("answer = %v, forms %d", got, len(h.jobs.autoForms))
	}
}

// A listed box whose server changed is refused before anything dials, and
// with no terminal and no stdin flag the SSH password is refused.
func TestAutoUpdateRefusesAChangedServerAndAMissingPassword(t *testing.T) {
	h := newHarness(t, "")
	seed(t, h, listed)
	h.jobs.status = native.Status{State: "changed", ServerID: "new-sid", Version: "4.2.0"}
	if code := h.run("auto-update", "on", "--ssh-agent", "--host", "203.0.113.9", "--json"); code != 1 {
		t.Fatalf("exit = %d, stdout %q", code, h.stdout)
	}
	if got := oneObject(t, h.stdout); got["code"] != "server-changed" || len(h.jobs.autoForms) != 0 {
		t.Fatalf("answer = %v, forms %d", got, len(h.jobs.autoForms))
	}
	h = newHarness(t, "")
	if code := h.run("auto-update", "on", "--host", "h", "--json"); code != 1 {
		t.Fatalf("exit = %d, stdout %q", code, h.stdout)
	}
	if got := oneObject(t, h.stdout); got["code"] != "password-needed" || len(h.jobs.autoForms) != 0 {
		t.Fatalf("answer = %v, forms %d", got, len(h.jobs.autoForms))
	}
}

func TestRemoveConfirmMismatchDialsNothing(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run("remove", "--ssh-agent", "--host", "h", "--confirm", "wrong", "--json"); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "confirm-mismatch" {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.uninstalls) != 0 {
		t.Fatal("uninstalled despite a mismatched confirm")
	}
}

func TestRemoveAnswersJSON(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run("remove", "--ssh-agent", "--host", "h", "--confirm", "h", "--purge", "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	got := oneObject(t, h.stdout)
	if got["removed"] != true || got["purged"] != true {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.uninstalls) != 1 {
		t.Fatalf("uninstalls = %d", len(h.jobs.uninstalls))
	}

	h = newHarness(t, "")
	if code := h.run("remove", "--ssh-agent", "--host", "h", "--confirm", "h", "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if got := oneObject(t, h.stdout); got["purged"] != false {
		t.Fatalf("answer = %v", got)
	}
}

// Both reset-2fa and remove probe a listed row before dialing and refuse
// once its identity has changed, with zero dials to the box; running check
// afterwards re-pins the row's identity, and the same command then proceeds.
func TestResetAndRemoveRefuseAChangedServerAndProceedAfterCheckRepins(t *testing.T) {
	for _, cmd := range [][]string{
		{"reset-2fa", "--account", "carol"},
		{"remove", "--confirm", "203.0.113.9"},
	} {
		h := newHarness(t, "")
		seed(t, h, listed)
		h.jobs.statusSeq = []native.Status{
			{State: "changed", ServerID: "new-sid", Version: "4.2.0"},
			{State: "changed", ServerID: "new-sid", Version: "4.2.0"},
			{State: "online", ServerID: "new-sid", Version: "4.2.0"},
		}
		args := append(append([]string{}, cmd...), "--ssh-agent", "--host", "203.0.113.9", "--json")

		if code := h.run(args...); code != 1 {
			t.Fatalf("%v: exit = %d, stdout %q", cmd, code, h.stdout)
		}
		if got := oneObject(t, h.stdout); got["code"] != "server-changed" {
			t.Fatalf("%v: answer = %v", cmd, got)
		}
		if len(h.jobs.resets) != 0 || len(h.jobs.uninstalls) != 0 {
			t.Fatalf("%v: dialed despite a changed server", cmd)
		}

		if code := h.run("check", "--ssh-agent", "--host", "203.0.113.9", "--json"); code != 0 {
			t.Fatalf("%v: check exit = %d, stderr %q", cmd, code, h.stderr)
		}
		if got := loadRow(t, h, "a1b2c3"); got.ServerID != "new-sid" {
			t.Fatalf("%v: row not repinned: %+v", cmd, got)
		}

		h.stdout.Reset()
		if code := h.run(args...); code != 0 {
			t.Fatalf("%v: exit after repin = %d, stderr %q", cmd, code, h.stderr)
		}
		if len(h.jobs.resets) == 0 && len(h.jobs.uninstalls) == 0 {
			t.Fatalf("%v: did not proceed after the repin", cmd)
		}
		// The guard and the repin probe identity only.
		if h.jobs.latestCalls != 0 {
			t.Fatalf("%v: looked up the latest release %d times", cmd, h.jobs.latestCalls)
		}
	}
}

// A server list that cannot be read refuses reset-2fa and remove with
// server-changed-unknown, before any dial.
func TestResetAndRemoveRefuseWhenTheServerListCannotBeRead(t *testing.T) {
	for _, cmd := range [][]string{
		{"reset-2fa", "--account", "carol"},
		{"remove", "--confirm", "203.0.113.9"},
	} {
		h := newHarness(t, "")
		if err := os.WriteFile(h.list.Path, []byte("not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		args := append(append([]string{}, cmd...), "--ssh-agent", "--host", "203.0.113.9", "--json")
		if code := h.run(args...); code != 1 {
			t.Fatalf("%v: exit = %d, stdout %q", cmd, code, h.stdout)
		}
		if got := oneObject(t, h.stdout); got["code"] != "server-changed-unknown" {
			t.Fatalf("%v: answer = %v", cmd, got)
		}
		if len(h.jobs.resets) != 0 || len(h.jobs.uninstalls) != 0 {
			t.Fatalf("%v: dialed with an unreadable list", cmd)
		}
	}
}

// failOnRead is an io.Reader that fails the test if anything ever reads
// from it, proving a credential is never gathered from stdin ahead of the
// changed-server guard.
type failOnRead struct{ t *testing.T }

func (r failOnRead) Read([]byte) (int, error) {
	r.t.Helper()
	r.t.Fatal("stdin was read before the changed-server guard decided")
	return 0, nil
}

// The changed-server guard must decide before any SSH credential is read,
// not just before the SSH dial: reset-2fa and remove both probe the listed
// row's status using only the flags (host, port, user), so a refused target
// never prompts on a terminal or consumes a --password-stdin line.
func TestGuardRunsBeforeAnyCredentialIsRead(t *testing.T) {
	for _, cmd := range [][]string{
		{"reset-2fa", "--account", "carol"},
		{"remove", "--confirm", "203.0.113.9"},
	} {
		t.Run(strings.Join(cmd, " ")+"/terminal prompt", func(t *testing.T) {
			h := newHarness(t, "")
			seed(t, h, listed)
			h.jobs.status = native.Status{State: "changed", ServerID: "new-sid", Version: "4.2.0"}
			h.env.StdinTTY = true
			h.env.ReadSecret = func(prompt string) (string, error) {
				t.Fatalf("ReadSecret was called before the changed-server guard decided: prompt %q", prompt)
				return "", nil
			}
			args := append(append([]string{}, cmd...), "--host", "203.0.113.9", "--json")
			if code := h.run(args...); code != 1 {
				t.Fatalf("exit = %d, stdout %q, stderr %q", code, h.stdout, h.stderr)
			}
			if got := oneObject(t, h.stdout); got["code"] != "server-changed" {
				t.Fatalf("answer = %v", got)
			}
			if len(h.jobs.resets) != 0 || len(h.jobs.uninstalls) != 0 {
				t.Fatal("dialed despite a changed server")
			}
		})

		t.Run(strings.Join(cmd, " ")+"/password-stdin", func(t *testing.T) {
			h := newHarness(t, "")
			seed(t, h, listed)
			h.jobs.status = native.Status{State: "changed", ServerID: "new-sid", Version: "4.2.0"}
			h.env.Stdin = failOnRead{t}
			args := append(append([]string{}, cmd...), "--host", "203.0.113.9", "--password-stdin", "--json")
			if code := h.run(args...); code != 1 {
				t.Fatalf("exit = %d, stdout %q, stderr %q", code, h.stdout, h.stderr)
			}
			if got := oneObject(t, h.stdout); got["code"] != "server-changed" {
				t.Fatalf("answer = %v", got)
			}
			if len(h.jobs.resets) != 0 || len(h.jobs.uninstalls) != 0 {
				t.Fatal("dialed despite a changed server")
			}
		})
	}
}

func TestGuardChangedDoesNotProbeAnUnlistedHost(t *testing.T) {
	h := newHarness(t, "")
	seed(t, h, listed)
	if code := h.run("reset-2fa", "--ssh-agent", "--host", "198.51.100.4", "--account", "carol", "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if len(h.jobs.statuses) != 0 {
		t.Fatal("probed a host that is not listed")
	}
}

func TestServersListShowsEveryRowWithItsStatus(t *testing.T) {
	h := newHarness(t, "")
	a := listed
	b := listed
	b.ID, b.Host = "b2c3d4", "203.0.113.10"
	c := listed
	c.ID, c.Host = "c3d4e5", "203.0.113.11"
	seed(t, h, a, b, c)
	h.jobs.statusByID = map[string]native.Status{
		a.ID: {State: "online", Version: "4.2.0"},
		b.ID: {State: "unreachable"},
		c.ID: {State: "changed", Version: "4.1.0", ServerID: "new-sid"},
	}
	h.jobs.latest = "4.3.0"

	if code := h.run("servers", "list", "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	got := oneObject(t, h.stdout)
	list, ok := got["servers"].([]any)
	if !ok || len(list) != 3 {
		t.Fatalf("servers = %v", got["servers"])
	}
	byID := map[string]map[string]any{}
	for _, e := range list {
		m := e.(map[string]any)
		byID[m["id"].(string)] = m
	}
	if byID[a.ID]["status"] != "online" || byID[a.ID]["liveVersion"] != "4.2.0" {
		t.Fatalf("a = %v", byID[a.ID])
	}
	if byID[b.ID]["status"] != "unreachable" {
		t.Fatalf("b = %v", byID[b.ID])
	}
	if byID[c.ID]["status"] != "changed" || byID[c.ID]["latest"] != "4.3.0" {
		t.Fatalf("c = %v", byID[c.ID])
	}
	if byID[b.ID]["latest"] != nil {
		t.Fatalf("an unreachable row names an update: %v", byID[b.ID])
	}
	// The newest release is looked up once for the whole list.
	if h.jobs.latestCalls != 1 {
		t.Fatalf("latest release lookups = %d, want 1", h.jobs.latestCalls)
	}

	h.stdout.Reset()
	if code := h.run("servers", "list"); code != 0 {
		t.Fatalf("human exit = %d, stderr %q", code, h.stderr)
	}
	out := h.stdout.String()
	for _, want := range []string{"ID", "HOST", "DOMAIN", "STATE", "VERSION", a.Host, b.Host, c.Host,
		"CHANGED: run check", "update available: 4.3.0"} {
		if !strings.Contains(out, want) {
			t.Fatalf("human table = %q, missing %q", out, want)
		}
	}
}

func TestServersListWithNoRowsAnswersAnEmptyList(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run("servers", "list", "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	got := oneObject(t, h.stdout)
	list, ok := got["servers"].([]any)
	if !ok || len(list) != 0 {
		t.Fatalf("servers = %v", got["servers"])
	}
}

func TestServersAddAddsARow(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run("servers", "add", "--ssh-agent", "--host", "203.0.113.20", "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	got := oneObject(t, h.stdout)
	if got["host"] != "203.0.113.20" {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.adds) != 1 {
		t.Fatalf("adds = %d", len(h.jobs.adds))
	}
}

func TestServersForgetRemovesByIDAndByHost(t *testing.T) {
	h := newHarness(t, "")
	other := listed
	other.ID, other.Host = "d4e5f6", "203.0.113.12"
	seed(t, h, listed, other)

	if code := h.run("servers", "forget", listed.ID, "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if got := oneObject(t, h.stdout); got["forgotten"] != listed.ID {
		t.Fatalf("answer = %v", got)
	}
	rows, err := h.list.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != other.ID {
		t.Fatalf("rows = %+v", rows)
	}

	if code := h.run("servers", "forget", other.Host, "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	rows, err = h.list.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestServersForgetUnknownIsNoSuchServer(t *testing.T) {
	h := newHarness(t, "")
	seed(t, h, listed)
	if code := h.run("servers", "forget", "nope", "--json"); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "no-such-server" {
		t.Fatalf("answer = %v", got)
	}
	rows, err := h.list.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows changed: %+v", rows)
	}
}

func TestServersUnknownSubcommandIsAUsageError(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run("servers", "frobnicate", "--json"); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "usage" {
		t.Fatalf("answer = %v", got)
	}
}

func TestServersWithNoSubcommandIsAUsageError(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run("servers"); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
}

// A row whose recorded state is neither installed nor added shows that
// state beside the live status.
func TestServersListShowsAnUnfinishedInstall(t *testing.T) {
	h := newHarness(t, "")
	unfinished := listed
	unfinished.State = "unknown"
	done := listed
	done.ID, done.Host = "b2c3d4", "203.0.113.10"
	seed(t, h, unfinished, done)
	h.jobs.status = native.Status{State: "online", Version: "4.2.0"}
	if code := h.run("servers", "list"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	var unfinishedLine, doneLine string
	for _, l := range strings.Split(h.stdout.String(), "\n") {
		switch {
		case strings.HasPrefix(l, unfinished.ID):
			unfinishedLine = l
		case strings.HasPrefix(l, done.ID):
			doneLine = l
		}
	}
	if !strings.Contains(unfinishedLine, "online") || !strings.Contains(unfinishedLine, "unknown: install did not finish") {
		t.Fatalf("unfinished row = %q", unfinishedLine)
	}
	if strings.Contains(doneLine, "installed") || strings.Contains(doneLine, "unknown") {
		t.Fatalf("installed row = %q", doneLine)
	}
}
