package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/native"
	"hyperdrop/servermanagement/servers"
)

// oneObject decodes stdout as exactly one JSON object and nothing after it.
func oneObject(t *testing.T, stdout *bytes.Buffer) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	var got map[string]any
	if err := dec.Decode(&got); err != nil {
		t.Fatalf("stdout %q is not a JSON object: %v", stdout.String(), err)
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Fatalf("stdout %q holds more than one JSON value", stdout.String())
	}
	return got
}

func TestAnUnknownCommandIsAUsageError(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run("frobnicate", "--json"); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "usage" || got["message"] == "" {
		t.Fatalf("answer = %v", got)
	}

	h = newHarness(t, "")
	if code := h.run("frobnicate"); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if h.stdout.Len() != 0 || !strings.HasPrefix(h.stderr.String(), "error: ") {
		t.Fatalf("stdout %q, stderr %q", h.stdout, h.stderr)
	}
}

func TestNoCommandIsAUsageError(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run(); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
}

func TestCommandsNamesTheNineCommands(t *testing.T) {
	want := []string{"install", "check", "rescue", "reset-2fa", "remove", "auto-update", "servers", "update", "mcp"}
	if strings.Join(Commands, " ") != strings.Join(want, " ") {
		t.Fatalf("Commands = %v", Commands)
	}
}

func TestCheckRequiresAHost(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run("check", "--ssh-agent", "--json"); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "usage" {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.checks) != 0 {
		t.Fatal("checked without a host")
	}
}

func TestAStrayArgumentIsAUsageError(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run("check", "--ssh-agent", "--host", "h", "extra"); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if len(h.jobs.checks) != 0 {
		t.Fatal("checked despite a stray argument")
	}
}

func TestCheckAnswersOneJSONObject(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run("check", "--ssh-agent", "--host", "h", "--json"); code != 0 {
		t.Fatalf("exit = %d, stdout %q, stderr %q", code, h.stdout, h.stderr)
	}
	got := oneObject(t, h.stdout)
	if got["ok"] != true || got["uname"] != "Linux 6.1.0" || got["sudo"] != "root" {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.checks) != 1 {
		t.Fatalf("checks = %d", len(h.jobs.checks))
	}
	f := h.jobs.checks[0]
	if f.Host != "h" || f.Port != 22 || f.User != "root" || f.Auth != "agent" || f.Password != "" {
		t.Fatalf("form = %+v", f)
	}
}

func TestCheckPrintsAHumanLine(t *testing.T) {
	h := newHarness(t, "")
	h.jobs.checkRes = flow.CheckResult{Uname: "Linux 6.1.0", Sudo: "ok"}
	if code := h.run("check", "--ssh-agent", "--host", "h", "--user", "deploy", "--port", "2222"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if got := h.stdout.String(); got != "ok: Linux 6.1.0 (sudo: ok)\n" {
		t.Fatalf("stdout = %q", got)
	}
	if f := h.jobs.checks[0]; f.User != "deploy" || f.Port != 2222 {
		t.Fatalf("form = %+v", f)
	}
}

func TestPasswordAuthWithoutATerminalIsPasswordNeeded(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run("check", "--host", "h", "--json"); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	got := oneObject(t, h.stdout)
	if got["code"] != "password-needed" || !strings.Contains(got["message"].(string), "--password-stdin") {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.checks) != 0 {
		t.Fatal("dialed without a password")
	}
}

func TestPasswordStdinReachesTheFormAndIsNeverEchoed(t *testing.T) {
	const secret = "s3cret-Pa55word"
	for _, args := range [][]string{
		{"check", "--host", "h", "--password-stdin", "--json"},
		{"check", "--host", "h", "--password-stdin"},
	} {
		h := newHarness(t, secret+"\n")
		if code := h.run(args...); code != 0 {
			t.Fatalf("%v: exit = %d, stderr %q", args, code, h.stderr)
		}
		f := h.jobs.checks[0]
		if f.Auth != "password" || f.Password != secret {
			t.Fatalf("%v: form = %+v", args, f)
		}
		if strings.Contains(h.stdout.String(), secret) || strings.Contains(h.stderr.String(), secret) {
			t.Fatalf("%v: the password was echoed: stdout %q, stderr %q", args, h.stdout, h.stderr)
		}
	}

	// A failed check prints its error, never the password.
	h := newHarness(t, secret+"\r\n")
	h.jobs.checkErr = errors.New("dial tcp: connection refused")
	if code := h.run("check", "--host", "h", "--password-stdin"); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if h.jobs.checks[0].Password != secret {
		t.Fatalf("a CRLF line reached the form as %q", h.jobs.checks[0].Password)
	}
	if strings.Contains(h.stdout.String()+h.stderr.String(), secret) {
		t.Fatalf("the password was echoed on failure: %q %q", h.stdout, h.stderr)
	}
}

func TestAnEmptyPasswordStdinIsPasswordNeeded(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run("check", "--host", "h", "--password-stdin", "--json"); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "password-needed" {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.checks) != 0 {
		t.Fatal("dialed with no password")
	}
}

func TestATerminalPromptsForThePasswordWithoutEcho(t *testing.T) {
	h := newHarness(t, "")
	h.onTerminal("tty-password")
	if code := h.run("check", "--host", "h", "--user", "deploy"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if len(h.prompts) != 1 || h.prompts[0] != "SSH password for deploy@h: " {
		t.Fatalf("prompts = %q", h.prompts)
	}
	if f := h.jobs.checks[0]; f.Auth != "password" || f.Password != "tty-password" {
		t.Fatalf("form = %+v", f)
	}
	if strings.Contains(h.stdout.String()+h.stderr.String(), "tty-password") {
		t.Fatal("the prompted password was echoed")
	}
}

func TestHostKeyReachesTheForm(t *testing.T) {
	h := newHarness(t, "")
	if code := h.run("check", "--ssh-agent", "--host", "h", "--host-key", "SHA256:abcdef"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if f := h.jobs.checks[0]; f.HostKey != "SHA256:abcdef" {
		t.Fatalf("form = %+v", f)
	}
}

func TestCredentialFlagsAreExclusive(t *testing.T) {
	for _, args := range [][]string{
		{"check", "--host", "h", "--ssh-agent", "--password-stdin"},
		{"check", "--host", "h", "--ssh-agent", "--key", "/k"},
		{"check", "--host", "h", "--key", "/k", "--password-stdin"},
		{"check", "--host", "h", "--key-pass-stdin", "--ssh-agent"},
	} {
		h := newHarness(t, "x\n")
		if code := h.run(args...); code != 2 {
			t.Fatalf("%v: exit = %d, want 2", args, code)
		}
		if len(h.jobs.checks) != 0 {
			t.Fatalf("%v: dialed", args)
		}
	}
}

// writeKey writes an ed25519 private key to dir, encrypted under
// passphrase when it is not empty, and answers its path.
func writeKey(t *testing.T, dir, passphrase string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(p, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestKeyAuthNamesTheKey(t *testing.T) {
	h := newHarness(t, "")
	p := writeKey(t, t.TempDir(), "")
	if code := h.run("check", "--host", "h", "--key", p); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if f := h.jobs.checks[0]; f.Auth != "key" || f.KeyPath != p || f.KeyPassphrase != "" || f.Password != "" {
		t.Fatalf("form = %+v", f)
	}
}

func TestKeyPassStdinReachesTheForm(t *testing.T) {
	h := newHarness(t, "key-phrase\n")
	p := writeKey(t, t.TempDir(), "key-phrase")
	if code := h.run("check", "--host", "h", "--key", p, "--key-pass-stdin"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if f := h.jobs.checks[0]; f.KeyPassphrase != "key-phrase" {
		t.Fatalf("form = %+v", f)
	}
	if strings.Contains(h.stdout.String()+h.stderr.String(), "key-phrase") {
		t.Fatal("the passphrase was echoed")
	}
}

func TestAnEncryptedKeyWithoutATerminalIsPasswordNeeded(t *testing.T) {
	h := newHarness(t, "")
	p := writeKey(t, t.TempDir(), "key-phrase")
	if code := h.run("check", "--host", "h", "--key", p, "--json"); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	got := oneObject(t, h.stdout)
	if got["code"] != "password-needed" || !strings.Contains(got["message"].(string), "--key-pass-stdin") {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.checks) != 0 {
		t.Fatal("dialed without the passphrase")
	}
}

func TestAnEncryptedKeyOnATerminalPromptsForThePassphrase(t *testing.T) {
	h := newHarness(t, "")
	h.onTerminal("key-phrase")
	dir := filepath.Join(h.env.Home, ".ssh")
	os.MkdirAll(dir, 0o700)
	writeKey(t, dir, "key-phrase")
	if code := h.run("check", "--host", "h", "--key", "~/.ssh/id_ed25519"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if len(h.prompts) != 1 || h.prompts[0] != "Passphrase for ~/.ssh/id_ed25519: " {
		t.Fatalf("prompts = %q", h.prompts)
	}
	if f := h.jobs.checks[0]; f.KeyPath != "~/.ssh/id_ed25519" || f.KeyPassphrase != "key-phrase" {
		t.Fatalf("form = %+v", f)
	}
}

func TestACodedCheckFailureShowsItsCode(t *testing.T) {
	h := newHarness(t, "")
	h.jobs.checkErr = &flow.CodedError{Code: "host-key-mismatch", Message: "host key for h is SHA256:x, but SHA256:y was required"}
	if code := h.run("check", "--ssh-agent", "--host", "h", "--json"); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	got := oneObject(t, h.stdout)
	if got["code"] != "host-key-mismatch" || got["message"] != "host key for h is SHA256:x, but SHA256:y was required" {
		t.Fatalf("answer = %v", got)
	}

	h = newHarness(t, "")
	h.jobs.checkErr = errors.New("dial tcp: connection refused")
	if code := h.run("check", "--ssh-agent", "--host", "h"); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if h.stdout.Len() != 0 || h.stderr.String() != "error: dial tcp: connection refused\n" {
		t.Fatalf("stdout %q, stderr %q", h.stdout, h.stderr)
	}
}

func TestAnUncodedCheckFailureIsCheckFailed(t *testing.T) {
	h := newHarness(t, "")
	h.jobs.checkErr = errors.New("dial tcp: connection refused")
	h.run("check", "--ssh-agent", "--host", "h", "--json")
	if got := oneObject(t, h.stdout); got["code"] != "check-failed" {
		t.Fatalf("answer = %v", got)
	}
}

// seed writes rows to h's server list.
func seed(t *testing.T, h *harness, rows ...servers.Row) {
	t.Helper()
	if err := h.list.Update(func(r []servers.Row) ([]servers.Row, error) { return rows, nil }); err != nil {
		t.Fatal(err)
	}
}

func loadRow(t *testing.T, h *harness, key string) servers.Row {
	t.Helper()
	rows, err := h.list.Load()
	if err != nil {
		t.Fatal(err)
	}
	r, ok := servers.Find(rows, key)
	if !ok {
		t.Fatalf("no row %q in %+v", key, rows)
	}
	return r
}

var listed = servers.Row{ID: "a1b2c3", Host: "203.0.113.9", Port: 22, User: "root", Auth: "agent",
	ServerID: "old-sid", Version: "4.1.0", State: "installed", Since: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)}

func TestCheckRepinsAListedServerWhoseIdentityChanged(t *testing.T) {
	h := newHarness(t, "")
	seed(t, h, listed)
	h.jobs.status = native.Status{State: "changed", Version: "4.2.0", ServerID: "new-sid"}
	if code := h.run("check", "--ssh-agent", "--host", "203.0.113.9", "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if len(h.jobs.statuses) != 1 || h.jobs.statuses[0].ID != "a1b2c3" {
		t.Fatalf("status probes = %+v", h.jobs.statuses)
	}
	got := loadRow(t, h, "a1b2c3")
	if got.ServerID != "new-sid" || got.Version != "4.2.0" {
		t.Fatalf("row = %+v", got)
	}
	want := listed
	want.ServerID, want.Version = got.ServerID, got.Version
	if got != want {
		t.Fatalf("re-pin touched other fields: %+v", got)
	}
	oneObject(t, h.stdout)
}

func TestCheckRecordsAFirstSeenIdentity(t *testing.T) {
	h := newHarness(t, "")
	first := listed
	first.ServerID, first.Version = "", ""
	seed(t, h, first)
	h.jobs.status = native.Status{State: "online", Version: "4.2.0", ServerID: "sid"}
	if code := h.run("check", "--ssh-agent", "--host", "203.0.113.9"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if got := loadRow(t, h, "a1b2c3"); got.ServerID != "sid" || got.Version != "4.2.0" {
		t.Fatalf("row = %+v", got)
	}
}

func TestCheckMatchesTheListedRowByPort(t *testing.T) {
	h := newHarness(t, "")
	other := listed
	other.ID, other.Port = "d4e5f6", 2222
	seed(t, h, listed, other)
	h.jobs.status = native.Status{State: "changed", Version: "4.2.0", ServerID: "new-sid"}
	if code := h.run("check", "--ssh-agent", "--host", "203.0.113.9", "--port", "2222"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if got := loadRow(t, h, "d4e5f6"); got.ServerID != "new-sid" {
		t.Fatalf("row on 2222 = %+v", got)
	}
	if got := loadRow(t, h, "a1b2c3"); got.ServerID != "old-sid" {
		t.Fatalf("row on 22 = %+v", got)
	}
}

func TestCheckDoesNotRepinWhenTheCheckFails(t *testing.T) {
	h := newHarness(t, "")
	seed(t, h, listed)
	h.jobs.checkErr = &flow.CodedError{Code: "host-key-changed", Message: "host key changed for 203.0.113.9"}
	h.jobs.status = native.Status{State: "changed", Version: "4.2.0", ServerID: "new-sid"}
	if code := h.run("check", "--ssh-agent", "--host", "203.0.113.9", "--json"); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "host-key-changed" {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.statuses) != 0 {
		t.Fatal("probed after a failed check")
	}
	if got := loadRow(t, h, "a1b2c3"); got != listed {
		t.Fatalf("row = %+v", got)
	}
}

func TestCheckDoesNotRepinAnUnreachableServer(t *testing.T) {
	h := newHarness(t, "")
	seed(t, h, listed)
	h.jobs.status = native.Status{State: "unreachable"}
	if code := h.run("check", "--ssh-agent", "--host", "203.0.113.9"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if got := loadRow(t, h, "a1b2c3"); got != listed {
		t.Fatalf("row = %+v", got)
	}
}

func TestCheckDoesNotProbeAnUnlistedHost(t *testing.T) {
	h := newHarness(t, "")
	seed(t, h, listed)
	if code := h.run("check", "--ssh-agent", "--host", "198.51.100.4"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if len(h.jobs.statuses) != 0 {
		t.Fatal("probed a host that is not listed")
	}
}

func TestJSONProgressWritesOneLinePerEvent(t *testing.T) {
	h := newHarness(t, "")
	on := progress(h.env, "json")
	on(flow.Event{Kind: "step", N: 2, Of: 9, Label: "binary"})
	on(flow.Event{Kind: "record", Record: &flow.Record{Type: "A", Host: "x.example.com", Value: "203.0.113.9", TTL: 300}})
	if h.stdout.Len() != 0 {
		t.Fatalf("progress on stdout: %q", h.stdout)
	}
	lines := strings.Split(strings.TrimSpace(h.stderr.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("stderr = %q", h.stderr)
	}
	var step map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &step); err != nil {
		t.Fatal(err)
	}
	if step["event"] != "step" || step["n"] != float64(2) || step["of"] != float64(9) || step["label"] != "binary" {
		t.Fatalf("step = %v", step)
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &rec); err != nil {
		t.Fatal(err)
	}
	if r, _ := rec["record"].(map[string]any); rec["event"] != "record" || r["host"] != "x.example.com" {
		t.Fatalf("record = %v", rec)
	}
}

func TestHumanProgressWritesAPlainLinePerStepPhaseAndOutput(t *testing.T) {
	h := newHarness(t, "")
	on := progress(h.env, "")
	on(flow.Event{Kind: "phase", Label: "connect"})
	on(flow.Event{Kind: "phase", Label: "upload", Done: 0, Total: 10})
	on(flow.Event{Kind: "phase", Label: "upload", Done: 5, Total: 10})
	on(flow.Event{Kind: "step", N: 1, Of: 5, Label: "connect"})
	on(flow.Event{Kind: "output", Line: "hello"})
	want := "connecting...\nuploading the server...\n[1/5] connect\n    hello\n"
	if h.stdout.Len() != 0 || h.stderr.String() != want {
		t.Fatalf("stdout %q, stderr %q, want stderr %q", h.stdout, h.stderr, want)
	}
}

func TestTerminalEnvPromptsOnlyOnATerminal(t *testing.T) {
	env := TerminalEnv()
	if env.Stdin == nil || env.Stdout == nil || env.Stderr == nil || env.Now == nil {
		t.Fatalf("env = %+v", env)
	}
	if (env.ReadSecret != nil) != env.StdinTTY {
		t.Fatalf("StdinTTY = %v but ReadSecret set = %v", env.StdinTTY, env.ReadSecret != nil)
	}
}

// A credential read that fails (Ctrl-D at the prompt answers io.EOF) is a
// failed run, not a usage error.
func TestAFailedPasswordPromptIsPasswordNeeded(t *testing.T) {
	h := newHarness(t, "")
	h.onTerminal("")
	h.env.ReadSecret = func(string) (string, error) { return "", io.EOF }
	if code := h.run("check", "--host", "h", "--json"); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	got := oneObject(t, h.stdout)
	if got["code"] != "password-needed" || got["message"] != "no SSH password was entered" {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.checks) != 0 {
		t.Fatal("dialed without a password")
	}
}

func TestAFailedPassphrasePromptIsPasswordNeeded(t *testing.T) {
	h := newHarness(t, "")
	h.onTerminal("")
	h.env.ReadSecret = func(string) (string, error) { return "", io.EOF }
	p := writeKey(t, t.TempDir(), "key-phrase")
	if code := h.run("check", "--host", "h", "--key", p, "--json"); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "password-needed" {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.checks) != 0 {
		t.Fatal("dialed without the passphrase")
	}
}

// failingReader fails every read with err.
type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

func TestAStdinReadErrorIsPasswordNeeded(t *testing.T) {
	h := newHarness(t, "")
	h.env.Stdin = failingReader{errors.New("read /dev/stdin: input/output error")}
	if code := h.run("check", "--host", "h", "--password-stdin", "--json"); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "password-needed" {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.checks) != 0 {
		t.Fatal("dialed without a password")
	}
}

// Every form refusal that is not a usage error exits 1, whatever the
// error, so a command reusing formFailure never reports it as usage.
func TestFormFailureIsUsageOnlyForAUsageError(t *testing.T) {
	h := newHarness(t, "")
	if code := formFailure(h.env, true, errors.New("boom")); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "password-needed" {
		t.Fatalf("answer = %v", got)
	}
	h = newHarness(t, "")
	if code := formFailure(h.env, true, usagef("--host is required")); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
}

// `<command> --help` prints the command's synopsis and its flags on stdout
// and exits 0, running nothing.
func TestHelpPrintsTheSynopsisAndFlags(t *testing.T) {
	for _, tc := range []struct {
		args     []string
		synopsis string
		flag     string
	}{
		{[]string{"install", "--help"}, "install [ssh flags]", "-free-name"},
		{[]string{"check", "--help"}, "check [ssh flags]", "-host"},
		{[]string{"reset-2fa", "--help"}, "reset-2fa [ssh flags]", "-account"},
		{[]string{"remove", "-h"}, "remove [ssh flags]", "-confirm"},
		{[]string{"servers", "list", "--help"}, "servers list", "-json"},
	} {
		h := newHarness(t, "")
		if code := h.run(tc.args...); code != 0 {
			t.Fatalf("%v: exit = %d, want 0 (stderr %q)", tc.args, code, h.stderr)
		}
		out := h.stdout.String()
		if !strings.HasPrefix(out, "usage: hyperdrop-server-management "+tc.synopsis) || !strings.Contains(out, tc.flag) {
			t.Fatalf("%v: stdout %q", tc.args, out)
		}
		if len(h.jobs.checks)+len(h.jobs.provisions)+len(h.jobs.resets)+len(h.jobs.uninstalls)+len(h.jobs.statuses) != 0 {
			t.Fatalf("%v: help ran a job", tc.args)
		}
	}
}

// --password-stdin and --key-pass-stdin on an interactive terminal read
// through the no-echo prompt, so the typed secret is never echoed.
func TestStdinSecretsOnATerminalAreNotEchoed(t *testing.T) {
	h := newHarness(t, "echoed-password\n")
	h.onTerminal("quiet-password")
	if code := h.run("check", "--host", "h", "--password-stdin", "--json"); code != 0 {
		t.Fatalf("exit = %d, stdout %q", code, h.stdout)
	}
	if len(h.prompts) != 1 || len(h.jobs.checks) != 1 || h.jobs.checks[0].Password != "quiet-password" {
		t.Fatalf("prompts %q, checks %+v", h.prompts, h.jobs.checks)
	}

	h = newHarness(t, "echoed-phrase\n")
	h.onTerminal("quiet-phrase")
	if code := h.run("check", "--host", "h", "--key", "/k", "--key-pass-stdin", "--json"); code != 0 {
		t.Fatalf("exit = %d, stdout %q", code, h.stdout)
	}
	if len(h.prompts) != 1 || len(h.jobs.checks) != 1 || h.jobs.checks[0].KeyPassphrase != "quiet-phrase" {
		t.Fatalf("prompts %q, checks %+v", h.prompts, h.jobs.checks)
	}
}

// check says when it re-pinned a listed server's identity, and only then.
func TestCheckSaysWhenItRepinned(t *testing.T) {
	h := newHarness(t, "")
	seed(t, h, listed)
	h.jobs.status = native.Status{State: "changed", Version: "4.2.0", ServerID: "new-sid"}
	if code := h.run("check", "--ssh-agent", "--host", "203.0.113.9", "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if got := oneObject(t, h.stdout); got["repinned"] != true {
		t.Fatalf("answer = %v", got)
	}
	h.stdout.Reset()
	if code := h.run("check", "--ssh-agent", "--host", "203.0.113.9"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "recorded server identity new-sid version 4.2.0") {
		t.Fatalf("stdout = %q", h.stdout)
	}

	h = newHarness(t, "")
	if code := h.run("check", "--ssh-agent", "--host", "203.0.113.50", "--json"); code != 0 {
		t.Fatalf("unlisted: exit = %d", code)
	}
	if got := oneObject(t, h.stdout); got["repinned"] != false {
		t.Fatalf("unlisted: answer = %v", got)
	}
	h.stdout.Reset()
	h.run("check", "--ssh-agent", "--host", "203.0.113.50")
	if strings.Contains(h.stdout.String(), "recorded") {
		t.Fatalf("unlisted: stdout = %q", h.stdout)
	}
}

func TestCheckCarriesTheServerLog(t *testing.T) {
	h := newHarness(t, "")
	h.jobs.checkRes = flow.CheckResult{Uname: "Linux 6.1.0", Sudo: "root", Log: "boot\nhttp status=404\n"}
	if code := h.run("check", "--ssh-agent", "--host", "h", "--json"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if got := oneObject(t, h.stdout); got["log"] != "boot\nhttp status=404\n" {
		t.Fatalf("answer = %v", got)
	}
	h2 := newHarness(t, "")
	h2.jobs.checkRes = flow.CheckResult{Uname: "Linux 6.1.0", Sudo: "root", Log: "boot\nhttp status=404\n"}
	if code := h2.run("check", "--ssh-agent", "--host", "h"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h2.stderr)
	}
	if got := h2.stdout.String(); got != "ok: Linux 6.1.0 (sudo: root)\n\nServer log:\nboot\nhttp status=404\n" {
		t.Fatalf("stdout = %q", got)
	}
}
