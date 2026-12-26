package cli

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"hyperdrop/core/accountrule"
	"hyperdrop/core/apibase"
	"hyperdrop/servermanagement/flow"
)

const (
	testPassword = "Zq7-admin-password"
	testJoinCode = "HDJ1-join-code"
)

// installed is a finished install on its domain, signed in.
func installedOn(base string) flow.Installed {
	return flow.Installed{BaseURL: base, APIBase: "https://203.0.113.5", Username: "alice",
		Password: testPassword, Token: "tok-1", ServerID: "sid-1", Version: "4.2.0"}
}

// installHarness is a harness whose install succeeds on hd.example.com.
func installHarness(t *testing.T, stdin string) *harness {
	t.Helper()
	h := newHarness(t, stdin)
	h.jobs.installed = installedOn("https://hd.example.com")
	h.jobs.joinCode = testJoinCode
	return h
}

// fakeClock makes env.Now read a clock that the claim's pause advances,
// and answers the pauses it was asked for.
func fakeClock(t *testing.T, h *harness) *[]time.Duration {
	t.Helper()
	now := time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC)
	h.env.Now = func() time.Time { return now }
	var slept []time.Duration
	old := pause
	pause = func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		now = now.Add(d)
		return nil
	}
	t.Cleanup(func() { pause = old })
	return &slept
}

// countingReader records whether anything read it.
type countingReader struct {
	r     io.Reader
	reads int
}

func (c *countingReader) Read(p []byte) (int, error) {
	c.reads++
	return c.r.Read(p)
}

func TestInstallIsACommand(t *testing.T) {
	if _, ok := commands["install"]; !ok {
		t.Fatal("install is not registered")
	}
}

func TestInstallTakesExactlyOneDomainChoice(t *testing.T) {
	for _, args := range [][]string{
		{"install", "--host", "203.0.113.5", "--ssh-agent", "--reveal", "--json"},
		{"install", "--host", "203.0.113.5", "--ssh-agent", "--reveal", "--json", "--domain", "hd.example.com", "--free-name", "my-box"},
		{"install", "--host", "203.0.113.5", "--ssh-agent", "--reveal", "--json", "--free-name", "no"},
		{"install", "--host", "203.0.113.5", "--ssh-agent", "--reveal", "--json", "--free-name", "bad_name!"},
	} {
		h := installHarness(t, "")
		if code := h.run(args...); code != 2 {
			t.Fatalf("%v: exit = %d, want 2", args, code)
		}
		if got := oneObject(t, h.stdout); got["code"] != "usage" {
			t.Fatalf("%v: answer = %v", args, got)
		}
		if len(h.jobs.provisions) != 0 {
			t.Fatalf("%v: provisioned", args)
		}
	}
}

// With no window to open (Env.Window nil), an install whose hand-back
// would reach no terminal is refused before any credential is read.
func TestInstallWithoutAWindowRefusesWithoutRevealWhenNotATerminal(t *testing.T) {
	h := installHarness(t, "")
	stdin := &countingReader{r: strings.NewReader("ssh-password\n")}
	h.env.Stdin = stdin
	code := h.run("install", "--host", "203.0.113.5", "--password-stdin", "--domain", "hd.example.com", "--json")
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	got := oneObject(t, h.stdout)
	if got["code"] != "reveal-needed" || !strings.Contains(got["message"].(string), "--reveal") {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.provisions) != 0 {
		t.Fatalf("provisions = %d, want 0", len(h.jobs.provisions))
	}
	if stdin.reads != 0 {
		t.Fatal("the SSH password was read before the reveal gate")
	}
}

func TestInstallWithRevealPrintsTheHandBackAsJSON(t *testing.T) {
	h := installHarness(t, "ssh-password\n")
	h.jobs.installed.DNSPending = true
	code := h.run("install", "--host", "203.0.113.5", "--password-stdin", "--domain", "hd.example.com",
		"--admin-user", "alice", "--reveal", "--json")
	if code != 0 {
		t.Fatalf("exit = %d, stdout %q, stderr %q", code, h.stdout, h.stderr)
	}
	got := oneObject(t, h.stdout)
	want := map[string]any{"server": "https://hd.example.com", "adminUser": "alice", "version": "4.2.0",
		"serverID": "sid-1", "dnsPending": true, "password": testPassword, "joinCode": testJoinCode}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s = %v, want %v (answer %v)", k, got[k], v, got)
		}
	}
	if _, ok := got["freeName"]; ok {
		t.Fatalf("a --domain install answered freeName: %v", got)
	}
	f := h.jobs.provisions[0]
	if f.Host != "203.0.113.5" || f.Password != "ssh-password" || f.Domain != "hd.example.com" || f.FreeName ||
		f.AdminUser != "alice" || f.ResetAdmin {
		t.Fatalf("form = %+v", f)
	}
	if j := h.jobs.joins[0]; j != [3]string{"https://hd.example.com", "alice", testPassword} {
		t.Fatalf("join = %v", j)
	}
	if strings.Contains(h.stderr.String(), testPassword) || strings.Contains(h.stderr.String(), testJoinCode) {
		t.Fatalf("stderr holds a secret: %q", h.stderr)
	}
}

func TestInstallPassesResetAdmin(t *testing.T) {
	h := installHarness(t, "")
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com",
		"--reset-admin", "--reveal", "--json"); code != 0 {
		t.Fatalf("exit = %d, stdout %q", code, h.stdout)
	}
	if !h.jobs.provisions[0].ResetAdmin {
		t.Fatal("--reset-admin did not reach the form")
	}
}

// A new server installs updates on its own unless --no-auto-update;
// --auto-update states the default, and the two together are refused.
func TestInstallPassesAutoUpdate(t *testing.T) {
	for _, c := range []struct {
		flags []string
		want  bool
	}{
		{nil, true},
		{[]string{"--auto-update"}, true},
		{[]string{"--no-auto-update"}, false},
	} {
		h := installHarness(t, "")
		args := append([]string{"install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--reveal", "--json"}, c.flags...)
		if code := h.run(args...); code != 0 {
			t.Fatalf("%v: exit = %d, stdout %q", c.flags, code, h.stdout)
		}
		if got := h.jobs.provisions[0].AutoUpdate; got != c.want {
			t.Fatalf("%v reached the form as AutoUpdate %v, want %v", c.flags, got, c.want)
		}
	}
	h := installHarness(t, "")
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--reveal", "--json",
		"--auto-update", "--no-auto-update"); code == 0 || len(h.jobs.provisions) != 0 || !strings.Contains(h.stdout.String(), "at most one of --auto-update and --no-auto-update") {
		t.Fatalf("both flags: exit = %d, stdout %q, provisions %d; want a usage refusal", code, h.stdout, len(h.jobs.provisions))
	}
}

// A new server keeps an audit log unless --no-audit-log; --audit-log states
// the default, and the two together are refused.
func TestInstallPassesAuditLog(t *testing.T) {
	for _, c := range []struct {
		flags []string
		want  bool
	}{
		{nil, true},
		{[]string{"--audit-log"}, true},
		{[]string{"--no-audit-log"}, false},
	} {
		h := installHarness(t, "")
		args := append([]string{"install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--reveal", "--json"}, c.flags...)
		if code := h.run(args...); code != 0 {
			t.Fatalf("%v: exit = %d, stdout %q", c.flags, code, h.stdout)
		}
		if got := h.jobs.provisions[0].AuditLog; got != c.want {
			t.Fatalf("%v reached the form as AuditLog %v, want %v", c.flags, got, c.want)
		}
	}
	h := installHarness(t, "")
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--reveal", "--json",
		"--audit-log", "--no-audit-log"); code == 0 || len(h.jobs.provisions) != 0 || !strings.Contains(h.stdout.String(), "at most one of --audit-log and --no-audit-log") {
		t.Fatalf("both flags: exit = %d, stdout %q, provisions %d; want a usage refusal", code, h.stdout, len(h.jobs.provisions))
	}
}

// An install that runs as a job carries --no-audit-log in its parameters,
// and nothing there without it.
func TestAnInstallJobCarriesTheAuditLogChoice(t *testing.T) {
	for _, off := range []bool{false, true} {
		h := installHarness(t, "")
		w := windowed(h, installedState(true))
		args := []string{"install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--json"}
		if off {
			args = append(args, "--no-audit-log")
		}
		if code := h.run(args...); code != 0 {
			t.Fatalf("exit = %d, stderr %q", code, h.stderr)
		}
		if len(w.reqs) != 1 || w.reqs[0].Params.AuditLogOff != off {
			t.Fatalf("--no-audit-log %v: requests %+v", off, w.reqs)
		}
	}
}

// The hand-back ends with the audit log as the installed server reported
// it, in the one-line installer's words, whatever the install chose, and
// says nothing of it when the server did not say; the same holds for an
// install that ran as a job, from the job's result.
func TestAnInstallReportsTheAuditLogTheServerHas(t *testing.T) {
	on, off := true, false
	onText := accountrule.AuditInstalledOn + "\n    " + accountrule.AuditOffOnTheBox + "\n"
	offText := accountrule.AuditInstalledOff + "\n"
	for _, c := range []struct {
		name  string
		state *bool
		flags []string
		want  string
	}{
		{"on", &on, nil, onText},
		{"off as chosen", &off, []string{"--no-audit-log"}, offText},
		{"kept on over an off choice", &on, []string{"--no-audit-log"}, onText},
		{"kept off over an on choice", &off, nil, offText},
		{"not reported", nil, nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := installHarness(t, "")
			h.jobs.installed.AuditLog = c.state
			args := append([]string{"install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--reveal"}, c.flags...)
			if code := h.run(args...); code != 0 {
				t.Fatalf("exit = %d, stderr %q", code, h.stderr)
			}
			out := h.stdout.String()
			if c.want != "" && !strings.HasSuffix(out, c.want) {
				t.Fatalf("stdout %q does not end with %q", out, c.want)
			}
			if c.want == "" && strings.Contains(out, "audit log") {
				t.Fatalf("stdout %q names the audit log the server did not report", out)
			}

			j := installHarness(t, "")
			final := installedState(true)
			if c.state != nil {
				final.Result["auditLog"] = *c.state
			}
			windowed(j, final)
			if code := j.run(append([]string{"install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com"}, c.flags...)...); code != 0 {
				t.Fatalf("job: exit = %d, stderr %q", code, j.stderr)
			}
			out = j.stdout.String()
			if c.want != "" && !strings.HasSuffix(out, c.want) {
				t.Fatalf("job: stdout %q does not end with %q", out, c.want)
			}
			if c.want == "" && strings.Contains(out, "audit log") {
				t.Fatalf("job: stdout %q names the audit log the server did not report", out)
			}
		})
	}
}

// askOnce is a Provision that asks q once and records the answer.
func askOnce(h *harness, q flow.Question, got *flow.Answer) {
	h.jobs.provision = func(_ flow.InstallForm, _ func(flow.Event), ask func(flow.Question) flow.Answer) (flow.Installed, error) {
		*got = ask(q)
		if *got == "cancel" && q.Kind == "admin-exists" {
			return flow.Installed{}, &flow.CodedError{Code: "admin-exists", Message: "this server already holds HyperDrop data with an admin account whose password a reinstall cannot change; run the install again and choose to set a new admin password. Your shares are kept either way."}
		}
		return installedOn("https://hd.example.com"), nil
	}
}

func TestInstallAsksTheAdminExistsQuestionOnATerminal(t *testing.T) {
	changing := flow.Question{Kind: "admin-exists", Admins: []string{"alice"}, CurrentDomain: "old.example.com", DomainChanging: true}
	same := flow.Question{Kind: "admin-exists", Admins: []string{"alice"}, CurrentDomain: "hd.example.com"}
	for _, tc := range []struct {
		q     flow.Question
		stdin string
		want  flow.Answer
	}{
		{changing, "r\n", "reset"},
		{changing, "k\n", "reset-keep-domain"},
		{changing, "\n", "cancel"},
		{same, "r\n", "reset"},
		{same, "k\n", "cancel"},
		{same, "no\n", "cancel"},
	} {
		h := installHarness(t, tc.stdin)
		h.onTerminal("")
		var got flow.Answer
		askOnce(h, tc.q, &got)
		h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com")
		if got != tc.want {
			t.Fatalf("%q with DomainChanging=%v: answer %q, want %q", tc.stdin, tc.q.DomainChanging, got, tc.want)
		}
		text := h.stderr.String()
		if !strings.Contains(text, "alice") {
			t.Fatalf("the question does not name the admins: %q", text)
		}
		if tc.q.DomainChanging && (!strings.Contains(text, "old.example.com") || !strings.Contains(text, "links")) {
			t.Fatalf("the question does not say the old domain's links break: %q", text)
		}
		if !tc.q.DomainChanging && strings.Contains(text, "  k ") {
			t.Fatalf("k was offered without a domain change: %q", text)
		}
	}
}

func TestInstallCancelsTheQuestionWithoutATerminal(t *testing.T) {
	h := installHarness(t, "")
	stdin := &countingReader{r: strings.NewReader("r\n")}
	h.env.Stdin = stdin
	var got flow.Answer
	askOnce(h, flow.Question{Kind: "admin-exists", Admins: []string{"alice"}}, &got)
	code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--reveal", "--json")
	if got != "cancel" {
		t.Fatalf("answer = %q, want cancel", got)
	}
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	obj := oneObject(t, h.stdout)
	if obj["code"] != "admin-exists" || !strings.Contains(obj["message"].(string), "--reset-admin") {
		t.Fatalf("answer = %v", obj)
	}
	if stdin.reads != 0 {
		t.Fatal("stdin was read without a terminal")
	}
}

func TestInstallAsksForTheAuthenticatorCodeOnATerminal(t *testing.T) {
	h := installHarness(t, " 123456 \n")
	h.onTerminal("")
	var got flow.Answer
	askOnce(h, flow.Question{Kind: "totp", Account: "alice"}, &got)
	h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com")
	if got != "code:123456" {
		t.Fatalf("answer = %q", got)
	}
	if !strings.Contains(h.stderr.String(), "Authenticator code for alice: ") {
		t.Fatalf("stderr = %q", h.stderr)
	}

	// A question that names no account names none, never a literal "admin".
	h = installHarness(t, "123456\n")
	h.onTerminal("")
	askOnce(h, flow.Question{Kind: "totp"}, &got)
	h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com")
	if !strings.Contains(h.stderr.String(), "Authenticator code: ") || strings.Contains(h.stderr.String(), "admin") {
		t.Fatalf("stderr = %q", h.stderr)
	}

	h = installHarness(t, "123456\n")
	askOnce(h, flow.Question{Kind: "totp"}, &got)
	h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--reveal")
	if got != "cancel" {
		t.Fatalf("without a terminal: answer = %q, want cancel", got)
	}
}

// pending is a claim awaiting approval at url.
func pending(url string, expires time.Time) flow.Claim {
	return flow.Claim{FQDN: "my-box.hyperdrop.link", ApprovalURL: url, ApprovalExpires: expires}
}

// freeNameHarness is a harness whose install succeeds on the box's
// address, the free name still unclaimed.
func freeNameHarness(t *testing.T) *harness {
	t.Helper()
	h := installHarness(t, "")
	h.jobs.installed = installedOn("https://203.0.113.5")
	return h
}

func TestAFreeNameInstallWaitsForApproval(t *testing.T) {
	h := freeNameHarness(t)
	slept := fakeClock(t, h)
	start := h.env.Now()
	const url = "https://names.example/approve/abc"
	h.jobs.claims = []flow.Claim{
		pending(url, start.Add(10*time.Minute)),
		pending(url, start.Add(10*time.Minute)),
		{Configured: true, FQDN: "my-box.hyperdrop.link"},
	}
	code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--free-name", "  My-Box ", "--reveal", "--json")
	if code != 0 {
		t.Fatalf("exit = %d, stdout %q, stderr %q", code, h.stdout, h.stderr)
	}
	if f := h.jobs.provisions[0]; f.Domain != "my-box.hyperdrop.link" || !f.FreeName {
		t.Fatalf("form = %+v", f)
	}
	if len(h.jobs.claimNames) != 3 || h.jobs.claimNames[0] != "my-box" {
		t.Fatalf("claims = %v", h.jobs.claimNames)
	}
	if len(*slept) != 2 || (*slept)[0] != 10*time.Second || (*slept)[1] != 10*time.Second {
		t.Fatalf("pauses = %v", *slept)
	}
	if n := strings.Count(h.stderr.String(), "Approve this server for my-box.hyperdrop.link: "+url); n != 1 {
		t.Fatalf("the approval URL was printed %d times: %q", n, h.stderr)
	}
	got := oneObject(t, h.stdout)
	if got["server"] != "https://my-box.hyperdrop.link" {
		t.Fatalf("server = %v", got["server"])
	}
	fn, _ := got["freeName"].(map[string]any)
	if fn["fqdn"] != "my-box.hyperdrop.link" || fn["claimed"] != true {
		t.Fatalf("freeName = %v", got["freeName"])
	}
	if j := h.jobs.joins[0]; j[0] != "https://my-box.hyperdrop.link" {
		t.Fatalf("join code server = %q", j[0])
	}
}

// An account whose claim needs a fresh authenticator code is asked for it on
// the terminal; a poll of the claim the server waits on asks for none.
func TestAFreeNameClaimAsksForTheAuthenticatorCodeOnATerminal(t *testing.T) {
	h := installHarness(t, "654321\n")
	h.jobs.installed = installedOn("https://203.0.113.5")
	h.onTerminal("")
	fakeClock(t, h)
	const url = "https://names.example/approve/abc"
	polls := 0
	h.jobs.claimFn = func(code string) (flow.Claim, error) {
		switch {
		case code == "654321":
			return pending(url, time.Time{}), nil
		case code != "":
			return flow.Claim{}, &flow.CodedError{Code: "totp-invalid", Message: "wrong"}
		case polls == 0:
			polls++
			return flow.Claim{}, &flow.CodedError{Code: "totp-required", Message: "Enter a new code from the authenticator app."}
		case polls == 1:
			polls++
			return pending(url, time.Time{}), nil
		}
		return flow.Claim{Configured: true, FQDN: "my-box.hyperdrop.link"}, nil
	}
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--free-name", "my-box"); code != 0 {
		t.Fatalf("exit = %d, stdout %q, stderr %q", code, h.stdout, h.stderr)
	}
	if !slices.Equal(h.jobs.claimCodes, []string{"", "654321", "", ""}) {
		t.Fatalf("claim codes = %q", h.jobs.claimCodes)
	}
	if !strings.Contains(h.stderr.String(), "Claiming the free name needs a fresh authenticator code") {
		t.Fatalf("stderr = %q", h.stderr)
	}
}

func TestAnUnapprovedFreeNameStopsAtTheDeadline(t *testing.T) {
	h := freeNameHarness(t)
	slept := fakeClock(t, h)
	h.jobs.claims = []flow.Claim{pending("https://names.example/approve/abc", h.env.Now().Add(30*time.Second))}
	code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--free-name", "my-box", "--reveal")
	if code != 0 {
		t.Fatalf("exit = %d, stdout %q, stderr %q", code, h.stdout, h.stderr)
	}
	if len(h.jobs.claimNames) != 4 || len(*slept) != 3 {
		t.Fatalf("claims = %d, pauses = %d, want 4 and 3", len(h.jobs.claimNames), len(*slept))
	}
	out := h.stdout.String()
	if !strings.Contains(out, "my-box.hyperdrop.link") || !strings.Contains(out, "not claimed") {
		t.Fatalf("the hand-back does not say the name is unclaimed: %q", out)
	}
	if !strings.Contains(out, testPassword) || !strings.Contains(out, "https://203.0.113.5") {
		t.Fatalf("the hand-back is incomplete: %q", out)
	}
}

func TestAFreeNameWithoutAnExpiryWaitsFifteenMinutes(t *testing.T) {
	h := freeNameHarness(t)
	slept := fakeClock(t, h)
	h.jobs.claims = []flow.Claim{pending("https://names.example/approve/abc", time.Time{})}
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--free-name", "my-box", "--reveal", "--json"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	var total time.Duration
	for _, d := range *slept {
		total += d
	}
	if total != 15*time.Minute {
		t.Fatalf("waited %v, want 15m", total)
	}
	fn, _ := oneObject(t, h.stdout)["freeName"].(map[string]any)
	if fn["claimed"] != false {
		t.Fatalf("freeName = %v", fn)
	}
}

func TestATakenFreeNameFails(t *testing.T) {
	h := freeNameHarness(t)
	fakeClock(t, h)
	h.jobs.claims = []flow.Claim{{Taken: true}}
	code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--free-name", "my-box", "--reveal", "--json")
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	got := oneObject(t, h.stdout)
	if got["code"] != "name-taken" || !strings.Contains(got["message"].(string), "my-box.hyperdrop.link") {
		t.Fatalf("answer = %v", got)
	}
	// The server is installed all the same, so its password is handed back.
	if got["password"] != testPassword {
		t.Fatalf("the admin password was lost: %v", got)
	}
}

func TestASignInFailureStillHandsBackThePassword(t *testing.T) {
	const sentence = "the server is installed, but Server Management could not sign in to it"
	h := freeNameHarness(t)
	h.onTerminal("")
	h.jobs.installed = flow.Installed{BaseURL: "https://203.0.113.5", APIBase: "https://203.0.113.5", Username: "alice", Password: testPassword}
	h.jobs.provisionErr = &flow.CodedError{Code: "signin-failed", Message: sentence}
	code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--free-name", "my-box")
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(h.stdout.String(), testPassword) || !strings.Contains(h.stdout.String(), testJoinCode) {
		t.Fatalf("the hand-back is missing: %q", h.stdout)
	}
	if !strings.Contains(h.stderr.String(), sentence) {
		t.Fatalf("stderr does not carry the sentence: %q", h.stderr)
	}
	if len(h.jobs.claimNames) != 0 {
		t.Fatal("claimed a name without a sign-in")
	}

	h = freeNameHarness(t)
	h.jobs.installed = flow.Installed{BaseURL: "https://203.0.113.5", Username: "alice", Password: testPassword}
	h.jobs.provisionErr = &flow.CodedError{Code: "signin-failed", Message: sentence}
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--reveal", "--json"); code != 1 {
		t.Fatalf("json: exit = %d, want 1", code)
	}
	got := oneObject(t, h.stdout)
	if got["code"] != "signin-failed" || got["message"] != sentence || got["password"] != testPassword || got["joinCode"] != testJoinCode {
		t.Fatalf("answer = %v", got)
	}
}

func TestAFailedInstallIsInstallFailed(t *testing.T) {
	h := installHarness(t, "")
	h.jobs.provisionErr = errors.New("ssh: handshake failed")
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--reveal", "--json"); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "install-failed" {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.joins) != 0 {
		t.Fatal("made a join code for a failed install")
	}
}

func TestTheInstallSignsOutAfterTheJoinCode(t *testing.T) {
	h := installHarness(t, "")
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--reveal", "--json"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if got := strings.Join(h.jobs.calls, " "); got != "provision joincode signout" {
		t.Fatalf("calls = %q", got)
	}
	if h.jobs.signOuts[0].Token != "tok-1" {
		t.Fatalf("signed out %+v", h.jobs.signOuts[0])
	}

	h = installHarness(t, "")
	h.jobs.signOutErr = errors.New("connection refused")
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--reveal", "--json"); code != 0 {
		t.Fatalf("a failed sign-out: exit = %d, want 0", code)
	}
	if !strings.Contains(h.stderr.String(), "warning: ") || !strings.Contains(h.stderr.String(), "connection refused") {
		t.Fatalf("stderr = %q", h.stderr)
	}
	oneObject(t, h.stdout)
}

func TestNothingSecretOnStdoutWithoutReveal(t *testing.T) {
	h := installHarness(t, "")
	h.onTerminal("")
	h.jobs.provision = func(_ flow.InstallForm, onEvent func(flow.Event), _ func(flow.Question) flow.Answer) (flow.Installed, error) {
		onEvent(flow.Event{Kind: "step", N: 1, Of: 5, Label: "preflight"})
		onEvent(flow.Event{Kind: "output", Line: "installing"})
		return installedOn("https://hd.example.com"), nil
	}
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	out := h.stdout.String()
	if strings.Count(out, testPassword) != 1 || strings.Count(out, testJoinCode) != 1 {
		t.Fatalf("stdout = %q", out)
	}
	block, _, found := strings.Cut(out, "Open the join link")
	if !found || !strings.Contains(block, "Admin password: ") || !strings.Contains(block, testPassword) {
		t.Fatalf("the password is outside the hand-back block: %q", out)
	}
	if !strings.Contains(out, "Open the join link in HyperDrop Desktop, or sign in with the server address, login and password above. It asks you to turn on two-factor.") {
		t.Fatalf("no next step: %q", out)
	}
	if s := h.stderr.String(); strings.Contains(s, testPassword) || strings.Contains(s, testJoinCode) {
		t.Fatalf("stderr holds a secret: %q", s)
	}

	h = installHarness(t, "")
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--json"); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if len(h.jobs.provisions) != 0 || strings.Contains(h.stdout.String(), testPassword) {
		t.Fatalf("a run without reveal reached Provision: stdout %q", h.stdout)
	}
}

func TestAPendingDNSIsSaidInTheHandBack(t *testing.T) {
	h := installHarness(t, "")
	h.jobs.installed.DNSPending = true
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--domain", "hd.example.com", "--reveal"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(h.stdout.String(), "DNS") {
		t.Fatalf("stdout = %q", h.stdout)
	}
}

func TestTheApprovalDeadlineNeverMoves(t *testing.T) {
	h := freeNameHarness(t)
	slept := fakeClock(t, h)
	start := h.env.Now()
	first := pending("https://names.example/approve/first", start.Add(30*time.Second))
	// Once the first link expires the names service mints another, with a
	// later expiry; the run still stops at the first deadline.
	h.jobs.claims = []flow.Claim{first, first, first,
		pending("https://names.example/approve/second", start.Add(30*time.Second+10*time.Minute))}
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--free-name", "my-box", "--reveal", "--json"); code != 0 {
		t.Fatalf("exit = %d, stdout %q, stderr %q", code, h.stdout, h.stderr)
	}
	if len(h.jobs.claimNames) != 4 || len(*slept) != 3 {
		t.Fatalf("claims = %d, pauses = %d, want 4 and 3", len(h.jobs.claimNames), len(*slept))
	}
	fn, _ := oneObject(t, h.stdout)["freeName"].(map[string]any)
	if fn["claimed"] != false {
		t.Fatalf("freeName = %v", fn)
	}
}

func TestAnInterruptedApprovalWaitStillHandsBackAndSignsOut(t *testing.T) {
	for _, jsonMode := range []bool{true, false} {
		h := freeNameHarness(t)
		fakeClock(t, h)
		ctx, cancel := context.WithCancel(context.Background())
		pause = func(ctx context.Context, _ time.Duration) error {
			cancel()
			return ctx.Err()
		}
		h.jobs.claims = []flow.Claim{pending("https://names.example/approve/abc", time.Time{})}
		args := []string{"install", "--host", "203.0.113.5", "--ssh-agent", "--free-name", "my-box", "--reveal"}
		if jsonMode {
			args = append(args, "--json")
		}
		code := Run(ctx, h.jobs, h.list, h.env, args)
		if code != 1 {
			t.Fatalf("json=%v: exit = %d, want 1", jsonMode, code)
		}
		if len(h.jobs.signOutCtxErrs) != 1 || h.jobs.signOutCtxErrs[0] != nil {
			t.Fatalf("json=%v: signed out on %v, want one live context", jsonMode, h.jobs.signOutCtxErrs)
		}
		if strings.Contains(h.stderr.String(), "context canceled") || strings.Contains(h.stdout.String(), "in time") {
			t.Fatalf("json=%v: the interruption reads as another failure: stdout %q, stderr %q", jsonMode, h.stdout, h.stderr)
		}
		if jsonMode {
			got := oneObject(t, h.stdout)
			if got["code"] != "interrupted" || got["password"] != testPassword || got["joinCode"] != testJoinCode {
				t.Fatalf("answer = %v", got)
			}
			continue
		}
		if !strings.Contains(h.stdout.String(), testPassword) || !strings.Contains(h.stderr.String(), "interrupted") {
			t.Fatalf("stdout %q, stderr %q", h.stdout, h.stderr)
		}
	}
}

// A broken SSH line is a usage error even where the reveal gate would
// refuse: the flags are checked first.
func TestInstallValidatesItsSSHFlagsBeforeTheRevealGate(t *testing.T) {
	for _, args := range [][]string{
		{"install", "--domain", "hd.example.com", "--json"},
		{"install", "--host", "203.0.113.5", "--key", "/k", "--ssh-agent", "--domain", "hd.example.com", "--json"},
	} {
		h := installHarness(t, "")
		if code := h.run(args...); code != 2 {
			t.Fatalf("%v: exit = %d, want 2", args, code)
		}
		if got := oneObject(t, h.stdout); got["code"] != "usage" {
			t.Fatalf("%v: answer = %v", args, got)
		}
	}
}

// A claim that fails is the run's failure, under the claim error's code or
// claim-failed, and the hand-back still carries the admin password.
func TestAFailedClaimFailsWithItsCode(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
	}{
		{errors.New("names service unreachable"), "claim-failed"},
		{&flow.CodedError{Code: "name-permanent", Message: "that name is held for good"}, "name-permanent"},
		{&apibase.HTTPError{Status: 409, Code: "name-permanent", Message: "that name is held for good"}, "name-permanent"},
	} {
		h := freeNameHarness(t)
		fakeClock(t, h)
		h.jobs.claimErr = tc.err
		code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--free-name", "my-box", "--reveal", "--json")
		if code != 1 {
			t.Fatalf("%v: exit = %d, want 1", tc.err, code)
		}
		got := oneObject(t, h.stdout)
		msg, _ := got["message"].(string)
		if got["code"] != tc.code || !strings.Contains(msg, "my-box.hyperdrop.link") || !strings.Contains(msg, tc.err.Error()) {
			t.Fatalf("%v: answer = %v", tc.err, got)
		}
		if got["password"] != testPassword || got["joinCode"] != testJoinCode {
			t.Fatalf("%v: the hand-back was lost: %v", tc.err, got)
		}
	}

	h := freeNameHarness(t)
	fakeClock(t, h)
	h.jobs.claimErr = errors.New("names service unreachable")
	if code := h.run("install", "--host", "203.0.113.5", "--ssh-agent", "--free-name", "my-box", "--reveal"); code != 1 {
		t.Fatalf("human: exit = %d, want 1", code)
	}
	if !strings.Contains(h.stdout.String(), testPassword) || !strings.Contains(h.stderr.String(), "error: could not claim my-box.hyperdrop.link") {
		t.Fatalf("human: stdout %q, stderr %q", h.stdout, h.stderr)
	}
}
