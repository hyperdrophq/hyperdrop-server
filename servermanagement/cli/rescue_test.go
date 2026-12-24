package cli

import (
	"strings"
	"testing"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/jobs"
	"hyperdrop/servermanagement/native"
)

const newPW = "kettle-orbit-7"

func rescueHarness(t *testing.T) *harness {
	h := newHarness(t, "")
	h.jobs.accountList = flow.AccountList{Version: "1.6.3", ServerID: "9fd50944021c8ecb", Accounts: []flow.RescueAccount{
		{Name: "alice", Role: "admin", Standing: "active", TwoFactor: "on"},
		{Name: "carol", Role: "user", Standing: "suspended", TwoFactor: "off"},
	}}
	h.jobs.rescueRes = flow.RescueResult{Account: flow.RescueAccount{Name: "alice", Role: "admin", Standing: "active", TwoFactor: "on"},
		Version: "1.6.3", PasswordSet: true, TwoFactorCleared: true}
	return h
}

// typing makes stdin a terminal whose no-echo prompt answers each of
// answers in turn.
func (h *harness) typing(answers ...string) {
	h.env.StdinTTY = true
	h.env.ReadSecret = func(prompt string) (string, error) {
		h.prompts = append(h.prompts, prompt)
		a := answers[0]
		if len(answers) > 1 {
			answers = answers[1:]
		}
		return a, nil
	}
}

func TestRescueListPrintsEveryAccountAndChangesNothing(t *testing.T) {
	h := rescueHarness(t)
	if code := h.run("rescue", "--ssh-agent", "--host", "h", "--list", "--json"); code != 0 {
		t.Fatalf("exit = %d, stdout %q, stderr %q", code, h.stdout, h.stderr)
	}
	got := oneObject(t, h.stdout)
	if got["serverVersion"] != "1.6.3" || len(got["accounts"].([]any)) != 2 {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.rescues) != 0 {
		t.Fatal("--list changed something")
	}

	h = rescueHarness(t)
	if code := h.run("rescue", "--ssh-agent", "--host", "h", "--list"); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if out := h.stdout.String(); !strings.Contains(out, "alice · administrator · can sign in · two-factor on") ||
		!strings.Contains(out, "carol · user · suspended · two-factor off") {
		t.Fatalf("stdout = %q", out)
	}
}

func TestRescueUsage(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"--list", "--account", "alice"},
		{"--account", "alice"},
		{"--account", "alice;reboot", "--clear-2fa"},
		{"--set-password"},
		{"--account", "alice", "--clear-2fa", "--new-password", "x"},
	} {
		h := rescueHarness(t)
		full := append([]string{"rescue", "--ssh-agent", "--host", "h", "--json"}, args...)
		if code := h.run(full...); code != 2 {
			t.Fatalf("%v: exit = %d, want 2", args, code)
		}
		if len(h.jobs.rescues)+len(h.jobs.listForms) != 0 {
			t.Fatalf("%v dialled", args)
		}
	}
}

// The new password is typed twice at the no-echo prompt and never echoed
// into the answer.
func TestRescueReadsTheNewPasswordTwice(t *testing.T) {
	h := rescueHarness(t)
	h.typing(newPW, newPW)
	if code := h.run("rescue", "--ssh-agent", "--host", "h", "--account", "alice", "--set-password", "--clear-2fa", "--json"); code != 0 {
		t.Fatalf("exit = %d, stdout %q, stderr %q", code, h.stdout, h.stderr)
	}
	if len(h.prompts) != 2 || !strings.Contains(h.prompts[0], "New password for alice") || !strings.Contains(h.prompts[1], "again") {
		t.Fatalf("prompts = %v", h.prompts)
	}
	if r := h.jobs.rescues[0]; r != (flow.RescueRequest{Account: "alice", NewPassword: newPW, ClearTwoFactor: true}) {
		t.Fatalf("rescue = %+v", r)
	}
	got := oneObject(t, h.stdout)
	want := map[string]any{"account": "alice", "role": "admin", "passwordSet": true, "twoFactorCleared": true,
		"serverVersion": "1.6.3", "othersHidden": false}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("answer = %v", got)
		}
	}
	if strings.Contains(h.stdout.String()+h.stderr.String(), newPW) {
		t.Fatal("the new password was printed")
	}

	// Two that differ, or a short one, are refused before anything dials.
	for _, typed := range [][]string{{newPW, newPW + "x"}, {"short", "short"}} {
		h = rescueHarness(t)
		h.typing(typed...)
		if code := h.run("rescue", "--ssh-agent", "--host", "h", "--account", "alice", "--set-password", "--json"); code != 1 {
			t.Fatalf("%v: exit = %d", typed, code)
		}
		if got := oneObject(t, h.stdout); got["code"] != "password-needed" || len(h.jobs.rescues) != 0 {
			t.Fatalf("%v: answer = %v", typed, got)
		}
	}
}

// Turning two-factor off alone needs no prompt.
func TestRescueClearsTwoFactorWithoutAPrompt(t *testing.T) {
	h := rescueHarness(t)
	h.jobs.rescueRes.PasswordSet = false
	if code := h.run("rescue", "--ssh-agent", "--host", "h", "--account", "alice", "--clear-2fa"); code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, h.stderr)
	}
	if want := "Two-factor is off for alice: sign in with just the password, then set up a fresh second factor.\n"; h.stdout.String() != want {
		t.Fatalf("stdout = %q", h.stdout)
	}
	if r := h.jobs.rescues[0]; r.NewPassword != "" || !r.ClearTwoFactor {
		t.Fatalf("rescue = %+v", r)
	}
}

// With no terminal for the new password, or for the SSH secret, the rescue
// runs as a job whose window asks for both and for the confirmation.
func TestRescueWithoutATerminalRunsAJobInTheWindow(t *testing.T) {
	final := jobs.State{Kind: jobs.KindRescueAccount, Status: jobs.StatusDone, Result: map[string]any{
		"account": "alice", "role": "admin", "passwordSet": true, "twoFactorCleared": false, "serverVersion": "1.6.3", "othersHidden": false}}
	for _, args := range [][]string{
		{"--ssh-agent", "--set-password"},
		{"--set-password", "--clear-2fa"},
	} {
		h := rescueHarness(t)
		w := windowed(h, final)
		full := append([]string{"rescue", "--host", "h", "--account", "alice", "--json"}, args...)
		if code := h.run(full...); code != 0 {
			t.Fatalf("%v: exit = %d, stdout %q", args, code, h.stdout)
		}
		if got := oneObject(t, h.stdout); got["passwordSet"] != true || got["account"] != "alice" {
			t.Fatalf("%v: answer = %v", args, got)
		}
		r := w.reqs[0]
		if r.Kind != jobs.KindRescueAccount || r.Params.Account != "alice" || !r.Params.SetPassword ||
			r.Agent != "hyperdrop-server-management rescue" || r.Target.Password != "" {
			t.Fatalf("%v: request = %+v", args, r)
		}
		if len(h.jobs.rescues) != 0 {
			t.Fatalf("%v: rescued without the job", args)
		}
	}
}

// A changed listed server is refused before anything is read or dialled.
func TestRescueRefusesAChangedServer(t *testing.T) {
	h := rescueHarness(t)
	seed(t, h, listed)
	h.jobs.status = native.Status{State: "changed", ServerID: "new-sid"}
	if code := h.run("rescue", "--ssh-agent", "--host", "203.0.113.9", "--account", "alice", "--clear-2fa", "--json"); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if got := oneObject(t, h.stdout); got["code"] != "server-changed" {
		t.Fatalf("answer = %v", got)
	}
	if len(h.jobs.rescues) != 0 {
		t.Fatal("rescued a changed server")
	}
}
