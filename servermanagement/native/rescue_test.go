package native

import (
	"context"
	"errors"
	"strings"
	"testing"

	"hyperdrop/core/provision"
	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/servers"
)

// The identity both modules pin (core/provision's fixed vector): secret
// bytes 0x01..0x20.
const (
	rescueSecretB64 = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
	rescueServerID  = "9fd50944021c8ecb"
)

// rescueBox answers an account rescue's commands as a 1.6.3 box would:
// edit is the edit step's exit and lines.
type rescueBox struct {
	cmds     []string
	uploads  map[string][]byte
	version  string
	editExit int
	edit     []string
}

func (b *rescueBox) Upload(data []byte, p string) error {
	if b.uploads == nil {
		b.uploads = map[string][]byte{}
	}
	b.uploads[p] = data
	return nil
}

func (b *rescueBox) Execute(cmd string, onLine func(string)) (int, error) {
	b.cmds = append(b.cmds, cmd)
	lines, exit := []string(nil), 0
	switch {
	case strings.Contains(cmd, "command -v systemctl"):
		lines = []string{"RESCUE-VERSION:" + b.version, "RESCUE-SECRET:" + rescueSecretB64, "RESET-SECRET:" + rescueSecretB64}
	case strings.Contains(cmd, "mktemp -d /tmp/hyperdrop-rescue."):
		lines = []string{"/tmp/hyperdrop-rescue.Zz9"}
	case strings.Contains(cmd, "trap cleanup EXIT"):
		lines, exit = b.edit, b.editExit
	case strings.Contains(cmd, " accounts"):
		lines = []string{"alice\tadmin\tactive\ton", "bob\tuser\tactive\toff"}
	case strings.Contains(cmd, "is-active"):
		lines = []string{"RESET-ACTIVE"}
	case strings.Contains(cmd, "reset2fa "):
		lines = []string{"RESET2FA-DONE"}
	}
	for _, l := range lines {
		onLine(l)
	}
	return exit, nil
}

func (b *rescueBox) Close() {}

type rescueDialer struct{ b *rescueBox }

func (d rescueDialer) Connect(string, int, string, provision.Auth) (provision.Session, error) {
	return d.b, nil
}

func rescueActions(t *testing.T, b *rescueBox, rowServerID string) *Actions {
	t.Helper()
	a := New(t.TempDir(), t.TempDir(), 9)
	a.Dial = func(*provision.HostKeys) provision.Dialer { return rescueDialer{b} }
	if rowServerID != "" {
		if err := a.Servers.Update(func([]servers.Row) ([]servers.Row, error) {
			return []servers.Row{{ID: "abc123", Host: "203.0.113.9", Port: 22, User: "root", Auth: "agent",
				ServerID: rowServerID, State: "installed"}}, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	return a
}

func rescueForm() flow.ConnectForm {
	return flow.ConnectForm{Host: "203.0.113.9", Port: 22, User: "root", Auth: "agent"}
}

func (b *rescueBox) stopped() bool {
	for _, c := range b.cmds {
		if strings.Contains(c, "systemctl stop") {
			return true
		}
	}
	return false
}

// A listed box answering with another identity than its row records is
// refused before anything stops, by the two-factor reset and the rescue
// alike, and the rescue's list refuses it too.
func TestTheRescueAndTheResetAreHeldToTheListedIdentity(t *testing.T) {
	b := &rescueBox{version: "1.6.3"}
	a := rescueActions(t, b, "1111111111111111")
	var ce *flow.CodedError
	if _, err := a.ResetSecondFactor(context.Background(), rescueForm(), "alice", func(flow.Event) {}); !errors.As(err, &ce) || ce.Code != "server-changed" {
		t.Fatalf("ResetSecondFactor = %v, want server-changed", err)
	}
	if _, err := a.ListAccounts(context.Background(), rescueForm(), func(flow.Event) {}); !errors.As(err, &ce) || ce.Code != "server-changed" {
		t.Fatalf("ListAccounts = %v, want server-changed", err)
	}
	_, err := a.RescueAccount(context.Background(), rescueForm(), flow.RescueRequest{Account: "bob", ClearTwoFactor: true}, func(flow.Event) {})
	if !errors.As(err, &ce) || ce.Code != "server-changed" {
		t.Fatalf("RescueAccount = %v, want server-changed", err)
	}
	if b.stopped() {
		t.Fatalf("stopped a server that failed the identity check: %v", b.cmds)
	}
}

func TestListAccountsAndRescue(t *testing.T) {
	b := &rescueBox{version: "1.6.3", edit: []string{"RESCUE-PASSWORD-SET", "RESET2FA-DONE", "RESCUE-DONE"}}
	a := rescueActions(t, b, rescueServerID)
	var steps []flow.Event
	list, err := a.ListAccounts(context.Background(), rescueForm(), func(e flow.Event) { steps = append(steps, e) })
	if err != nil {
		t.Fatal(err)
	}
	if list.Version != "1.6.3" || list.ServerID != rescueServerID || list.AdminsOnly || list.Note != "" || len(list.Accounts) != 2 {
		t.Fatalf("list = %+v", list)
	}
	if len(steps) != 2 || steps[1].Label != "check" || steps[1].Of != 2 {
		t.Fatalf("steps = %+v", steps)
	}
	steps = nil
	res, err := a.RescueAccount(context.Background(), rescueForm(),
		flow.RescueRequest{Account: "bob", NewPassword: "kettle-orbit-7", ClearTwoFactor: true, ExpectServerID: list.ServerID},
		func(e flow.Event) { steps = append(steps, e) })
	if err != nil {
		t.Fatal(err)
	}
	if !res.PasswordSet || !res.TwoFactorCleared || res.Account.Role != "user" || len(steps) != 6 {
		t.Fatalf("res = %+v, steps = %+v", res, steps)
	}
	for _, c := range b.cmds {
		if strings.Contains(c, "kettle-orbit-7") {
			t.Fatalf("a command carries the password: %q", c)
		}
	}
}

func TestBelowAccountRescueSinceTheListSaysAdminsOnly(t *testing.T) {
	b := &rescueBox{version: "1.4.0"}
	a := rescueActions(t, b, "")
	list, err := a.ListAccounts(context.Background(), rescueForm(), func(flow.Event) {})
	if err != nil {
		t.Fatal(err)
	}
	if !list.AdminsOnly || !strings.Contains(list.Note, "This server (1.4.0) lists administrators only") {
		t.Fatalf("list = %+v", list)
	}
	_, err = a.RescueAccount(context.Background(), rescueForm(), flow.RescueRequest{Account: "bob", NewPassword: "kettle-orbit-7"}, func(flow.Event) {})
	var ce *flow.CodedError
	if !errors.As(err, &ce) || ce.Code != "admins-only" {
		t.Fatalf("RescueAccount = %v, want admins-only", err)
	}
}

func TestTheServersPasswordRefusalKeepsItsCode(t *testing.T) {
	b := &rescueBox{version: "1.6.3", editExit: 5, edit: []string{"setpassword: password-common: this password is too common, choose another"}}
	a := rescueActions(t, b, "")
	_, err := a.RescueAccount(context.Background(), rescueForm(), flow.RescueRequest{Account: "bob", NewPassword: "password1"}, func(flow.Event) {})
	var ce *flow.CodedError
	if !errors.As(err, &ce) || ce.Code != "password-common" {
		t.Fatalf("RescueAccount = %v, want password-common", err)
	}
}

func TestTheRescuesNewRefusalsKeepTheirCodes(t *testing.T) {
	for code, edit := range map[string]struct {
		exit int
		line string
	}{"version-changed": {6, "RESCUE-VERSION-CHANGED"}, "server-updating": {7, "RESCUE-UPDATING"}} {
		b := &rescueBox{version: "1.6.3", editExit: edit.exit, edit: []string{edit.line}}
		a := rescueActions(t, b, "")
		_, err := a.RescueAccount(context.Background(), rescueForm(), flow.RescueRequest{Account: "bob", ClearTwoFactor: true}, func(flow.Event) {})
		var ce *flow.CodedError
		if !errors.As(err, &ce) || ce.Code != code {
			t.Fatalf("%s: err = %v", code, err)
		}
	}
}
