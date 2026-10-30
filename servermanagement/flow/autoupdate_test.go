package flow

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// toUpdates opens the automatic-update flow from row aaa111 of the list.
func toUpdates(t *testing.T, fk *fake, rec *recorder) *Flow {
	t.Helper()
	f := toList(t, fk, listFake(), rec)
	f.Act(context.Background(), Input{Action: "row-updates:aaa111"})
	if s := rec.last(); s.Screen != "updates-how" || s.Flow != string(Updates) {
		t.Fatalf("screen %q flow %q", s.Screen, s.Flow)
	}
	return f
}

func (f *fake) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// Signed in as an administrator: the row prefills the address and the
// account, a code the server wants lands on the code field, the switch is
// read, saved, and the sign-in is signed out right after.
func TestAutomaticUpdatesSignedInAsAnAdministrator(t *testing.T) {
	fk := &fake{adminIn: Installed{BaseURL: "https://share.example.com", Username: "admin", Token: "tok"},
		auto: AutoUpdateState{On: false}}
	rec := &recorder{}
	f := toUpdates(t, fk, rec)
	s := rec.last()
	if how := field(s, "how"); how.Value != "admin" || len(how.Options) != 2 || !hasAction(s, "back") {
		t.Fatalf("how %+v actions %+v", how, s.Actions)
	}
	if !strings.Contains(s.Title, "share.example.com") || railItem(s, "updates-how").State != "current" {
		t.Fatalf("title %q rail %+v", s.Title, s.Panel.Steps)
	}
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"how": "admin"}})
	s = rec.last()
	if s.Screen != "updates-signin" || field(s, "server").Value != "https://share.example.com" || field(s, "user").Value != "admin" ||
		field(s, "password").Kind != KindSecret || railItem(s, "updates-access").State != "current" {
		t.Fatalf("%q %+v", s.Screen, s.Fields)
	}
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": "https://share.example.com", "user": "admin"}})
	if s := rec.last(); field(s, "password").Error == "" || slices.Contains(fk.callList(), "adminsignin https://share.example.com admin") {
		t.Fatalf("an empty password signed in: %+v", s.Fields)
	}

	fk.adminErr = &CodedError{Code: "totp-required", Message: "enter the code"}
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": "share.example.com", "user": "admin", "password": "pw"}})
	if s := rec.last(); s.Screen != "updates-signin" || field(s, "code").Error != "enter the code" {
		t.Fatalf("%q %+v", s.Screen, s.Fields)
	}
	if calls := fk.callList(); calls[len(calls)-1] != "adminsignin https://share.example.com admin" {
		t.Fatalf("a typed address without a scheme was not given https: %v", calls)
	}
	if got := fk.adminExpect[len(fk.adminExpect)-1]; got != "s1" {
		t.Fatalf("the sign-in is held to %q, not the identity row aaa111 recorded", got)
	}
	fk.adminErr = &CodedError{Code: "not-admin", Message: "bob is not an administrator"}
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": "share.example.com", "user": "bob", "password": "pw"}})
	if s := rec.last(); field(s, "user").Error != "bob is not an administrator" {
		t.Fatalf("%+v", s.Fields)
	}

	fk.adminErr = nil
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": "share.example.com", "user": "admin", "password": "pw", "code": " 123456 "}})
	s = rec.last()
	if s.Screen != "updates-set" || field(s, "current").Value != "Automatic updates are off now." || field(s, "autoUpdate").Value != "off" {
		t.Fatalf("%q %+v", s.Screen, s.Fields)
	}
	if fk.adminCodes[len(fk.adminCodes)-1] != "123456" {
		t.Fatalf("codes %q", fk.adminCodes)
	}
	f.Act(context.Background(), Input{Action: "save", Values: map[string]string{"autoUpdate": "on"}})
	s = rec.last()
	if s.Screen != "updates-done" || s.Title != "Automatic updates are on" || !slices.Equal(fk.autoSets, []bool{true}) {
		t.Fatalf("%q %q sets %v", s.Screen, s.Title, fk.autoSets)
	}
	calls := fk.callList()
	if i := slices.Index(calls, "signout @tok"); i < 0 || i < slices.Index(calls, "autoupdate-admin @tok") {
		t.Fatalf("the sign-in was not signed out after the save: %v", calls)
	}
	f.Act(context.Background(), Input{Action: "finish"})
	if s := rec.last(); s.Screen != "servers" {
		t.Fatalf("finish went to %q", s.Screen)
	}
	if n := strings.Count(strings.Join(fk.callList(), "\n"), "signout @tok"); n != 1 {
		t.Fatalf("signed out %d times", n)
	}
}

// Over SSH: the row's connection is filled in, the switch is read and saved
// with each step drawn, and the SSH secret is dropped once it is saved.
func TestAutomaticUpdatesOverSSH(t *testing.T) {
	fk := &fake{auto: AutoUpdateState{On: true, Version: "1.1.1"},
		autoSteps: []Event{{Kind: "step", N: 1, Of: 2, Label: "connect"}, {Kind: "step", N: 2, Of: 2, Label: "check"}}}
	rec := &recorder{}
	f := toUpdates(t, fk, rec)
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"how": "ssh"}})
	s := rec.last()
	if s.Screen != "updates-connect" || field(s, "host").Value != "203.0.113.7" || field(s, "key").Value != "/home/me/.ssh/id_ed25519" {
		t.Fatalf("%q %+v", s.Screen, s.Fields)
	}
	f.Act(context.Background(), Input{Action: "connect", Values: map[string]string{"host": "203.0.113.7", "port": "22", "user": "root",
		"auth": "key", "key": "/home/me/.ssh/id_ed25519", "keyPassphrase": "pp"}})
	s = rec.last()
	if s.Screen != "updates-set" || field(s, "autoUpdate").Value != "on" || len(s.Progress) != 2 || s.Progress[0].Label != "Connecting over SSH" {
		t.Fatalf("%q %+v %+v", s.Screen, s.Fields, s.Progress)
	}
	f.Act(context.Background(), Input{Action: "save", Values: map[string]string{"autoUpdate": "off"}})
	s = rec.last()
	if s.Screen != "updates-done" || s.Title != "Automatic updates are off" || !slices.Equal(fk.autoSets, []bool{false}) {
		t.Fatalf("%q %q sets %v", s.Screen, s.Title, fk.autoSets)
	}
	if got := fk.autoForms[1]; got.KeyPassphrase != "pp" || got.Host != "203.0.113.7" {
		t.Fatalf("the save did not use the connection: %+v", got)
	}
	f.mu.Lock()
	kept := f.connect.KeyPassphrase
	f.mu.Unlock()
	if kept != "" {
		t.Fatal("the SSH passphrase outlived the save")
	}
	if slices.ContainsFunc(fk.callList(), func(c string) bool { return strings.HasPrefix(c, "adminsignin") }) {
		t.Fatal("the SSH way signed in to the API")
	}
}

// A server that cannot install updates on its own says why and offers no
// switch; Done there signs the administrator out.
func TestAutomaticUpdatesOnAServerThatCannotUpdateItself(t *testing.T) {
	fk := &fake{adminIn: Installed{Token: "tok"}, auto: AutoUpdateState{Unavailable: "This server is updated in Package Center."}}
	rec := &recorder{}
	f := toUpdates(t, fk, rec)
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"how": "admin"}})
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": "share.example.com", "user": "admin", "password": "pw"}})
	s := rec.last()
	if s.Screen != "updates-set" || field(s, "unavailable").Value != "This server is updated in Package Center." || hasAction(s, "save") {
		t.Fatalf("%q %+v %+v", s.Screen, s.Fields, s.Actions)
	}
	f.Act(context.Background(), Input{Action: "save", Values: map[string]string{"autoUpdate": "on"}})
	if len(fk.autoSets) != 0 {
		t.Fatal("a stale Save turned a switch the server does not have")
	}
	f.Act(context.Background(), Input{Action: "cancel"})
	if s := rec.last(); s.Screen != "servers" || !slices.Contains(fk.callList(), "signout @tok") {
		t.Fatalf("%q %v", s.Screen, fk.callList())
	}
}

// A row whose server changed offers no automatic-update change.
func TestAChangedRowOffersNoAutomaticUpdates(t *testing.T) {
	rec := &recorder{}
	f := toList(t, &fake{}, listFake(), rec)
	f.Act(context.Background(), Input{Action: "row-updates:ddd444"})
	if s := rec.last(); s.Screen != "servers" {
		t.Fatalf("moved to %q", s.Screen)
	}
}

// An account with a second factor spent its sign-in code at sign-in, so the
// save asks for a new one before the switch is turned.
func TestTheSwitchAsksForAFreshCodeOnASecondFactorAccount(t *testing.T) {
	fk := &fake{adminIn: Installed{BaseURL: "https://share.example.com", Username: "admin", Token: "tok", Password: "pw", TwoFactor: true},
		auto: AutoUpdateState{On: false}}
	rec := &recorder{}
	f := toUpdates(t, fk, rec)
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"how": "admin"}})
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": "share.example.com", "user": "admin", "password": "pw", "code": "111111"}})
	f.Act(context.Background(), Input{Action: "save", Values: map[string]string{"autoUpdate": "on"}})
	s := rec.last()
	if s.Screen != "updates-code" || field(s, "code").Label != "Authenticator code, a new one" || len(fk.autoSets) != 0 {
		t.Fatalf("%q %+v sets %v", s.Screen, s.Fields, fk.autoSets)
	}
	f.Act(context.Background(), Input{Action: "confirm", Values: map[string]string{}})
	if s := rec.last(); s.Screen != "updates-code" || field(s, "code").Error == "" || len(fk.autoSets) != 0 {
		t.Fatalf("an empty code went on: %q %+v", s.Screen, s.Fields)
	}
	f.Act(context.Background(), Input{Action: "back"})
	if s := rec.last(); s.Screen != "updates-set" {
		t.Fatalf("back went to %q", s.Screen)
	}
	f.Act(context.Background(), Input{Action: "save", Values: map[string]string{"autoUpdate": "on"}})
	f.Act(context.Background(), Input{Action: "confirm", Values: map[string]string{"code": " 222222 "}})
	s = rec.last()
	if s.Screen != "updates-done" || !slices.Equal(fk.autoSets, []bool{true}) || fk.autoCodes[len(fk.autoCodes)-1] != "222222" {
		t.Fatalf("%q sets %v codes %q", s.Screen, fk.autoSets, fk.autoCodes)
	}
}

// An account without a second factor saves at once, with no code asked.
func TestTheSwitchAsksNoCodeWithoutASecondFactor(t *testing.T) {
	fk := &fake{adminIn: Installed{BaseURL: "https://share.example.com", Username: "admin", Token: "tok", Password: "pw"},
		auto: AutoUpdateState{On: false}}
	rec := &recorder{}
	f := toUpdates(t, fk, rec)
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"how": "admin"}})
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": "share.example.com", "user": "admin", "password": "pw"}})
	f.Act(context.Background(), Input{Action: "save", Values: map[string]string{"autoUpdate": "on"}})
	if s := rec.last(); s.Screen != "updates-done" || fk.autoCodes[len(fk.autoCodes)-1] != "" {
		t.Fatalf("%q codes %q", s.Screen, fk.autoCodes)
	}
}

// A wrong fresh code stays on the code screen, on the field.
func TestAWrongFreshCodeStaysOnTheCodeField(t *testing.T) {
	fk := &fake{adminIn: Installed{BaseURL: "https://share.example.com", Username: "admin", Token: "tok", Password: "pw", TwoFactor: true}}
	rec := &recorder{}
	f := toUpdates(t, fk, rec)
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"how": "admin"}})
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": "share.example.com", "user": "admin", "password": "pw", "code": "111111"}})
	f.Act(context.Background(), Input{Action: "save", Values: map[string]string{"autoUpdate": "on"}})
	fk.autoErr = &CodedError{Code: "totp-invalid", Message: "That code is not right."}
	f.Act(context.Background(), Input{Action: "confirm", Values: map[string]string{"code": "000000"}})
	if s := rec.last(); s.Screen != "updates-code" || field(s, "code").Error != "That code is not right." {
		t.Fatalf("%q %+v", s.Screen, s.Fields)
	}
}
