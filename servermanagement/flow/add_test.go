package flow

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"hyperdrop/servermanagement/servers"
)

// toAdd opens Add existing from the welcome.
func toAdd(t *testing.T, fk *fake, rec *recorder) *Flow {
	t.Helper()
	f := New(Choose, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "choose-add"})
	if s := rec.last(); s.Screen != "add-connect" {
		t.Fatalf("screen %q", s.Screen)
	}
	return f
}

// Add existing asks for the SSH connection the other flows ask for.
func TestAddExistingAsksForTheConnection(t *testing.T) {
	rec := &recorder{}
	toAdd(t, &fake{}, rec)
	s := rec.last()
	if s.Title != "Add a server you already have" || s.Flow != "add" || s.Panel.Title == "" || s.Panel.Steps != nil {
		t.Fatalf("%+v", s)
	}
	for _, id := range []string{"host", "port", "user", "auth", "password", "key", "keyPassphrase"} {
		if field(s, id).ID != id {
			t.Fatalf("no %s field in %+v", id, s.Fields)
		}
	}
	a, ok := action(s, "check")
	if !ok || !a.Primary || !a.Enter || !hasAction(s, "back") {
		t.Fatalf("actions %+v", s.Actions)
	}
}

// Check adds the server through AddExisting once, drops the secrets and
// returns to the welcome with a notice naming the server it added.
func TestAddExistingSavesOnceAndNamesTheServer(t *testing.T) {
	fk := &fake{addRow: servers.Row{ID: "r1", Host: "203.0.113.9", Port: 22, User: "root", Auth: "password", Domain: "share.example.com"}}
	rec := &recorder{}
	fk.seen = rec.last
	f := toAdd(t, fk, rec)
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	if len(fk.added) != 1 {
		t.Fatalf("added %d times", len(fk.added))
	}
	if got := fk.added[0]; got.Host != "203.0.113.9" || got.Auth != "password" || got.Password == "" {
		t.Fatalf("form %+v", got)
	}
	if b := fk.seenAt["add"]; b.Busy == "" {
		t.Fatal("adding does not show the busy line")
	}
	s := rec.last()
	if s.Screen != "choose" || s.Welcome == nil || s.NoticeTone != ToneSuccess || !strings.Contains(s.Notice, "share.example.com") {
		t.Fatalf("screen %q notice %q (%s)", s.Screen, s.Notice, s.NoticeTone)
	}
	f.mu.Lock()
	pw := f.connect.Password
	f.mu.Unlock()
	if pw != "" {
		t.Fatal("the password outlived the add")
	}
	b, _ := json.Marshal(s)
	if strings.Contains(string(b), vpsForm()["password"]) {
		t.Fatal("the screen carries the password")
	}
}

// A server that reports no domain is named by its host.
func TestAddExistingNamesAServerWithNoDomainByItsHost(t *testing.T) {
	fk := &fake{addRow: servers.Row{ID: "r1", Host: "203.0.113.9", Port: 22}}
	rec := &recorder{}
	f := toAdd(t, fk, rec)
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	if s := rec.last(); s.Screen != "choose" || !strings.Contains(s.Notice, "203.0.113.9") {
		t.Fatalf("screen %q notice %q", s.Screen, s.Notice)
	}
}

// A refused credential stays on the form, its message on the credential.
func TestAddExistingKeepsAnSSHAuthRefusalOnTheForm(t *testing.T) {
	fk := &fake{addErr: &CodedError{Code: "ssh-auth", Message: "The SSH server refused the password."}}
	rec := &recorder{}
	f := toAdd(t, fk, rec)
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	s := rec.last()
	if s.Screen != "add-connect" || field(s, "password").Error != "The SSH server refused the password." {
		t.Fatalf("screen %q password %+v", s.Screen, field(s, "password"))
	}
	if field(s, "host").Value != "203.0.113.9" {
		t.Fatalf("host %q", field(s, "host").Value)
	}
}

// Any other refusal stays on the form as an error notice.
func TestAddExistingKeepsAnyOtherRefusalOnTheForm(t *testing.T) {
	fk := &fake{addErr: &CodedError{Code: "job-running", Message: "A job is already running on 203.0.113.9."}}
	rec := &recorder{}
	f := toAdd(t, fk, rec)
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	s := rec.last()
	if s.Screen != "add-connect" || s.Notice != "A job is already running on 203.0.113.9." || s.NoticeTone != ToneError {
		t.Fatalf("screen %q notice %q (%s)", s.Screen, s.Notice, s.NoticeTone)
	}
	fk.addErr = errors.New("dial tcp: i/o timeout")
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	if s := rec.last(); s.Screen != "add-connect" || s.Notice != "dial tcp: i/o timeout" {
		t.Fatalf("screen %q notice %q", s.Screen, s.Notice)
	}
}

// A form missing its host is refused before anything dials, and Back
// returns to the welcome.
func TestAddExistingChecksTheFormFirstAndGoesBack(t *testing.T) {
	fk := &fake{}
	rec := &recorder{}
	f := toAdd(t, fk, rec)
	f.Act(context.Background(), Input{Action: "check", Values: map[string]string{"auth": "agent"}})
	if s := rec.last(); s.Screen != "add-connect" || field(s, "host").Error == "" || len(fk.added) != 0 {
		t.Fatalf("screen %q host %+v added %d", s.Screen, field(s, "host"), len(fk.added))
	}
	f.Act(context.Background(), Input{Action: "back"})
	if s := rec.last(); s.Screen != "choose" || s.Welcome == nil {
		t.Fatalf("back: %q", s.Screen)
	}
}

// Adding a server whose host key changed shows both keys and asks the
// person to trust the new one; Trust adds it adopting exactly that key.
func TestAddExistingAsksThePersonToTrustAChangedHostKey(t *testing.T) {
	fk := &fake{checkFn: rebuiltBox("SHA256:old-key", "SHA256:new-key"),
		addRow: servers.Row{ID: "r1", Host: "203.0.113.9", Port: 22}}
	rec := &recorder{}
	f := toAdd(t, fk, rec)
	f.Act(context.Background(), Input{Action: "check", Values: map[string]string{"host": "203.0.113.9", "auth": "agent"}})
	s := rec.last()
	notes := strings.Join(noteValues(s), "\n")
	if s.Screen != "add-connect" || !strings.Contains(notes, "SHA256:new-key") || !hasAction(s, "trust-host-key") {
		t.Fatalf("screen %q notes %q actions %+v", s.Screen, notes, s.Actions)
	}
	f.Act(context.Background(), Input{Action: "trust-host-key"})
	f.Wait()
	if len(fk.added) != 2 || !fk.added[1].AdoptHostKey || fk.added[1].HostKey != "SHA256:new-key" {
		t.Fatalf("added %+v", fk.added)
	}
	if s := rec.last(); !strings.Contains(s.Notice, "Added") {
		t.Fatalf("notice %q", s.Notice)
	}
}
