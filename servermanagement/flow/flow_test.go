package flow

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func vpsForm() map[string]string {
	return map[string]string{"host": "203.0.113.9", "port": "22", "user": "root", "auth": "password", "password": "rootpw"}
}

func TestStartShowsConnectWithKeySuggestions(t *testing.T) {
	fk := &fake{keys: []string{"/home/u/.ssh/id_ed25519"}}
	rec := &recorder{}
	f := New(Fresh, fk, rec.emit, nil)
	f.Start(context.Background())
	s := rec.last()
	if s.Screen != "connect" || s.Flow != "fresh" {
		t.Fatalf("screen %q flow %q", s.Screen, s.Flow)
	}
	if got := field(s, "key").Suggestions; len(got) != 1 || got[0] != "/home/u/.ssh/id_ed25519" {
		t.Fatalf("suggestions %v", got)
	}
	if field(s, "user").Value != "root" || field(s, "port").Value != "22" {
		t.Fatal("defaults")
	}
	if s.Panel.Steps[0].ID != "connect" || s.Panel.Steps[0].State != "current" || s.Panel.Steps[1].State != "upcoming" {
		t.Fatalf("rail %+v", s.Panel.Steps)
	}
}

func TestCheckMovesToDomain(t *testing.T) {
	fk := &fake{check: CheckResult{Uname: "Linux 6.1.0", Sudo: "root"}}
	rec := &recorder{}
	f := New(Fresh, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	s := rec.last()
	if s.Screen != "domain" {
		t.Fatalf("screen %q", s.Screen)
	}
	if s.Notice != "Connected: Linux 6.1.0" {
		t.Fatalf("notice %q", s.Notice)
	}
	if fk.calls[len(fk.calls)-1] != "check 203.0.113.9" {
		t.Fatalf("calls %v", fk.calls)
	}
}

// An SSH refusal lands on the credential the person typed, nowhere else.
func TestAuthFailureLandsOnThePasswordField(t *testing.T) {
	fk := &fake{checkErr: &CodedError{Code: "ssh-auth", Message: "authentication failed"}}
	rec := &recorder{}
	f := New(Fresh, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	s := rec.last()
	if s.Screen != "connect" || field(s, "password").Error == "" || field(s, "host").Error != "" {
		t.Fatalf("screen %q errors host=%q password=%q", s.Screen, field(s, "host").Error, field(s, "password").Error)
	}
	if field(s, "host").Value != "203.0.113.9" {
		t.Fatal("typed values must survive a failure")
	}
	if field(s, "password").Value != "" {
		t.Fatal("a secret is never echoed back to the page")
	}
}

func TestHostFailureLandsOnTheHostField(t *testing.T) {
	fk := &fake{checkErr: &CodedError{Message: "dial tcp: no route to host"}}
	rec := &recorder{}
	f := New(Fresh, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	if s := rec.last(); s.Screen != "connect" || field(s, "host").Error != "dial tcp: no route to host" {
		t.Fatalf("%+v", rec.last().Fields)
	}
}

func TestAnEmptyHostIsRefusedBeforeAnyDial(t *testing.T) {
	fk := &fake{}
	rec := &recorder{}
	f := New(Fresh, fk, rec.emit, nil)
	f.Start(context.Background())
	v := vpsForm()
	v["host"] = " "
	f.Act(context.Background(), Input{Action: "check", Values: v})
	if field(rec.last(), "host").Error == "" {
		t.Fatal("no error on host")
	}
	for _, c := range fk.calls {
		if c != "keys" {
			t.Fatalf("dialled: %v", fk.calls)
		}
	}
}

func toDomain(t *testing.T, fk *fake, rec *recorder) *Flow {
	t.Helper()
	f := New(Fresh, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	if rec.last().Screen != "domain" {
		t.Fatalf("not on domain: %q", rec.last().Screen)
	}
	return f
}

func TestDomainIsAskedOnceAndValidated(t *testing.T) {
	fk := &fake{}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	s := rec.last()
	if field(s, "kind").Kind != KindChoice || field(s, "domain").When == nil || field(s, "name").When == nil {
		t.Fatalf("domain screen shape %+v", s.Fields)
	}
	f.Act(context.Background(), Input{Action: "install", Values: map[string]string{"kind": "custom", "domain": "203.0.113.9"}})
	if s := rec.last(); s.Screen != "domain" || field(s, "domain").Error == "" {
		t.Fatalf("an address must be refused as a domain: %+v", s)
	}
	for _, c := range fk.calls {
		if c == "provision 203.0.113.9" {
			t.Fatal("installed on a refused domain")
		}
	}
}

func TestFreeNameIsNormalizedBeforeCheckAndInstall(t *testing.T) {
	fk := &fake{avail: map[string]bool{"mynas": true}, install: Installed{BaseURL: "https://203.0.113.9", Password: "pw", Token: "tok"},
		claims: []Claim{{Configured: true, FQDN: "mynas.hyperdrop.link"}}}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	f.Act(context.Background(), Input{Action: "check-name", Values: map[string]string{"kind": "free", "name": " MyNas "}})
	if s := rec.last(); s.Screen != "domain" || field(s, "name").Help != "mynas.hyperdrop.link is available" {
		t.Fatalf("help %q", field(rec.last(), "name").Help)
	}
	startRun(f, map[string]string{"kind": "free", "name": " MyNas "})
	f.Wait()
	if len(fk.forms) != 1 || fk.forms[0].Domain != "mynas.hyperdrop.link" || !fk.forms[0].FreeName {
		t.Fatalf("forms %+v", fk.forms)
	}
	// The join code and the sign-out follow the claim.
	want := []string{"available mynas", "provision mynas.hyperdrop.link", "claim mynas @tok"}
	got := fk.calls[len(fk.calls)-3-2 : len(fk.calls)-2]
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("calls %v, want %v in order", fk.calls, want)
		}
	}
}

func TestAShortNameIsRefusedLocally(t *testing.T) {
	fk := &fake{}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	f.Act(context.Background(), Input{Action: "check-name", Values: map[string]string{"kind": "free", "name": "abc"}})
	if field(rec.last(), "name").Error == "" {
		t.Fatal("no error")
	}
	for _, c := range fk.calls {
		if c == "available abc" {
			t.Fatal("asked the names service about a name that cannot exist")
		}
	}
}

func TestBackReturnsToConnectWithValuesKept(t *testing.T) {
	fk := &fake{}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	f.Act(context.Background(), Input{Action: "back", Values: nil})
	if s := rec.last(); s.Screen != "connect" || field(s, "host").Value != "203.0.113.9" {
		t.Fatalf("%q %q", rec.last().Screen, field(rec.last(), "host").Value)
	}
}

func TestInstallRendersEventsAsRows(t *testing.T) {
	fk := &fake{install: Installed{BaseURL: "https://share.example.com", Password: "pw", Token: "tok"},
		events: []Event{
			{Kind: "phase", Label: "connect"},
			{Kind: "phase", Label: "upload", Done: 100, Total: 1000},
			{Kind: "step", N: 1, Of: 5, Label: "preflight"},
			{Kind: "output", Line: "checking systemd"},
			{Kind: "step", N: 2, Of: 5, Label: "install"},
			{Kind: "record", Record: &Record{Type: "A", Host: "share", Value: "203.0.113.9", TTL: 300}},
			{Kind: "record", Record: &Record{Type: "A", Host: "files.share", Value: "203.0.113.9", TTL: 300}},
			{Kind: "phase", Label: "dns-wait"},
			{Kind: "dns-pending"},
			{Kind: "done"},
		}}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com"})
	f.Wait()
	var install Screen
	for _, s := range rec.screens {
		if s.Screen == "install" {
			install = s
		}
	}
	ids := []string{}
	for _, r := range install.Progress {
		ids = append(ids, r.ID+":"+r.State)
	}
	want := "connect:done upload:done step-1:done step-2:done dns-wait:done"
	if got := strings.Join(ids, " "); got != want {
		t.Fatalf("rows %q, want %q", got, want)
	}
	if install.Progress[2].Label != "Checking the box" || install.Progress[3].Label != "Installing the server" {
		t.Fatalf("step rows carry raw labels: %q %q", install.Progress[2].Label, install.Progress[3].Label)
	}
	if len(install.Records) != 2 || install.Records[1].Host != "files.share" {
		t.Fatalf("records %+v: both records must be kept, not only the last", install.Records)
	}
	if len(install.Log) != 1 || install.Log[0] != "checking systemd" {
		t.Fatalf("log %v", install.Log)
	}
	if !strings.Contains(install.Notice, "DNS") {
		t.Fatalf("dns-pending must be said: %q", install.Notice)
	}
}

func TestAFailedInstallOffersRetryAndBack(t *testing.T) {
	fk := &fake{instErr: &CodedError{Code: "schema-check", Message: "the box's data failed the schema check"},
		events: []Event{{Kind: "phase", Label: "connect"}, {Kind: "step", N: 1, Of: 5, Label: "preflight"}}}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com"})
	f.Wait()
	s := rec.last()
	if s.Screen != "install" || !hasAction(s, "retry") || !hasAction(s, "back") {
		t.Fatalf("%+v", s.Actions)
	}
	if s.Progress[len(s.Progress)-1].State != "failed" {
		t.Fatalf("last row must be failed: %+v", s.Progress)
	}
	if !strings.Contains(s.Notice, "failed the schema check") {
		t.Fatalf("the coded message must reach the page: %q", s.Notice)
	}
	fk.instErr = nil
	fk.install = Installed{BaseURL: "https://share.example.com", Password: "pw", Token: "tok"}
	f.Act(context.Background(), Input{Action: "retry"})
	f.Wait()
	if len(fk.forms) != 2 || fk.forms[1].Domain != "share.example.com" {
		t.Fatalf("retry must re-run the same form: %+v", fk.forms)
	}
}

// An SSH refusal during the install returns to the connect screen with the
// credential marked, since that is what has to change.
func TestAuthFailureDuringInstallReturnsToConnect(t *testing.T) {
	fk := &fake{instErr: &CodedError{Code: "ssh-auth", Message: "authentication failed"}}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com"})
	f.Wait()
	if s := rec.last(); s.Screen != "connect" || field(s, "password").Error == "" {
		t.Fatalf("%q %+v", rec.last().Screen, rec.last().Fields)
	}
}

func TestTheExistingAdminQuestionIsAskedAndAnswered(t *testing.T) {
	fk := &fake{questions: []Question{{Kind: "admin-exists", Admins: []string{"admin"}, CurrentDomain: "old.example.com", DomainChanging: true}},
		install: Installed{BaseURL: "https://share.example.com", Password: "pw", Token: "tok"}}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com"})
	deadline := time.Now().Add(5 * time.Second)
	for rec.last().Screen != "install" || !hasAction(rec.last(), "answer-reset-keep-domain") {
		if time.Now().After(deadline) {
			t.Fatalf("question never shown: %+v", rec.last())
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.Act(context.Background(), Input{Action: "answer-reset-keep-domain"})
	f.Wait()
	if len(fk.answers) != 1 || fk.answers[0] != "reset-keep-domain" {
		t.Fatalf("answers %v", fk.answers)
	}
}

func TestATOTPQuestionCarriesTheCode(t *testing.T) {
	fk := &fake{questions: []Question{{Kind: "totp"}},
		install: Installed{BaseURL: "https://share.example.com", Password: "pw", Token: "tok"}}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com"})
	deadline := time.Now().Add(5 * time.Second)
	for !hasAction(rec.last(), "answer-code") {
		if time.Now().After(deadline) {
			t.Fatal("question never shown")
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.Act(context.Background(), Input{Action: "answer-code", Values: map[string]string{"code": " 123456 "}})
	f.Wait()
	if len(fk.answers) != 1 || fk.answers[0] != "code:123456" {
		t.Fatalf("answers %v", fk.answers)
	}
}

// A question nobody answers is cancelled, so the run never sits forever
// holding the SSH password.
func TestAnUnansweredQuestionIsCancelled(t *testing.T) {
	fk := &fake{questions: []Question{{Kind: "admin-exists"}}}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	f.QuestionTimeout = 50 * time.Millisecond
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com"})
	f.Wait()
	if len(fk.answers) != 1 || fk.answers[0] != "cancel" {
		t.Fatalf("answers %v", fk.answers)
	}
	if s := rec.last(); s.Screen != "install" || !hasAction(s, "retry") {
		t.Fatalf("%+v", rec.last())
	}
}

// The wizard's exit cancels the context an install was started with; a
// question the page never answered must not keep the run alive until
// QuestionTimeout, since the wizard's own exit is waiting on f.Wait().
func TestCancellingTheRunsContextEndsAWaitingQuestion(t *testing.T) {
	fk := &fake{questions: []Question{{Kind: "admin-exists"}}}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	f.QuestionTimeout = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	f.Act(ctx, Input{Action: "install", Values: map[string]string{"kind": "custom", "domain": "share.example.com"}})
	f.Act(ctx, Input{Action: "install-now"})
	deadline := time.Now().Add(5 * time.Second)
	for !hasAction(rec.last(), "answer-cancel") {
		if time.Now().After(deadline) {
			t.Fatalf("question never shown: %+v", rec.last())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	done := make(chan struct{})
	go func() { f.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("f.Wait() did not return once the run's context was cancelled: the question wait ignored it")
	}
	if len(fk.answers) != 1 || fk.answers[0] != "cancel" {
		t.Fatalf("answers %v", fk.answers)
	}
}

func installCustom(t *testing.T, fk *fake, rec *recorder) *Flow {
	t.Helper()
	f := toDomain(t, fk, rec)
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com"})
	f.Wait()
	return f
}

func TestAfterInstallTheDoneScreenFollowsWithNoSecondFactorStep(t *testing.T) {
	fk := &fake{check: CheckResult{Uname: "Linux"}, install: Installed{BaseURL: "https://share.example.com", Username: "admin", Password: "pw", Token: "tok"},
		joinCode: "hdjoin1.x", joinLink: "hyperdrop://join?code=hdjoin1.x"}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com", "adminUser": "admin"})
	f.Wait()
	s := rec.last()
	if s.Screen != "done" {
		t.Fatalf("screen %q", s.Screen)
	}
	if v, _ := reveal(s, "password"); v != "pw" {
		t.Fatalf("password reveal %q", v)
	}
	if _, ok := reveal(s, "recovery"); ok {
		t.Fatal("the done screen still shows recovery codes")
	}
	for _, r := range s.Panel.Steps {
		if r.ID == "secure" {
			t.Fatal("the rail still has a secure step")
		}
	}
}

func TestEveryCallAfterTheInstallCarriesItsSession(t *testing.T) {
	fk := &fake{check: CheckResult{Uname: "Linux"}, avail: map[string]bool{"myname": true},
		install: Installed{BaseURL: "https://203.0.113.9", Username: "admin", Password: "pw", Token: "tok"},
		claims:  []Claim{{Configured: true, FQDN: "myname.hyperdrop.link"}}}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	startRun(f, map[string]string{"kind": "free", "name": "myname", "adminUser": "admin"})
	f.Wait()
	f.Act(context.Background(), Input{Action: "finish", Values: map[string]string{"saved": "on"}})
	want := []string{"claim myname @tok", "signout @tok"}
	for _, w := range want {
		if !slices.Contains(fk.calls, w) {
			t.Fatalf("calls %v lack %q", fk.calls, w)
		}
	}
}

func TestCloseSignsOutAHeldSession(t *testing.T) {
	fk := &fake{check: CheckResult{Uname: "Linux"}, avail: map[string]bool{"myname": true},
		install: Installed{BaseURL: "https://203.0.113.9", Username: "admin", Password: "pw", Token: "tok"},
		claims:  []Claim{{ApprovalURL: "https://gethyperdrop.com/approve/x"}}}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	startRun(f, map[string]string{"kind": "free", "name": "myname", "adminUser": "admin"})
	f.Wait()
	f.Close(context.Background())
	f.Close(context.Background())
	if len(fk.signedOut) != 1 || fk.signedOut[0].Token != "tok" {
		t.Fatalf("signed out %v", fk.signedOut)
	}
}

func TestTheInstallLeadsToDoneWithTheRevealAndFinish(t *testing.T) {
	fk := &fake{install: Installed{BaseURL: "https://share.example.com", Password: "pw", Token: "tok", Username: "ops"}}
	rec := &recorder{}
	f := installCustom(t, fk, rec)
	s := rec.last()
	pw, _ := reveal(s, "password")
	server, _ := reveal(s, "server")
	login, _ := reveal(s, "login")
	if s.Screen != "done" || pw != "pw" || server != "https://share.example.com" || login != "ops" {
		t.Fatalf("%+v", s)
	}
	labels := []string{}
	for _, r := range s.Reveal {
		labels = append(labels, r.Label)
		if r.Multiline {
			t.Fatalf("no reveal is multiline: %+v", r)
		}
	}
	if strings.Join(labels, "|") != "Server address|Sign in as|Admin password" {
		t.Fatalf("labels %q", labels)
	}
	if s.Sub != "Save the password now. It is shown only this once." {
		t.Fatalf("sub %q", s.Sub)
	}
	f.Act(context.Background(), Input{Action: "finish", Values: map[string]string{"saved": "on"}})
	if !f.Finished() || !rec.last().Finished {
		t.Fatal("finish must end the flow")
	}
}

func installFree(t *testing.T, fk *fake, rec *recorder) *Flow {
	t.Helper()
	f := toDomain(t, fk, rec)
	startRun(f, map[string]string{"kind": "free", "name": "mynas"})
	f.Wait()
	return f
}

func TestAFreeNameIsClaimedOnlyAfterInstallSucceeded(t *testing.T) {
	fk := &fake{install: Installed{BaseURL: "https://203.0.113.9", Password: "pw", Token: "tok"},
		claims: []Claim{{Configured: true, FQDN: "mynas.hyperdrop.link"}}}
	rec := &recorder{}
	installFree(t, fk, rec)
	claimAt, provisionAt := -1, -1
	for i, c := range fk.calls {
		if c == "claim mynas @tok" {
			claimAt = i
		}
		if c == "provision mynas.hyperdrop.link" {
			provisionAt = i
		}
	}
	if provisionAt < 0 || claimAt < provisionAt {
		t.Fatalf("claim must follow the install: %v", fk.calls)
	}
	if rec.last().Screen != "done" {
		t.Fatalf("screen %q", rec.last().Screen)
	}
}

// An install that kept the domain the box already served claims nothing:
// the free name typed on the domain screen was never installed.
func TestKeepingTheDomainSkipsTheClaim(t *testing.T) {
	fk := &fake{install: Installed{BaseURL: "https://old.example.com", Password: "pw", Token: "tok", KeptDomain: true}}
	rec := &recorder{}
	installFree(t, fk, rec)
	for _, c := range fk.calls {
		if strings.HasPrefix(c, "claim ") {
			t.Fatalf("claimed after keeping the domain: %v", fk.calls)
		}
	}
	if rec.last().Screen != "done" {
		t.Fatalf("screen %q", rec.last().Screen)
	}
}

func TestAClaimAwaitingApprovalShowsTheLinkAndRetries(t *testing.T) {
	fk := &fake{install: Installed{BaseURL: "https://203.0.113.9", Password: "pw", Token: "tok"},
		claims: []Claim{{ApprovalURL: "https://gethyperdrop.com/approve/abc", ApprovalExpires: time.Date(2026, 9, 26, 10, 10, 0, 0, time.UTC)}, {ApprovalURL: "https://gethyperdrop.com/approve/abc"}, {Configured: true, FQDN: "mynas.hyperdrop.link"}}}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	f.now = func() time.Time { return time.Date(2026, 9, 26, 10, 0, 0, 0, time.UTC) }
	startRun(f, map[string]string{"kind": "free", "name": "mynas"})
	f.Wait()
	s := rec.last()
	if !strings.HasSuffix(field(s, "approval").Value, "The link is valid for about 10 minutes.") {
		t.Fatalf("the approval note names no validity: %q", field(s, "approval").Value)
	}
	if s.Screen != "approve" || field(s, "approval").Help != "https://gethyperdrop.com/approve/abc" || s.Notice != "" {
		t.Fatalf("%+v", s)
	}
	if !strings.Contains(field(s, "approval").Value, "approve this server for mynas.hyperdrop.link,") {
		t.Fatalf("the approval note names no address: %q", field(s, "approval").Value)
	}
	f.Act(context.Background(), Input{Action: "retry-claim"})
	if s := rec.last(); s.Screen != "approve" || !strings.HasPrefix(s.Notice, "Not approved yet.") || s.NoticeTone != ToneWarning {
		t.Fatalf("a premature retry says nothing: %+v", s)
	}
	f.Act(context.Background(), Input{Action: "retry-claim"})
	if rec.last().Screen != "done" {
		t.Fatalf("after approval: %q", rec.last().Screen)
	}
}

// An account with a second factor claims with a fresh code typed on the
// approve screen, for the first claim and for the retry once the owner
// approved; a refused code stays on the screen with the server's words.
func TestASecondFactorClaimAsksForAFreshCodeOnTheApproveScreen(t *testing.T) {
	approval := Claim{ApprovalURL: "https://gethyperdrop.com/approve/abc"}
	fk := &fake{install: Installed{BaseURL: "https://203.0.113.9", Username: "root", Password: "pw", Token: "tok"}}
	fk.claimFn = func(code string) (Claim, error) {
		switch code {
		case "":
			return Claim{}, &CodedError{Code: "totp-required", Message: "Enter a new code from the authenticator app."}
		case "111111":
			return approval, nil
		case "222222":
			return Claim{}, &CodedError{Code: "totp-invalid", Message: "That code was wrong or already used."}
		}
		return Claim{Configured: true, FQDN: "mynas.hyperdrop.link"}, nil
	}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	startRun(f, map[string]string{"kind": "free", "name": "mynas"})
	f.Wait()
	s := rec.last()
	if s.Screen != "approve" || s.Title != "Confirm with a new code" || field(s, "code").Kind != KindText ||
		!strings.Contains(field(s, "code").Help, "root's authenticator app") || field(s, "code").Error != "" {
		t.Fatalf("the claim asks for no code: %+v", s)
	}
	f.Act(context.Background(), Input{Action: "retry-claim", Values: map[string]string{"code": " "}})
	if s := rec.last(); field(s, "code").Error == "" {
		t.Fatalf("an empty code is sent: %+v", s)
	}
	f.Act(context.Background(), Input{Action: "retry-claim", Values: map[string]string{"code": "111111"}})
	s = rec.last()
	if s.Screen != "approve" || field(s, "approval").Help != approval.ApprovalURL || field(s, "code").Kind != KindText {
		t.Fatalf("after the first code: %+v", s)
	}
	f.Act(context.Background(), Input{Action: "retry-claim", Values: map[string]string{"code": "222222"}})
	if s := rec.last(); s.Screen != "approve" || field(s, "code").Error != "That code was wrong or already used." {
		t.Fatalf("a refused code: %+v", s)
	}
	f.Act(context.Background(), Input{Action: "retry-claim", Values: map[string]string{"code": "333333"}})
	if rec.last().Screen != "done" {
		t.Fatalf("after approval: %q", rec.last().Screen)
	}
	want := []string{"claim mynas @tok", "claim mynas @tok code 111111", "claim mynas @tok code 222222", "claim mynas @tok code 333333"}
	var got []string
	for _, c := range fk.calls {
		if strings.HasPrefix(c, "claim ") {
			got = append(got, c)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("claims %q, want %q", got, want)
	}
}

// A taken name leaves the install alone and reopens the name field.
func TestATakenNameReturnsToTheDomainScreen(t *testing.T) {
	fk := &fake{install: Installed{BaseURL: "https://203.0.113.9", Password: "pw", Token: "tok"},
		claims: []Claim{{Taken: true}, {Configured: true, FQDN: "othername.hyperdrop.link"}}}
	rec := &recorder{}
	f := installFree(t, fk, rec)
	s := rec.last()
	if s.Screen != "domain" || field(s, "name").Error == "" {
		t.Fatalf("%+v", s)
	}
	f.Act(context.Background(), Input{Action: "install", Values: map[string]string{"kind": "free", "name": "othername"}})
	f.Wait()
	if len(fk.forms) != 1 {
		t.Fatalf("the install must not run again for a new name: %d runs", len(fk.forms))
	}
	if fk.calls[len(fk.calls)-3] != "claim othername @tok" {
		t.Fatalf("calls %v", fk.calls)
	}
	if rec.last().Screen != "done" {
		t.Fatalf("screen %q", rec.last().Screen)
	}
}

// The done screen names the login setup reported, and says nothing when it
// reported none rather than guess a name.
func TestTheDoneScreenOmitsAnUnknownLogin(t *testing.T) {
	fk := &fake{install: Installed{BaseURL: "https://share.example.com", Password: "pw", Token: "tok"}}
	rec := &recorder{}
	installCustom(t, fk, rec)
	s := rec.last()
	if _, ok := reveal(s, "login"); s.Screen != "done" || ok {
		t.Fatalf("reveal %v", s.Reveal)
	}
}

func installScreen(rec *recorder) Screen {
	var install Screen
	for _, s := range rec.screens {
		if s.Screen == "install" {
			install = s
		}
	}
	return install
}

// The upload phase reports every 256 KiB; it stays one row whose detail
// follows the bytes.
func TestUploadProgressUpdatesOneRow(t *testing.T) {
	fk := &fake{install: Installed{BaseURL: "https://share.example.com", Password: "pw", Token: "tok"},
		events: []Event{
			{Kind: "phase", Label: "connect"},
			{Kind: "phase", Label: "upload", Done: 262144, Total: 20000000},
			{Kind: "phase", Label: "upload", Done: 5000000, Total: 20000000},
			{Kind: "phase", Label: "upload", Done: 12345678, Total: 20000000},
		}}
	rec := &recorder{}
	installCustom(t, fk, rec)
	rows := installScreen(rec).Progress
	if len(rows) != 2 {
		t.Fatalf("rows %+v", rows)
	}
	if rows[0].Label != "Connecting" || rows[1].Label != "Uploading the server" {
		t.Fatalf("labels %q %q", rows[0].Label, rows[1].Label)
	}
	if rows[1].Detail != "12.3 MB of 20.0 MB" {
		t.Fatalf("detail %q", rows[1].Detail)
	}
}

func TestPhaseAndStepLabels(t *testing.T) {
	fk := &fake{install: Installed{BaseURL: "https://share.example.com", Password: "pw", Token: "tok"},
		events: []Event{{Kind: "step", N: 2, Of: 5, Label: "install"}, {Kind: "phase", Label: "dns-record"},
			{Kind: "phase", Label: "dns-wait"}, {Kind: "phase", Label: "cert"}}}
	rec := &recorder{}
	installCustom(t, fk, rec)
	got := []string{}
	for _, r := range installScreen(rec).Progress {
		got = append(got, r.Label)
	}
	if strings.Join(got, "|") != "Installing the server|DNS records|Waiting for DNS (usually a few minutes)|Waiting for the certificate (up to a minute)" {
		t.Fatalf("labels %q", got)
	}
}

// A free name's records are the names service's to create, so the person
// is never shown records to type in at a registrar.
func TestAFreeNameInstallShowsNoRecords(t *testing.T) {
	fk := &fake{install: Installed{BaseURL: "https://203.0.113.9", Password: "pw", Token: "tok"},
		claims: []Claim{{Configured: true, FQDN: "mynas.hyperdrop.link"}},
		events: []Event{{Kind: "record", Record: &Record{Type: "A", Host: "mynas", Value: "203.0.113.9", TTL: 300}}}}
	rec := &recorder{}
	installFree(t, fk, rec)
	for _, s := range rec.screens {
		if len(s.Records) != 0 {
			t.Fatalf("records shown on %q: %+v", s.Screen, s.Records)
		}
	}
}

func TestAHyperdropLinkNameIsRefusedAsACustomDomain(t *testing.T) {
	fk := &fake{}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	f.Act(context.Background(), Input{Action: "install", Values: map[string]string{"kind": "custom", "domain": "MyNas.hyperdrop.link.."}})
	s := rec.last()
	if s.Screen != "domain" || field(s, "domain").Error != "Choose the free HyperDrop address option for a hyperdrop.link name." {
		t.Fatalf("%q %q", s.Screen, field(s, "domain").Error)
	}
	if len(fk.forms) != 0 {
		t.Fatal("installed on a managed name typed as a custom domain")
	}
}

// Busy answers true exactly while the install runs.
func TestBusyWhileInstalling(t *testing.T) {
	fk := &fake{questions: []Question{{Kind: "totp"}},
		install: Installed{BaseURL: "https://share.example.com", Password: "pw", Token: "tok"}}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	if f.Busy() {
		t.Fatal("busy before the install")
	}
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com"})
	deadline := time.Now().Add(5 * time.Second)
	for !hasAction(rec.last(), "answer-code") {
		if time.Now().After(deadline) {
			t.Fatal("question never shown")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !f.Busy() {
		t.Fatal("not busy while the install waits on a question")
	}
	f.Act(context.Background(), Input{Action: "answer-code", Values: map[string]string{"code": "123456"}})
	f.Wait()
	if f.Busy() {
		t.Fatal("busy after the install")
	}
}

// Two check actions posted at once (a double click) dial once.
func TestASecondActionWhileOneRunsIsIgnored(t *testing.T) {
	fk := &fake{check: CheckResult{Uname: "Linux"}, checkStarted: make(chan struct{}, 2), checkRelease: make(chan struct{})}
	rec := &recorder{}
	f := New(Fresh, fk, rec.emit, nil)
	f.Start(context.Background())
	first := make(chan struct{})
	go func() {
		f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
		close(first)
	}()
	<-fk.checkStarted
	second := make(chan struct{})
	go func() {
		f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
		close(second)
	}()
	select {
	case <-second:
	case <-time.After(5 * time.Second):
		t.Fatal("the second action waited on the first instead of being ignored")
	}
	close(fk.checkRelease)
	<-first
	n := 0
	for _, c := range fk.calls {
		if strings.HasPrefix(c, "check ") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("Check ran %d times: %v", n, fk.calls)
	}
	if rec.last().Screen != "domain" {
		t.Fatalf("screen %q", rec.last().Screen)
	}
}

// Once the install succeeded the SSH secrets are dropped from memory.
func TestTheSSHSecretsAreClearedAfterASuccessfulInstall(t *testing.T) {
	fk := &fake{install: Installed{BaseURL: "https://share.example.com", Password: "pw", Token: "tok"}}
	rec := &recorder{}
	f := installCustom(t, fk, rec)
	if fk.forms[0].Password != "rootpw" {
		t.Fatalf("the run must get the password: %+v", fk.forms[0])
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.connect.Password != "" || f.connect.KeyPassphrase != "" || f.form.Password != "" || f.form.KeyPassphrase != "" {
		t.Fatalf("secrets kept: connect %+v form %+v", f.connect, f.form.ConnectForm)
	}
}

func TestTheSSHSecretsAreKeptForARetryAfterAFailure(t *testing.T) {
	fk := &fake{instErr: &CodedError{Code: "schema-check", Message: "failed"}}
	rec := &recorder{}
	f := installCustom(t, fk, rec)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.form.Password != "rootpw" {
		t.Fatal("a failed install must keep the form for its retry")
	}
}

// A claim that failed outright has no approval link, so the screen shows
// the error alone and no sentence pointing at a link that is not there.
func TestAClaimErrorShowsNoApprovalText(t *testing.T) {
	fk := &fake{install: Installed{BaseURL: "https://203.0.113.9", Password: "pw", Token: "tok"},
		claimErr: &CodedError{Message: "names service unreachable"}}
	rec := &recorder{}
	installFree(t, fk, rec)
	s := rec.last()
	if s.Screen != "approve" || s.Notice != "names service unreachable" || len(s.Fields) != 0 {
		t.Fatalf("%+v", s)
	}
	if len(s.Actions) != 2 || !hasAction(s, "change-name") || !hasAction(s, "retry-claim") {
		t.Fatalf("actions %+v", s.Actions)
	}
}

func waitFor(t *testing.T, rec *recorder, ok func(Screen) bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok(rec.last()) {
		if time.Now().After(deadline) {
			t.Fatalf("never reached: %+v", rec.last())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// fullRun walks connect with a password, an install that asks about an
// existing admin, a free name that needs approval, and done, and answers
// every screen emitted.
func fullRun(t *testing.T, sshPW, adminPW string) []Screen {
	t.Helper()
	fk := &fake{questions: []Question{{Kind: "admin-exists", Admins: []string{"admin"}}},
		install: Installed{BaseURL: "https://203.0.113.9", Password: adminPW, Token: "hd_u_tok", Username: "admin"},
		claims:  []Claim{{FQDN: "mynas.hyperdrop.link", ApprovalURL: "https://gethyperdrop.com/approve/abc"}, {Configured: true, FQDN: "mynas.hyperdrop.link"}},
		events:  []Event{{Kind: "phase", Label: "connect"}, {Kind: "phase", Label: "upload", Done: 1, Total: 2}, {Kind: "done"}}}
	rec := &recorder{}
	f := New(Fresh, fk, rec.emit, nil)
	f.Start(context.Background())
	v := vpsForm()
	v["password"] = sshPW
	f.Act(context.Background(), Input{Action: "check", Values: v})
	startRun(f, map[string]string{"kind": "free", "name": "mynas"})
	waitFor(t, rec, func(s Screen) bool { return hasAction(s, "answer-reset") })
	f.Act(context.Background(), Input{Action: "answer-reset"})
	f.Wait()
	if rec.last().Screen != "approve" {
		t.Fatalf("screen %q", rec.last().Screen)
	}
	f.Act(context.Background(), Input{Action: "retry-claim"})
	if rec.last().Screen != "done" {
		t.Fatalf("screen %q", rec.last().Screen)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return append([]Screen(nil), rec.screens...)
}

// No screen carries a secret it should not: the admin password appears
// only once the install succeeded, on the approval screen and done, the SSH
// password and a bearer token never.
func TestNoScreenCarriesASecretEarly(t *testing.T) {
	const sshPW, adminPW = "ssh-pw-7Qx", "admin-pw-9Kz"
	screens := fullRun(t, sshPW, adminPW)
	sawDone, installed := false, false
	for _, s := range screens {
		b, _ := json.Marshal(s)
		text := string(b)
		installed = installed || s.Screen == "approve" || s.Screen == "done"
		if strings.Contains(text, adminPW) && (!installed || (s.Screen != "approve" && s.Screen != "done")) {
			t.Fatalf("the admin password is on %q", s.Screen)
		}
		if s.Screen == "done" {
			sawDone = true
			if !strings.Contains(text, adminPW) {
				t.Fatal("done must reveal the admin password")
			}
		}
		if strings.Contains(text, sshPW) {
			t.Fatalf("the SSH password is on %q", s.Screen)
		}
		if strings.Contains(text, "hd_u_") {
			t.Fatalf("a bearer token is on %q", s.Screen)
		}
	}
	if !sawDone {
		t.Fatal("the run never reached done")
	}
}

// The connection fields belong to the connect screen alone: no later
// screen asks for or shows the SSH target or its credential.
func TestConnectionFieldsAppearOnlyOnConnect(t *testing.T) {
	screens := fullRun(t, "pw", "apw")
	// A failed install, a wrong TOTP code during the run, and a done
	// screen whose join code could not be made.
	fk := &fake{questions: []Question{{Kind: "totp", Retry: true}, {Kind: "admin-exists", DomainChanging: true, CurrentDomain: "old.example.com"}},
		instErr: &CodedError{Message: "failed"}}
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com"})
	waitFor(t, rec, func(s Screen) bool { return hasAction(s, "answer-code") })
	f.Act(context.Background(), Input{Action: "answer-code", Values: map[string]string{"code": "1"}})
	waitFor(t, rec, func(s Screen) bool { return hasAction(s, "answer-reset-keep-domain") })
	f.Act(context.Background(), Input{Action: "answer-reset"})
	f.Wait()
	fk2 := &fake{install: Installed{BaseURL: "https://share.example.com", Password: "pw", Token: "tok"}, joinErr: &CodedError{Message: "no"}}
	rec2 := &recorder{}
	installCustom(t, fk2, rec2)
	screens = append(screens, rec.screens...)
	screens = append(screens, rec2.screens...)

	seen := map[string]bool{}
	connectOnly := map[string]bool{"password": true, "key": true, "keyPassphrase": true, "host": true, "port": true, "user": true, "auth": true}
	for _, s := range screens {
		seen[s.Screen] = true
		if s.Screen == "connect" {
			continue
		}
		for _, fd := range s.Fields {
			if connectOnly[fd.ID] {
				t.Fatalf("field %q on the %q screen", fd.ID, s.Screen)
			}
		}
	}
	for _, want := range []string{"connect", "domain", "install", "approve", "done"} {
		if !seen[want] {
			t.Fatalf("the walk never rendered %q", want)
		}
	}
}

func rescueSteps() []Event {
	out := []Event{}
	for i, l := range []string{"connect", "check", "stop", "edit", "start", "verify"} {
		out = append(out, Event{Kind: "step", N: i + 1, Of: 6, Label: l})
	}
	return out
}

func listSteps() []Event {
	return []Event{{Kind: "step", N: 1, Of: 2, Label: "connect"}, {Kind: "step", N: 2, Of: 2, Label: "check"}}
}

// threeAccounts is a 1.6.3 box's list: an administrator with two-factor, a
// suspended user and an expired user with two-factor.
func threeAccounts() AccountList {
	return AccountList{Version: "1.6.3", ServerID: "9fd50944021c8ecb", Accounts: []RescueAccount{
		{Name: "alice", Role: "admin", Standing: "active", TwoFactor: "on"},
		{Name: "bob", Role: "user", Standing: "suspended", TwoFactor: "off"},
		{Name: "ops", Role: "user", Standing: "expired", TwoFactor: "on"},
	}}
}

func rescueFake() *fake {
	return &fake{accountList: threeAccounts(), listSteps: listSteps(), rescueSteps: rescueSteps(),
		rescueRes: RescueResult{Account: RescueAccount{Name: "ops", Role: "user", Standing: "expired", TwoFactor: "on"},
			Version: "1.6.3", PasswordSet: true, TwoFactorCleared: true}}
}

// toRescueAction drives the rescue from its connect screen to the action
// screen for account.
func toRescueAction(t *testing.T, f *Flow, rec *recorder, connect map[string]string, account string) {
	t.Helper()
	f.Act(context.Background(), Input{Action: "list", Values: connect})
	f.Wait()
	if s := rec.last(); s.Screen != "recover-pick" {
		t.Fatalf("after list: screen %q notice %q", s.Screen, s.Notice)
	}
	f.Act(context.Background(), Input{Action: "next", Values: map[string]string{"account": account}})
	if s := rec.last(); s.Screen != "recover-action" {
		t.Fatalf("after pick: screen %q fields %+v", s.Screen, s.Fields)
	}
}

// both is the action screen asking for a new password and two-factor off.
func both(pw string) map[string]string {
	return map[string]string{"setPassword": "on", "newPassword": pw, "newPasswordAgain": pw, "clearTwoFactor": "on"}
}

func TestRecoverIsPrefilledFromTheContext(t *testing.T) {
	rec := &recorder{}
	f := New(Recover, &fake{keys: []string{"/k"}}, rec.emit, map[string]string{"host": "203.0.113.9", "account": "ops", "colour": "blue"})
	f.Start(context.Background())
	s := rec.last()
	if s.Screen != "recover-connect" || s.Flow != "recover" || s.Title != "Account rescue over SSH" {
		t.Fatalf("screen %q flow %q title %q", s.Screen, s.Flow, s.Title)
	}
	if field(s, "host").Value != "203.0.113.9" {
		t.Fatalf("fields %+v", s.Fields)
	}
	if field(s, "port").Value != "22" || field(s, "user").Value != "root" || field(s, "auth").Value != "password" {
		t.Fatal("connection defaults")
	}
	if got := field(s, "key").Suggestions; len(got) != 1 {
		t.Fatalf("suggestions %v", got)
	}
	for _, fd := range s.Fields {
		if fd.ID == "colour" || fd.Value == "blue" {
			t.Fatal("an unknown context key reached the screen")
		}
	}
	if a, ok := action(s, "list"); !ok || !a.Primary {
		t.Fatalf("actions %+v", s.Actions)
	}
	if s.Panel.Title != "Account rescue" || len(s.Panel.Steps) != 5 {
		t.Fatalf("panel %+v", s.Panel)
	}
}

// The rescue lists every account, the person picks one, chooses what to
// change and confirms once, naming the account and the host; the rescue
// then runs with the typed credential, the new password and the identity
// the list read.
func TestARescueListsPicksChoosesAndConfirms(t *testing.T) {
	fk := rescueFake()
	rec := &recorder{}
	f := New(Recover, fk, rec.emit, map[string]string{"host": "203.0.113.9"})
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "list", Values: vpsForm()})
	f.Wait()
	s := rec.last()
	if s.Screen != "recover-pick" || s.Title != "Account rescue · 203.0.113.9 (HyperDrop 1.6.3)" {
		t.Fatalf("screen %q title %q", s.Screen, s.Title)
	}
	pick := field(s, "account")
	if pick.Kind != KindChoice || len(pick.Options) != 3 || pick.Value != "" {
		t.Fatalf("pick %+v", pick)
	}
	if pick.Options[0].Title != "alice · administrator · can sign in · two-factor on" ||
		pick.Options[1].Title != "bob · user · suspended · two-factor off" {
		t.Fatalf("options %+v", pick.Options)
	}
	if len(fk.listedForms) != 1 || fk.listedForms[0].Password != "rootpw" {
		t.Fatalf("listed %+v", fk.listedForms)
	}

	// Nothing picked is refused on the field.
	f.Act(context.Background(), Input{Action: "next", Values: map[string]string{"account": ""}})
	if s := rec.last(); s.Screen != "recover-pick" || field(s, "account").Error == "" {
		t.Fatalf("%+v", s)
	}
	f.Act(context.Background(), Input{Action: "next", Values: map[string]string{"account": "ops"}})
	s = rec.last()
	if s.Screen != "recover-action" || s.Title != "Rescue ops on 203.0.113.9" {
		t.Fatalf("screen %q title %q", s.Screen, s.Title)
	}
	if field(s, "newPassword").Kind != KindSecret || field(s, "newPassword").When == nil || field(s, "clearTwoFactor").Kind != KindToggle {
		t.Fatalf("fields %+v", s.Fields)
	}
	if !strings.Contains(field(s, "standing").Value, "ops has expired") {
		t.Fatalf("standing %+v", field(s, "standing"))
	}

	// Nothing chosen, two passwords that differ and a short one are refused.
	for _, c := range []struct {
		values map[string]string
		field  string
	}{
		{map[string]string{}, "setPassword"},
		{map[string]string{"setPassword": "on", "newPassword": "kettle-orbit-7", "newPasswordAgain": "kettle-orbit-8"}, "newPasswordAgain"},
		{map[string]string{"setPassword": "on", "newPassword": "short", "newPasswordAgain": "short"}, "newPassword"},
	} {
		f.Act(context.Background(), Input{Action: "next", Values: c.values})
		if s := rec.last(); s.Screen != "recover-action" || field(s, c.field).Error == "" {
			t.Fatalf("%v: %+v", c.values, s.Fields)
		}
	}

	f.Act(context.Background(), Input{Action: "next", Values: both("kettle-orbit-7")})
	s = rec.last()
	if s.Screen != "recover-confirm" || s.Title != "Rescue ops on 203.0.113.9?" {
		t.Fatalf("screen %q title %q", s.Screen, s.Title)
	}
	if a, ok := action(s, "rescue"); !ok || a.Label != "Rescue ops" || !a.Primary {
		t.Fatalf("actions %+v", s.Actions)
	}
	if !strings.Contains(field(s, "confirm-a").Value, "Sets a new password for ops and turns its two-factor off") ||
		!strings.Contains(field(s, "confirm-b").Value, "stops for a few seconds") ||
		!strings.Contains(field(s, "confirm-c").Value, "9fd50944021c8ecb") {
		t.Fatalf("confirm %+v", s.Fields)
	}
	if len(fk.rescues) != 0 {
		t.Fatal("rescued before the confirmation")
	}
	if b, _ := json.Marshal(s); strings.Contains(string(b), "kettle-orbit-7") {
		t.Fatal("a screen carries the new password")
	}

	f.Act(context.Background(), Input{Action: "rescue"})
	f.Wait()
	if len(fk.rescues) != 1 {
		t.Fatalf("rescues %+v", fk.rescues)
	}
	r := fk.rescues[0]
	if r.Form.Password != "rootpw" || r.Request != (RescueRequest{Account: "ops", NewPassword: "kettle-orbit-7", ClearTwoFactor: true, ExpectServerID: "9fd50944021c8ecb"}) {
		t.Fatalf("rescue %+v", r)
	}
	s = rec.last()
	if s.Screen != "recover-done" || s.Title != "ops is rescued" || len(s.Progress) != 6 {
		t.Fatalf("screen %q title %q progress %+v", s.Screen, s.Title, s.Progress)
	}
	if !strings.Contains(field(s, "result-a").Value, "new password is set for ops") ||
		!strings.Contains(field(s, "result-b").Value, "Two-factor is off for ops") {
		t.Fatalf("result %+v", s.Fields)
	}
	if b, _ := json.Marshal(s); strings.Contains(string(b), "kettle-orbit-7") || strings.Contains(string(b), "rootpw") {
		t.Fatal("the done screen carries a secret")
	}
	f.Act(context.Background(), Input{Action: "finish"})
	if !f.Finished() || !rec.last().Finished {
		t.Fatal("finish must end the flow")
	}
}

// A door naming an account preselects it with turning its two-factor off
// ticked, as the app's two-factor screen asks; an account the list lacks
// is not preselected.
func TestADoorsAccountIsProposed(t *testing.T) {
	rec := &recorder{}
	f := New(Recover, rescueFake(), rec.emit, map[string]string{"host": "203.0.113.9", "account": "ops"})
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "list", Values: vpsForm()})
	f.Wait()
	if v := field(rec.last(), "account").Value; v != "ops" {
		t.Fatalf("preselected %q", v)
	}
	f.Act(context.Background(), Input{Action: "next", Values: map[string]string{"account": "ops"}})
	if v := field(rec.last(), "clearTwoFactor").Value; v != "on" {
		t.Fatalf("clearTwoFactor %q", v)
	}

	rec = &recorder{}
	f = New(Recover, rescueFake(), rec.emit, map[string]string{"host": "203.0.113.9", "account": "nobody"})
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "list", Values: vpsForm()})
	f.Wait()
	if v := field(rec.last(), "account").Value; v != "" {
		t.Fatalf("preselected %q", v)
	}
}

// An account with two-factor off offers no toggle for it.
func TestAnAccountWithoutAFactorOffersOnlyThePassword(t *testing.T) {
	rec := &recorder{}
	fk := rescueFake()
	f := New(Recover, fk, rec.emit, nil)
	f.Start(context.Background())
	toRescueAction(t, f, rec, vpsForm(), "bob")
	s := rec.last()
	if hasField(s, "clearTwoFactor") || !strings.Contains(field(s, "factor-off").Value, "already off") {
		t.Fatalf("fields %+v", s.Fields)
	}
	f.Act(context.Background(), Input{Action: "next", Values: map[string]string{"clearTwoFactor": "on"}})
	if s := rec.last(); s.Screen != "recover-action" || field(s, "setPassword").Error == "" {
		t.Fatalf("%+v", s)
	}
}

// Below 1.6.3 the list says it holds administrators only and how to reach
// the rest.
func TestAnOlderServerSaysItListsAdministratorsOnly(t *testing.T) {
	fk := &fake{accountList: AccountList{Version: "1.4.0", AdminsOnly: true,
		Note:     "This server (1.4.0) lists administrators only. Update it to 1.6.3 to rescue other accounts here, or reset them in HyperDrop signed in as an administrator.",
		Accounts: []RescueAccount{{Name: "alice", Role: "admin", Standing: "unknown"}}}}
	rec := &recorder{}
	f := New(Recover, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "list", Values: vpsForm()})
	f.Wait()
	s := rec.last()
	if !strings.Contains(field(s, "admins-only").Value, "This server (1.4.0) lists administrators only") {
		t.Fatalf("fields %+v", s.Fields)
	}
	if field(s, "account").Options[0].Title != "alice · administrator · sign-in unknown" {
		t.Fatalf("options %+v", field(s, "account").Options)
	}
}

func TestTheRescueShowsItsStepsWhileItRuns(t *testing.T) {
	fk := rescueFake()
	fk.rescueSteps = rescueSteps()[:3]
	rec := &recorder{}
	f := New(Recover, fk, rec.emit, nil)
	f.Start(context.Background())
	toRescueAction(t, f, rec, vpsForm(), "ops")
	f.Act(context.Background(), Input{Action: "next", Values: both("kettle-orbit-7")})
	f.Act(context.Background(), Input{Action: "rescue"})
	f.Wait()
	var mid *Screen
	for i := range rec.screens {
		if len(rec.screens[i].Progress) == 3 && rec.screens[i].Screen == "recover-confirm" {
			mid = &rec.screens[i]
		}
	}
	if mid == nil || mid.Busy == "" || mid.Progress[2].State != "running" || mid.Progress[0].State != "done" {
		t.Fatalf("no running screen with three rows: %+v", mid)
	}
	if mid.Progress[2].Label != "Pausing the server" {
		t.Fatalf("a step needs a readable label: %+v", mid.Progress[2])
	}
}

func TestTheRescueSaysWhenTheFactorWasAlreadyOff(t *testing.T) {
	fk := rescueFake()
	fk.rescueRes = RescueResult{Account: RescueAccount{Name: "ops", Role: "user", Standing: "active", TwoFactor: "on"}}
	rec := &recorder{}
	f := New(Recover, fk, rec.emit, nil)
	f.Start(context.Background())
	toRescueAction(t, f, rec, vpsForm(), "ops")
	f.Act(context.Background(), Input{Action: "next", Values: map[string]string{"clearTwoFactor": "on"}})
	f.Act(context.Background(), Input{Action: "rescue"})
	f.Wait()
	s := rec.last()
	if note := field(s, "result-a").Value; s.Screen != "recover-done" || !strings.Contains(note, "nothing to turn off") {
		t.Fatalf("screen %q fields %+v", s.Screen, s.Fields)
	}
	if fk.rescues[0].Request.NewPassword != "" || !fk.rescues[0].Request.ClearTwoFactor {
		t.Fatalf("rescue %+v", fk.rescues[0])
	}
}

func TestAListRefusedOverSSHLandsOnTheCredential(t *testing.T) {
	fk := &fake{listErr: &CodedError{Code: "ssh-auth", Message: "authentication failed"}}
	rec := &recorder{}
	f := New(Recover, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "list", Values: vpsForm()})
	f.Wait()
	s := rec.last()
	if s.Screen != "recover-connect" || field(s, "password").Error != "authentication failed" || s.Busy != "" {
		t.Fatalf("%+v", s)
	}
	if field(s, "password").Value != "" {
		t.Fatal("secrets are never echoed")
	}
}

func TestAListFailureIsANotice(t *testing.T) {
	fk := &fake{listSteps: listSteps()[:1], listErr: &CodedError{Code: "server-changed", Message: "a different server"}}
	rec := &recorder{}
	f := New(Recover, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "list", Values: vpsForm()})
	f.Wait()
	s := rec.last()
	if s.Screen != "recover-connect" || s.Notice != "a different server" || s.NoticeTone != ToneError {
		t.Fatalf("%+v", s)
	}
	if len(s.Progress) != 1 || s.Progress[0].State != "failed" || !hasAction(s, "list") {
		t.Fatalf("progress %+v", s.Progress)
	}
}

// A password the server refuses goes back to the action screen with the
// refusal on the field; any other failure stays on the confirmation, which
// can be tried again.
func TestARescueFailureSaysWhy(t *testing.T) {
	fk := rescueFake()
	fk.rescueErr = &CodedError{Code: "password-common", Message: "the new password is one of the most common passwords: choose another"}
	rec := &recorder{}
	f := New(Recover, fk, rec.emit, nil)
	f.Start(context.Background())
	toRescueAction(t, f, rec, vpsForm(), "ops")
	f.Act(context.Background(), Input{Action: "next", Values: both("password1")})
	f.Act(context.Background(), Input{Action: "rescue"})
	f.Wait()
	s := rec.last()
	if s.Screen != "recover-action" || !strings.Contains(field(s, "newPassword").Error, "most common") {
		t.Fatalf("screen %q fields %+v", s.Screen, s.Fields)
	}

	fk.rescueErr = &CodedError{Code: "unit-not-back", Message: "the service did not come back"}
	f.Act(context.Background(), Input{Action: "next", Values: both("kettle-orbit-7")})
	f.Act(context.Background(), Input{Action: "rescue"})
	f.Wait()
	s = rec.last()
	if s.Screen != "recover-confirm" || s.Notice != "the service did not come back" || !hasAction(s, "rescue") {
		t.Fatalf("%+v", s)
	}
}

func TestAListWithNoHostIsRefusedBeforeAnyDial(t *testing.T) {
	fk := &fake{}
	rec := &recorder{}
	f := New(Recover, fk, rec.emit, nil)
	f.Start(context.Background())
	v := vpsForm()
	v["host"] = ""
	f.Act(context.Background(), Input{Action: "list", Values: v})
	f.Wait()
	if field(rec.last(), "host").Error == "" || len(fk.listedForms) != 0 {
		t.Fatalf("listed %+v", fk.listedForms)
	}
}

// Back walks the rescue's screens and drops the typed new password.
func TestBackFromTheConfirmationDropsTheNewPassword(t *testing.T) {
	fk := rescueFake()
	rec := &recorder{}
	f := New(Recover, fk, rec.emit, nil)
	f.Start(context.Background())
	toRescueAction(t, f, rec, vpsForm(), "ops")
	f.Act(context.Background(), Input{Action: "next", Values: both("kettle-orbit-7")})
	f.Act(context.Background(), Input{Action: "back"})
	if s := rec.last(); s.Screen != "recover-action" {
		t.Fatalf("screen %q", s.Screen)
	}
	f.mu.Lock()
	held := f.newPassword
	f.mu.Unlock()
	if held != "" {
		t.Fatal("the new password outlived Back")
	}
	f.Act(context.Background(), Input{Action: "back"})
	if s := rec.last(); s.Screen != "recover-pick" {
		t.Fatalf("screen %q", s.Screen)
	}
	f.Act(context.Background(), Input{Action: "back"})
	if s := rec.last(); s.Screen != "recover-connect" {
		t.Fatalf("screen %q", s.Screen)
	}
}

func TestAReinstallAfterASuccessfulInstallAsksForThePasswordAgain(t *testing.T) {
	fk := &fake{install: Installed{BaseURL: "https://203.0.113.9", Password: "pw", Token: "tok"},
		claims: []Claim{{ApprovalURL: "https://gethyperdrop.com/approve/abc"}}}
	rec := &recorder{}
	f := installFree(t, fk, rec)
	if rec.last().Screen != "approve" {
		t.Fatalf("not awaiting approval: %q", rec.last().Screen)
	}
	f.Act(context.Background(), Input{Action: "change-name"})
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com"})
	s := rec.last()
	if s.Screen != "connect" || !strings.Contains(field(s, "password").Error, "Enter the SSH password again") {
		t.Fatalf("a reinstall without the password did not return to connect: %+v", s)
	}
	if len(fk.forms) != 1 {
		t.Fatalf("the CLI ran %d installs, want 1", len(fk.forms))
	}
}

// A second install in one run revokes the first install's sign-in before
// it starts, so no live token is left that nothing holds.
func TestASecondInstallSignsOutTheFirst(t *testing.T) {
	fk := &fake{install: Installed{BaseURL: "https://203.0.113.9", Password: "pw", Token: "tok"},
		claims: []Claim{{ApprovalURL: "https://gethyperdrop.com/approve/abc"}}}
	rec := &recorder{}
	f := installFree(t, fk, rec)
	f.Act(context.Background(), Input{Action: "change-name"})
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com"})
	if rec.last().Screen != "connect" {
		t.Fatalf("screen %q", rec.last().Screen)
	}
	fk.mu.Lock()
	fk.install = Installed{BaseURL: "https://share.example.com", Password: "pw2", Token: "tok2"}
	fk.mu.Unlock()
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com"})
	f.Wait()
	if len(fk.forms) != 2 {
		t.Fatalf("installs %d, want 2: %v", len(fk.forms), fk.calls)
	}
	// The second install reached done, which signs it out too.
	if len(fk.signedOut) != 2 || fk.signedOut[0].Token != "tok" || fk.signedOut[1].Token != "tok2" {
		t.Fatalf("signed out %v", fk.signedOut)
	}
	if i, j := slices.Index(fk.calls, "signout @tok"), slices.Index(fk.calls, "provision share.example.com"); i < 0 || i > j {
		t.Fatalf("the first sign-in was not revoked before the second install: %v", fk.calls)
	}
	f.Close(context.Background())
	if len(fk.signedOut) != 2 {
		t.Fatalf("signed out %v", fk.signedOut)
	}
}

// A second Synology sign-in in one run revokes the first sign-in once the
// second one holds a token.
func TestASecondSynologySignInSignsOutTheFirst(t *testing.T) {
	fk := okFake()
	fk.publicIP = "198.51.100.7"
	fk.signedIn = Installed{BaseURL: "https://198.51.100.7", Token: "tok1", Username: "admin"}
	fk.claims = []Claim{{ApprovalURL: "https://gethyperdrop.com/approve/x"}}
	rec := &recorder{}
	f := New(Synology, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"kind": "free", "name": "mynas", "publicIP": "198.51.100.7", "adminUser": "admin"}})
	f.Act(context.Background(), Input{Action: "continue"})
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": "https://198.51.100.7", "user": "admin", "password": "pw"}})
	f.Wait()
	if s := rec.last(); s.Screen != "approve" {
		t.Fatalf("screen %q", s.Screen)
	}
	f.Act(context.Background(), Input{Action: "change-name"})
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"kind": "custom", "domain": "share.example.com", "publicIP": "198.51.100.7", "adminUser": "admin"}})
	f.Act(context.Background(), Input{Action: "continue"})
	fk.mu.Lock()
	fk.signedIn = Installed{BaseURL: "https://share.example.com", Token: "tok2", Username: "admin"}
	fk.mu.Unlock()
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": "https://share.example.com", "user": "admin", "password": "pw"}})
	f.Wait()
	if s := rec.last(); s.Screen != "done" {
		t.Fatalf("screen %q notice %q", s.Screen, s.Notice)
	}
	// The second sign-in reached done, which signs it out too.
	if len(fk.signedOut) != 2 || fk.signedOut[0].Token != "tok1" || fk.signedOut[1].Token != "tok2" {
		t.Fatalf("signed out %v", fk.signedOut)
	}
	f.Close(context.Background())
	if len(fk.signedOut) != 2 {
		t.Fatalf("signed out %v", fk.signedOut)
	}
}

func TestSetUpdateShowsOnEveryScreenAndSurvivesOpen(t *testing.T) {
	rec := &recorder{}
	f := New(Choose, &fake{}, rec.emit, nil)
	f.Start(context.Background())
	if rec.last().Update != nil {
		t.Fatal("no update notice before SetUpdate")
	}
	f.SetUpdate(UpdateNotice{Version: "0.4.0", Notes: []string{"A"}, URL: "https://d/"}, nil)
	s := rec.last()
	if s.Update == nil || s.Update.Version != "0.4.0" || len(s.Update.Notes) != 1 || s.Update.URL != "https://d/" || s.Update.Install {
		t.Fatalf("%+v", s.Update)
	}
	if !f.Open(context.Background(), Fresh, nil) {
		t.Fatal("open on the chooser must start the flow")
	}
	if s := rec.last(); s.Update == nil || s.Update.Version != "0.4.0" {
		t.Fatalf("update notice lost across Open: %+v", s.Update)
	}
}

// A notice with no installer offers only its download link: update-now
// does nothing.
func TestUpdateNowNeedsAnInstaller(t *testing.T) {
	rec := &recorder{}
	f := New(Choose, &fake{}, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "update-now"})
	f.SetUpdate(UpdateNotice{Version: "0.4.0", URL: "https://d/"}, nil)
	n := len(rec.screens)
	f.Act(context.Background(), Input{Action: "update-now"})
	f.Wait()
	if len(rec.screens) != n || f.Busy() {
		t.Fatalf("update-now without an installer moved the flow: %+v", rec.last())
	}
}

// Update now runs the installer as a busy step whose progress lines are
// the busy text, and stays busy restarting once it succeeds.
func TestUpdateNowRunsTheInstallerAsABusyStep(t *testing.T) {
	rec := &recorder{}
	f := New(Choose, &fake{}, rec.emit, nil)
	f.Start(context.Background())
	release := make(chan struct{})
	var ran int
	f.SetUpdate(UpdateNotice{Version: "0.4.0", URL: "https://d/"}, func(ctx context.Context, progress func(string)) error {
		ran++
		progress("Downloading Server Management 0.4.0 (10)")
		<-release
		return nil
	})
	if s := rec.last(); s.Update == nil || !s.Update.Install {
		t.Fatalf("an installable notice does not offer Update now: %+v", s.Update)
	}
	f.Act(context.Background(), Input{Action: "update-now"})
	deadline := time.Now().Add(2 * time.Second)
	for rec.last().Busy != "Downloading Server Management 0.4.0 (10)…" {
		if time.Now().After(deadline) {
			t.Fatalf("busy %q", rec.last().Busy)
		}
		time.Sleep(time.Millisecond)
	}
	f.Act(context.Background(), Input{Action: "update-now"})
	close(release)
	f.Wait()
	if s := rec.last(); s.Busy != "Restarting Server Management…" || !f.Busy() || s.Notice != "" {
		t.Fatalf("after the update: busy %q notice %q", s.Busy, s.Notice)
	}
	if ran != 1 {
		t.Fatalf("the installer ran %d times", ran)
	}
}

// While the busy lock is held (UpdateFree answers false: a job or a check
// runs, in this process or another) the banner stays but offers no Update
// now; once it is free again the next screen offers it. A click that
// reaches the flow anyway still runs the installer, whose lock names what
// runs.
func TestUpdateNowIsNotOfferedWhileTheBusyLockIsHeld(t *testing.T) {
	rec := &recorder{}
	f := New(Choose, &fake{}, rec.emit, nil)
	free := false
	probes := 0
	f.UpdateFree = func() bool { probes++; return free }
	f.Start(context.Background())
	ran := 0
	f.SetUpdate(UpdateNotice{Version: "0.4.0", URL: "https://d/"}, func(context.Context, func(string)) error {
		ran++
		return &CodedError{Code: "busy", Message: "an install on 203.0.113.7 is running: update Server Management once it has ended"}
	})
	if s := rec.last(); s.Update == nil || s.Update.Install || s.Update.Version != "0.4.0" {
		t.Fatalf("with the busy lock held: %+v", s.Update)
	}
	if probes == 0 {
		t.Fatal("the banner did not probe the busy lock")
	}
	f.Act(context.Background(), Input{Action: "update-now"})
	f.Wait()
	if s := rec.last(); ran != 1 || s.Notice != "an install on 203.0.113.7 is running: update Server Management once it has ended" {
		t.Fatalf("a click with the lock held: ran %d, notice %q", ran, s.Notice)
	}
	free = true
	f.Act(context.Background(), Input{Action: "update-now"})
	f.Wait()
	if s := rec.last(); s.Update == nil || !s.Update.Install {
		t.Fatalf("with the busy lock free: %+v", s.Update)
	}
}

// Without an installer the banner never probes the busy lock.
func TestTheBannerProbesOnlyWhenItCouldOfferUpdateNow(t *testing.T) {
	rec := &recorder{}
	f := New(Choose, &fake{}, rec.emit, nil)
	probes := 0
	f.UpdateFree = func() bool { probes++; return true }
	f.Start(context.Background())
	f.SetUpdate(UpdateNotice{Version: "0.4.0", URL: "https://d/"}, nil)
	if probes != 0 {
		t.Fatalf("probed %d times with no installer", probes)
	}
}

// A refused update is an error notice with the refusal's sentence; the
// banner stays, and the screen is no longer busy.
func TestUpdateNowShowsARefusal(t *testing.T) {
	rec := &recorder{}
	f := New(Choose, &fake{}, rec.emit, nil)
	f.Start(context.Background())
	f.SetUpdate(UpdateNotice{Version: "0.4.0", URL: "https://d/"}, func(context.Context, func(string)) error {
		return &CodedError{Code: "busy", Message: "an install on 203.0.113.7 is running: update Server Management once it has ended"}
	})
	f.Act(context.Background(), Input{Action: "update-now"})
	f.Wait()
	s := rec.last()
	if s.Busy != "" || f.Busy() || s.NoticeTone != ToneError || s.Notice != "an install on 203.0.113.7 is running: update Server Management once it has ended" {
		t.Fatalf("busy %q notice %q (%s)", s.Busy, s.Notice, s.NoticeTone)
	}
	if s.Update == nil || !s.Update.Install || s.Screen != "choose" {
		t.Fatalf("the refusal lost the banner or moved the flow: %+v", s)
	}
}

func TestOpenStartsADoorOnTheChooserAndRefusesMidFlow(t *testing.T) {
	rec := &recorder{}
	f := New(Choose, &fake{keys: nil}, rec.emit, nil)
	f.Start(context.Background())
	if !f.Open(context.Background(), Recover, map[string]string{"host": "h", "account": "ops"}) {
		t.Fatal("open on the chooser must start the flow")
	}
	if s := rec.last(); s.Screen != "recover-connect" || field(s, "host").Value != "h" {
		t.Fatalf("%+v", s)
	}
	if f.Open(context.Background(), Fresh, nil) {
		t.Fatal("a door must not interrupt a flow in progress")
	}
}

func TestTheDoneScreenHandsBackAJoinCode(t *testing.T) {
	fk := okFake()
	fk.joinCode, fk.joinLink = "hdjoin1.abc", "hyperdrop://join?code=hdjoin1.abc"
	rec := &recorder{}
	f := toDone(t, fk, rec) // the ui_test helper that walks a fresh install to "done"; write it if absent
	f.AppInstalled = true
	f.show()
	s := rec.last()
	if s.JoinCode != "hdjoin1.abc" || s.JoinLink != "hyperdrop://join?code=hdjoin1.abc" {
		t.Fatalf("join code %q link %q", s.JoinCode, s.JoinLink)
	}
	if s.Actions[0].ID != "open-app" || s.Actions[1].ID != "finish" {
		t.Fatalf("actions %+v", s.Actions)
	}
	if !strings.Contains(strings.Join(fk.calls, ","), "joincode https://share.example.com ops") {
		t.Fatalf("calls %v", fk.calls)
	}
	var opened string
	f.OpenLink = func(u string) error { opened = u; return nil }
	f.Act(context.Background(), Input{Action: "open-app"})
	if opened != s.JoinLink {
		t.Fatalf("opened %q", opened)
	}
	f.Act(context.Background(), Input{Action: "finish", Values: map[string]string{"saved": "on"}})
	if !rec.last().Finished || fk.calls[len(fk.calls)-1] != "signout @tok" {
		t.Fatalf("finished %v calls %v", rec.last().Finished, fk.calls)
	}
}

func TestAJoinCodeFailureSaysWhatToTypeInstead(t *testing.T) {
	fk := okFake()
	fk.joinErr = errors.New("no")
	rec := &recorder{}
	f := toDone(t, fk, rec)
	f.AppInstalled = true
	f.show()
	s := rec.last()
	if s.JoinCode != "" || s.JoinLink != "" || hasAction(s, "open-app") {
		t.Fatalf("%+v", s)
	}
	if s.Notice != "The join code could not be made; type the address, login and password into HyperDrop instead." {
		t.Fatalf("notice %q", s.Notice)
	}
	if h := field(s, "handback"); h.ID != "" {
		t.Fatalf("handback shown with no join code: %+v", h)
	}
}

func TestTheHandbackNoteShowsWithAJoinCode(t *testing.T) {
	fk := okFake()
	fk.joinCode, fk.joinLink = "hdjoin1.abc", "hyperdrop://join?code=hdjoin1.abc"
	rec := &recorder{}
	toDone(t, fk, rec)
	if h := field(rec.last(), "handback"); h.Kind != KindNote || h.Label != "Sign in to the app" {
		t.Fatalf("handback %+v", h)
	}
}

func TestAJoinCodeWithNoReportedLoginUsesTheFormsAdmin(t *testing.T) {
	fk := okFake()
	fk.install.Username = ""
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com", "adminUser": "ops"})
	f.Wait()
	if rec.last().Screen != "done" {
		t.Fatalf("screen %q", rec.last().Screen)
	}
	found := false
	for _, c := range fk.calls {
		found = found || c == "joincode https://share.example.com ops"
	}
	if !found {
		t.Fatalf("calls %v", fk.calls)
	}
}

func TestASignOutFailureStillFinishes(t *testing.T) {
	fk := okFake()
	fk.signOutErr = errors.New("server gone")
	rec := &recorder{}
	f := toDone(t, fk, rec)
	// Reaching done signed out once, and it failed; Finish tries again
	// once the saved tick is given, and still finishes.
	f.Act(context.Background(), Input{Action: "finish", Values: map[string]string{"saved": ""}})
	if len(fk.signedOut) != 1 {
		t.Fatalf("signed out %v before the saved tick", fk.signedOut)
	}
	f.Act(context.Background(), Input{Action: "finish", Values: map[string]string{"saved": "on"}})
	if !f.Finished() || len(fk.signedOut) != 2 || fk.calls[len(fk.calls)-1] != "signout @tok" {
		t.Fatalf("finished %v calls %v", f.Finished(), fk.calls)
	}
	f.mu.Lock()
	logged := strings.Join(f.log, "\n")
	f.mu.Unlock()
	if !strings.Contains(logged, "server gone") {
		t.Fatalf("log %q", logged)
	}
}

func TestEveryDoorKindOpensItsFirstStep(t *testing.T) {
	for _, c := range []struct {
		kind         Kind
		screen, flow string
	}{
		{Fresh, "connect", "fresh"},
		{Synology, "nas-domain", "synology"},
		{Recover, "recover-connect", "recover"},
		{Remove, "remove-connect", "remove"},
	} {
		rec := &recorder{}
		f := New(Choose, &fake{}, rec.emit, nil)
		f.Start(context.Background())
		if !f.Open(context.Background(), c.kind, nil) {
			t.Fatalf("%s: not opened on the welcome", c.kind)
		}
		if s := rec.last(); s.Screen != c.screen || s.Flow != c.flow || s.Title == "" {
			t.Fatalf("%s: screen %q flow %q title %q", c.kind, s.Screen, s.Flow, s.Title)
		}
	}
}

func TestNoAppMeansNoOpenButton(t *testing.T) {
	fk := okFake()
	rec := &recorder{}
	f := toDone(t, fk, rec)
	f.AppInstalled = false
	f.show()
	for _, a := range rec.last().Actions {
		if a.ID == "open-app" {
			t.Fatal("open-app offered with no app installed")
		}
	}
}

func TestSynologyWalksDomainGuideSignInDone(t *testing.T) {
	fk := okFake()
	fk.publicIP = "198.51.100.7"
	fk.signedIn = Installed{BaseURL: "https://198.51.100.7", Token: "tok2", Username: "admin"}
	rec := &recorder{}
	f := New(Synology, fk, rec.emit, nil)
	f.Start(context.Background())
	s := rec.last()
	if s.Screen != "nas-domain" || field(s, "publicIP").Value != "198.51.100.7" {
		t.Fatalf("%+v", s)
	}
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"kind": "free", "name": "mynas", "publicIP": "198.51.100.7", "adminUser": "admin"}})
	s = rec.last()
	if s.Screen != "nas-install" || len(s.Records) != 0 {
		t.Fatalf("free name shows no records: %+v", s)
	}
	if !strings.Contains(strings.Join(noteValues(s), " "), "Free HyperDrop address, Address: mynas") {
		t.Fatalf("summary missing: %v", noteValues(s))
	}
	f.Act(context.Background(), Input{Action: "continue"})
	s = rec.last()
	if s.Screen != "nas-signin" || field(s, "server").Value != "https://198.51.100.7" || field(s, "user").Value != "admin" {
		t.Fatalf("%+v", s)
	}
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": "https://198.51.100.7", "user": "admin", "password": "pw"}})
	f.Wait()
	// a free name claims after the sign-in, then the done screen follows
	if s := rec.last(); s.Screen != "done" {
		t.Fatalf("screen %q notice %q", s.Screen, s.Notice)
	}
	n := len(fk.calls)
	if fk.calls[n-4] != "signin https://198.51.100.7 admin" || fk.calls[n-3] != "claim mynas @tok2" || fk.calls[n-1] != "signout @tok2" {
		t.Fatalf("calls %v", fk.calls)
	}
}

func TestSynologyCustomDomainShowsTwoRecords(t *testing.T) {
	fk := okFake()
	fk.publicIP = "198.51.100.7"
	rec := &recorder{}
	f := New(Synology, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"kind": "custom", "domain": "share.example.com", "publicIP": "198.51.100.7", "adminUser": "admin"}})
	s := rec.last()
	if s.Screen != "nas-install" || len(s.Records) != 2 || s.Records[1].Host != "files.share.example.com" || s.Records[0].Value != "198.51.100.7" {
		t.Fatalf("%+v", s.Records)
	}
}

// toSignIn walks a Synology flow for a custom domain to the sign-in screen.
func toSignIn(t *testing.T, fk *fake, rec *recorder) *Flow {
	t.Helper()
	fk.publicIP = "198.51.100.7"
	f := New(Synology, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"kind": "custom", "domain": "share.example.com", "publicIP": "198.51.100.7", "adminUser": "ops"}})
	f.Act(context.Background(), Input{Action: "continue"})
	if s := rec.last(); s.Screen != "nas-signin" {
		t.Fatalf("screen %q", s.Screen)
	}
	return f
}

func TestSynologyCustomDomainSignsInAtTheDomainAndRevealsTheTypedPassword(t *testing.T) {
	fk := okFake()
	fk.signedIn = Installed{BaseURL: "https://share.example.com", Token: "tok2", Username: "ops"}
	rec := &recorder{}
	f := toSignIn(t, fk, rec)
	s := rec.last()
	if field(s, "server").Value != "https://share.example.com" || field(s, "user").Value != "ops" || field(s, "password").Kind != KindSecret {
		t.Fatalf("%+v", s.Fields)
	}
	if a, _ := action(s, "sign-in"); !a.Primary || !a.Enter || !hasAction(s, "back") {
		t.Fatalf("%+v", s.Actions)
	}
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": "https://share.example.com", "user": "ops", "password": "typed-pw"}})
	f.Wait()
	done := rec.last()
	if done.Screen != "done" {
		t.Fatalf("screen %q notice %q", done.Screen, done.Notice)
	}
	n := len(fk.calls)
	if fk.calls[n-3] != "signin https://share.example.com ops" || fk.calls[n-2] != "joincode https://share.example.com ops" || fk.calls[n-1] != "signout @tok2" {
		t.Fatalf("calls %v", fk.calls)
	}
	if pw, _ := reveal(done, "password"); pw != "typed-pw" {
		t.Fatalf("the done screen reveals the password typed at sign-in, got %q", pw)
	}
	for _, sc := range rec.screens {
		if field(sc, "password").Value != "" {
			t.Fatal("the password is never echoed back")
		}
	}
}

func TestSynologyAWrongPasswordLandsOnThePasswordField(t *testing.T) {
	fk := okFake()
	fk.signInErr = &CodedError{Message: "login failed: invalid username or password"}
	rec := &recorder{}
	f := toSignIn(t, fk, rec)
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": "https://share.example.com", "user": "ops", "password": "wrong"}})
	f.Wait()
	s := rec.last()
	if s.Screen != "nas-signin" || !strings.Contains(field(s, "password").Error, "invalid username or password") || s.Notice != "" || s.Busy != "" {
		t.Fatalf("%+v", s)
	}
}

func TestSynologyAnotherSignInFailureIsANotice(t *testing.T) {
	fk := okFake()
	fk.signInErr = &CodedError{Code: "version-mismatch", Message: "the server is older than this app"}
	rec := &recorder{}
	f := toSignIn(t, fk, rec)
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": "https://share.example.com", "user": "ops", "password": "pw"}})
	f.Wait()
	s := rec.last()
	if s.Screen != "nas-signin" || s.Notice != "the server is older than this app" || s.NoticeTone != ToneError || field(s, "password").Error != "" {
		t.Fatalf("%+v", s)
	}
}

func TestSynologySignInNeedsEveryField(t *testing.T) {
	fk := okFake()
	rec := &recorder{}
	f := toSignIn(t, fk, rec)
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": " ", "user": "", "password": ""}})
	f.Wait()
	s := rec.last()
	if s.Screen != "nas-signin" || field(s, "server").Error == "" || field(s, "user").Error == "" || field(s, "password").Error == "" {
		t.Fatalf("%+v", s.Fields)
	}
	for _, c := range fk.calls {
		if strings.HasPrefix(c, "signin ") {
			t.Fatalf("dialled with empty fields: %v", fk.calls)
		}
	}
}

func TestSynologyDomainStepValidates(t *testing.T) {
	fk := okFake()
	fk.publicIP = "198.51.100.7"
	rec := &recorder{}
	f := New(Synology, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"kind": "custom", "domain": "share.example.com", "publicIP": "not-an-ip", "adminUser": "admin"}})
	s := rec.last()
	if s.Screen != "nas-domain" || field(s, "publicIP").Error != "Enter a public IPv4 address." || field(s, "publicIP").Value != "not-an-ip" {
		t.Fatalf("%+v", s.Fields)
	}
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"kind": "free", "name": "ab", "publicIP": "198.51.100.7", "adminUser": "admin"}})
	if s := rec.last(); s.Screen != "nas-domain" || field(s, "name").Error == "" {
		t.Fatalf("%+v", s.Fields)
	}
}

func TestSynologyDomainScreenFields(t *testing.T) {
	fk := okFake()
	fk.publicIP = "198.51.100.7"
	rec := &recorder{}
	f := New(Synology, fk, rec.emit, nil)
	f.Start(context.Background())
	s := rec.last()
	if field(s, "kind").Value != "custom" || field(s, "adminUser").Value != "admin" ||
		field(s, "publicIP").Help != "Your router's public IPv4, detected; correct it if wrong." {
		t.Fatalf("%+v", s.Fields)
	}
	if a, _ := action(s, "continue"); !a.Primary || !hasAction(s, "check-name") {
		t.Fatalf("%+v", s.Actions)
	}
	if fk.calls[len(fk.calls)-1] != "myip" {
		t.Fatalf("calls %v", fk.calls)
	}
	f.Act(context.Background(), Input{Action: "check-name", Values: map[string]string{"kind": "free", "name": "mynas", "publicIP": "198.51.100.7"}})
	if s := rec.last(); s.Screen != "nas-domain" || field(s, "name").Help != "mynas.hyperdrop.link is available" {
		t.Fatalf("%+v", s.Fields)
	}
}

func TestSynologyAnUndetectedAddressAsksForIt(t *testing.T) {
	fk := okFake()
	fk.publicIPErr = errors.New("no public IPv4")
	rec := &recorder{}
	f := New(Synology, fk, rec.emit, nil)
	f.Start(context.Background())
	s := rec.last()
	if s.Screen != "nas-domain" || field(s, "publicIP").Value != "" || field(s, "publicIP").Help != "Enter the public IPv4 your router shows." || s.Busy != "" {
		t.Fatalf("%+v", s)
	}
}

func TestSynologyTheInstallGuide(t *testing.T) {
	fk := okFake()
	fk.publicIP = "198.51.100.7"
	rec := &recorder{}
	f := New(Synology, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"kind": "free", "name": "mynas", "publicIP": "198.51.100.7", "adminUser": "admin"}})
	s := rec.last()
	notes := strings.Join(noteValues(s), "\n")
	for _, want := range []string{SynologyPackageSource, SynologyDSMNote, SynologyLinkedFolderHint,
		SynologyWizardSummary("admin", "", "mynas"),
		"Typing mynas into the wizard does not reserve it: the name is registered when the package starts."} {
		if !strings.Contains(notes, want) {
			t.Fatalf("missing %q in\n%s", want, notes)
		}
	}
	fw := field(s, "forwards")
	if fw.Kind != KindCode || fw.Value != strings.Join(SynologyForwardRules(5080, 5443, true), "\n") || fw.Help != SynologyForwardHelp {
		t.Fatalf("%+v", fw)
	}
	// The long instructions live on the site; the window links to them.
	if l := field(s, "download"); l.Kind != KindLink || l.Value != "https://gethyperdrop.com/docs/synology/#install" {
		t.Fatalf("%+v", l)
	}
	if l := field(s, "refused"); l.Kind != KindLink || l.Value != "https://gethyperdrop.com/docs/troubleshooting/#package-center-refuses" {
		t.Fatalf("%+v", l)
	}
	// The terminal install is a troubleshooting step on the site, not part of the guide.
	if f := field(s, "terminal"); f.ID != "" {
		t.Fatalf("the guide still shows the terminal install: %+v", f)
	}
	if !hasAction(s, "back") || !hasAction(s, "continue") {
		t.Fatalf("%+v", s.Actions)
	}
	f.Act(context.Background(), Input{Action: "back"})
	if s := rec.last(); s.Screen != "nas-domain" || field(s, "name").Value != "mynas" || field(s, "kind").Value != "free" {
		t.Fatalf("%+v", s)
	}
}

func TestSynologyACustomDomainGuideHasNoFreeNameWarning(t *testing.T) {
	fk := okFake()
	rec := &recorder{}
	toSignIn(t, fk, rec)
	for _, sc := range rec.screens {
		if sc.Screen == "nas-install" && strings.Contains(strings.Join(noteValues(sc), " "), "does not reserve it") {
			t.Fatal("a custom domain has no free name to reserve")
		}
	}
}

func TestSynologyRail(t *testing.T) {
	fk := okFake()
	rec := &recorder{}
	toSignIn(t, fk, rec)
	s := rec.last()
	var ids, titles []string
	for _, r := range s.Panel.Steps {
		ids = append(ids, r.ID)
		titles = append(titles, r.Title)
	}
	if strings.Join(ids, ",") != "nas-domain,nas-install,nas-signin,done" ||
		strings.Join(titles, ",") != "Your address,Install on your NAS,Sign in,Done" {
		t.Fatalf("%v %v", ids, titles)
	}
	if railItem(s, "nas-signin").State != "current" || railItem(s, "nas-install").State != "done" || railItem(s, "done").State != "upcoming" {
		t.Fatalf("%+v", s.Panel.Steps)
	}
}

func TestSynologyAClaimAwaitingApprovalKeepsTheSignInStepCurrent(t *testing.T) {
	fk := okFake()
	fk.publicIP = "198.51.100.7"
	fk.signedIn = Installed{BaseURL: "https://198.51.100.7", Token: "tok2", Username: "admin"}
	fk.claims = []Claim{{ApprovalURL: "https://gethyperdrop.com/approve/x"}, {Configured: true, FQDN: "mynas.hyperdrop.link"}}
	rec := &recorder{}
	f := New(Synology, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"kind": "free", "name": "mynas", "publicIP": "198.51.100.7", "adminUser": "admin"}})
	f.Act(context.Background(), Input{Action: "continue"})
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": "https://198.51.100.7", "user": "admin", "password": "pw"}})
	f.Wait()
	s := rec.last()
	if s.Screen != "approve" || railItem(s, "nas-signin").State != "current" {
		t.Fatalf("%+v", s)
	}
	if fk.calls[len(fk.calls)-1] != "claim mynas @tok2" {
		t.Fatalf("calls %v", fk.calls)
	}
	f.Act(context.Background(), Input{Action: "retry-claim"})
	f.Wait()
	if s := rec.last(); s.Screen != "done" {
		t.Fatalf("screen %q", s.Screen)
	}
}

func TestRemoveRequiresTheTypedHostAndRunsTheUninstall(t *testing.T) {
	fk := okFake()
	fk.uninstallSteps = []Event{{Kind: "step", N: 1, Of: 2, Label: "connect"}, {Kind: "step", N: 2, Of: 2, Label: "remove"}}
	rec := &recorder{}
	f := New(Remove, fk, rec.emit, map[string]string{"host": "203.0.113.9"})
	f.Start(context.Background())
	if s := rec.last(); s.Screen != "remove-connect" || field(s, "host").Value != "203.0.113.9" {
		t.Fatalf("%+v", s)
	}
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	if s := rec.last(); s.Screen != "remove-confirm" || field(s, "purge").Kind != KindToggle {
		t.Fatalf("%+v", s)
	}
	f.Act(context.Background(), Input{Action: "remove-now", Values: map[string]string{"confirmHost": "wrong", "purge": ""}})
	if s := rec.last(); s.Screen != "remove-confirm" || field(s, "confirmHost").Error != "Type 203.0.113.9 exactly to confirm." {
		t.Fatalf("%+v", field(s, "confirmHost"))
	}
	f.Act(context.Background(), Input{Action: "remove-now", Values: map[string]string{"confirmHost": "203.0.113.9", "purge": "on"}})
	f.Wait()
	s := rec.last()
	if s.Screen != "remove-done" || !fk.purged || len(s.Progress) != 2 || s.Progress[1].State != "done" {
		t.Fatalf("%+v purged %v", s, fk.purged)
	}
	if !strings.Contains(strings.Join(noteValues(s), " "), "deleted") {
		t.Fatalf("done text %v", noteValues(s))
	}
	f.Act(context.Background(), Input{Action: "finish"})
	if !rec.last().Finished {
		t.Fatal("finish")
	}
}

func TestRemoveFailureStaysWithARetry(t *testing.T) {
	fk := okFake()
	fk.uninstallErr = &CodedError{Message: "removing HyperDrop failed (exit 1): must run as root"}
	rec := &recorder{}
	f := New(Remove, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	f.Act(context.Background(), Input{Action: "remove-now", Values: map[string]string{"confirmHost": "203.0.113.9"}})
	f.Wait()
	s := rec.last()
	if s.Screen != "remove-running" || s.NoticeTone != ToneError || s.Actions[1].ID != "retry" {
		t.Fatalf("%+v", s)
	}
}

// A question and a coded error reach an agent as JSON, in the lowerCamel
// every other field of a job's state uses.
func TestQuestionAndCodedErrorMarshalInLowerCamel(t *testing.T) {
	q, _ := json.Marshal(Question{Kind: "admin-exists", Admins: []string{"admin"}, CurrentDomain: "d.example.com", DomainChanging: true, Retry: true, Account: "a"})
	if string(q) != `{"kind":"admin-exists","admins":["admin"],"currentDomain":"d.example.com","domainChanging":true,"retry":true,"account":"a"}` {
		t.Fatalf("question %s", q)
	}
	q, _ = json.Marshal(Question{Kind: "admin-exists", Admins: []string{"admin"}})
	if string(q) != `{"kind":"admin-exists","admins":["admin"]}` {
		t.Fatalf("question without its optional fields %s", q)
	}
	e, _ := json.Marshal(&CodedError{Code: "ssh-auth", Message: "refused"})
	if string(e) != `{"code":"ssh-auth","message":"refused"}` {
		t.Fatalf("coded error %s", e)
	}
}

// Update now is offered and taken only outside a run: never on the done
// screen, whose admin password and join code are shown once and whose
// sign-in is live, nor on a run's first step; the list offers it.
func TestUpdateNowIsOfferedOnlyOutsideARun(t *testing.T) {
	fk := &fake{install: Installed{BaseURL: "https://203.0.113.9", Password: "pw", Token: "tok"},
		claims: []Claim{{Configured: true, FQDN: "mynas.hyperdrop.link"}}}
	rec := &recorder{}
	f := installFree(t, fk, rec)
	ran := 0
	f.SetUpdate(UpdateNotice{Version: "0.4.0", URL: "https://d/"}, func(context.Context, func(string)) error {
		ran++
		return nil
	})
	s := rec.last()
	if s.Screen != "done" || s.Update == nil || s.Update.Install {
		t.Fatalf("the done screen offers Update now: %s %+v", s.Screen, s.Update)
	}
	n := len(rec.screens)
	f.Act(context.Background(), Input{Action: "update-now"})
	f.Wait()
	if ran != 0 || len(rec.screens) != n || f.Busy() || rec.last().Screen != "done" {
		t.Fatalf("update-now on the done screen ran %d times, screen %+v", ran, rec.last())
	}

	rec = &recorder{}
	f = New(Fresh, &fake{}, rec.emit, nil)
	f.Start(context.Background())
	f.SetUpdate(UpdateNotice{Version: "0.4.0"}, func(context.Context, func(string)) error { ran++; return nil })
	if s := rec.last(); s.Screen != "connect" || s.Update.Install {
		t.Fatalf("a run's first step offers Update now: %+v", s.Update)
	}
	f.Act(context.Background(), Input{Action: "update-now"})
	f.Wait()
	if ran != 0 {
		t.Fatal("update-now ran inside a run")
	}

	rec = &recorder{}
	f = toList(t, &fake{}, listFake(), rec)
	f.SetUpdate(UpdateNotice{Version: "0.4.0"}, func(context.Context, func(string)) error { ran++; return nil })
	if s := rec.last(); s.Screen != "servers" || !s.Update.Install {
		t.Fatalf("the list does not offer Update now: %+v", s.Update)
	}
	f.Act(context.Background(), Input{Action: "update-now"})
	f.Wait()
	if ran != 1 {
		t.Fatalf("update-now on the list ran %d times", ran)
	}
}

// A build that installed but did not start is not offered again: the
// banner keeps its link and the notice asks for a restart.
func TestARelaunchFailureStopsOfferingUpdateNow(t *testing.T) {
	rec := &recorder{}
	f := New(Choose, &fake{}, rec.emit, nil)
	f.Start(context.Background())
	f.SetUpdate(UpdateNotice{Version: "0.4.0", URL: "https://d/"}, func(context.Context, func(string)) error {
		return &CodedError{Code: CodeRelaunchFailed, Message: "Server Management 0.4.0 is installed but did not start: quit Server Management and open it again"}
	})
	f.Act(context.Background(), Input{Action: "update-now"})
	f.Wait()
	s := rec.last()
	if s.Update == nil || s.Update.Install || s.NoticeTone != ToneError || !strings.Contains(s.Notice, "open it again") {
		t.Fatalf("after a relaunch failure: %+v notice %q", s.Update, s.Notice)
	}
}

// On a server that lists administrators only, an account it does not list
// is still offered for turning two-factor off: a door's proposed account
// lands on that choice with its name filled in, and any other name can be
// typed; no password is offered for it.
func TestAnOlderServerStillTurnsOffAnUnlistedAccountsFactor(t *testing.T) {
	fk := &fake{accountList: AccountList{Version: "1.4.0", AdminsOnly: true, Note: "lists administrators only",
		Accounts: []RescueAccount{{Name: "alice", Role: "admin", Standing: "active"}}},
		rescueRes: RescueResult{Account: RescueAccount{Name: "bob", Standing: "unknown"}, Version: "1.4.0", AdminsOnly: true, TwoFactorCleared: true}}
	rec := &recorder{}
	f := New(Recover, fk, rec.emit, map[string]string{"host": "203.0.113.9", "account": "bob"})
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "list", Values: vpsForm()})
	f.Wait()
	s := rec.last()
	pick, other := field(s, "account"), field(s, "otherAccount")
	if pick.Value != RescueOtherAccount || other.Value != "bob" || other.When == nil || other.When.Equals != RescueOtherAccount {
		t.Fatalf("pick %+v other %+v", pick, other)
	}
	if last := pick.Options[len(pick.Options)-1]; last.ID != RescueOtherAccount || !strings.Contains(last.Title, "two-factor only") {
		t.Fatalf("options %+v", pick.Options)
	}

	// A name that cannot be carried is refused on its field.
	f.Act(context.Background(), Input{Action: "next", Values: map[string]string{"account": RescueOtherAccount, "otherAccount": "-bob"}})
	if s := rec.last(); s.Screen != "recover-pick" || field(s, "otherAccount").Error == "" {
		t.Fatalf("%+v", s.Fields)
	}
	f.Act(context.Background(), Input{Action: "next", Values: map[string]string{"account": RescueOtherAccount, "otherAccount": "bob"}})
	s = rec.last()
	if s.Screen != "recover-action" || hasField(s, "setPassword") || hasField(s, "newPassword") ||
		field(s, "clearTwoFactor").Value != "on" || !strings.Contains(field(s, "unlisted").Value, "only two-factor") {
		t.Fatalf("action %+v", s.Fields)
	}
	f.Act(context.Background(), Input{Action: "next", Values: map[string]string{"setPassword": "on", "newPassword": "kettle-orbit-7", "newPasswordAgain": "kettle-orbit-7", "clearTwoFactor": "on"}})
	if s := rec.last(); s.Screen != "recover-action" {
		t.Fatalf("a password for an unlisted account went through: %q", s.Screen)
	}
	f.Act(context.Background(), Input{Action: "next", Values: map[string]string{"clearTwoFactor": "on"}})
	f.Act(context.Background(), Input{Action: "rescue"})
	f.Wait()
	if len(fk.rescues) != 1 || fk.rescues[0].Request.Account != "bob" || fk.rescues[0].Request.NewPassword != "" || !fk.rescues[0].Request.ClearTwoFactor {
		t.Fatalf("rescues %+v", fk.rescues)
	}
	if s := rec.last(); s.Screen != "recover-done" {
		t.Fatalf("screen %q notice %q", s.Screen, s.Notice)
	}
}

// Accounts the list leaves out are named on the pick screen.
func TestThePickScreenSaysWhichAccountsAreLeftOut(t *testing.T) {
	fk := rescueFake()
	fk.accountList.Hidden = "1 account can't be rescued here (their names start with . or -); reset them in HyperDrop as an administrator."
	rec := &recorder{}
	f := New(Recover, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "list", Values: vpsForm()})
	f.Wait()
	if got := field(rec.last(), "hidden").Value; got != fk.accountList.Hidden {
		t.Fatalf("hidden %q", got)
	}
}
