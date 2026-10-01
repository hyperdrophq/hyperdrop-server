package flow

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The done screen needs only the password and the join code, so the run's
// sign-in is revoked as soon as the join code exists.
func TestTheInstallSignsOutOnceTheJoinCodeIsMade(t *testing.T) {
	fk := okFake()
	rec := &recorder{}
	f := toDone(t, fk, rec)
	if len(fk.signedOut) != 1 || fk.signedOut[0].Token != "tok" {
		t.Fatalf("signed out %v on reaching done", fk.signedOut)
	}
	if i, j := slices.Index(fk.calls, "joincode https://share.example.com ops"), slices.Index(fk.calls, "signout @tok"); i < 0 || j < i {
		t.Fatalf("calls %v", fk.calls)
	}
	f.Act(context.Background(), Input{Action: "finish", Values: map[string]string{"saved": "on"}})
	if err := f.Close(context.Background()); err != nil || len(fk.signedOut) != 1 {
		t.Fatalf("signed out %v, Close %v", fk.signedOut, err)
	}
}

// A sign-out that fails keeps the token, so Close signs out again.
func TestAFailedSignOutIsRetriedOnClose(t *testing.T) {
	fk := okFake()
	fk.signOutErrs = []error{errors.New("server gone")}
	rec := &recorder{}
	f := toDone(t, fk, rec)
	if len(fk.signedOut) != 1 {
		t.Fatalf("signed out %v", fk.signedOut)
	}
	if err := f.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := f.Close(context.Background()); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if len(fk.signedOut) != 2 || fk.signedOut[1].Token != "tok" {
		t.Fatalf("signed out %v, want the failed one retried once", fk.signedOut)
	}
}

// Close reports a sign-out that failed again, for the wizard to print.
func TestCloseReportsASignOutThatFails(t *testing.T) {
	fk := okFake()
	fk.signOutErr = errors.New("server gone")
	rec := &recorder{}
	f := toDone(t, fk, rec)
	if err := f.Close(context.Background()); err == nil || !strings.Contains(err.Error(), "server gone") {
		t.Fatalf("Close = %v", err)
	}
}

func TestAResetNeedsAnAccount(t *testing.T) {
	fk := &fake{}
	rec := &recorder{}
	f := New(Recover, fk, rec.emit, nil)
	f.Start(context.Background())
	v := recoverForm()
	v["account"] = " "
	f.Act(context.Background(), Input{Action: "reset", Values: v})
	f.Wait()
	s := rec.last()
	if field(s, "account").Error != "Enter the account whose second factor to reset." || s.Busy != "" {
		t.Fatalf("account %+v busy %q", field(s, "account"), s.Busy)
	}
	if len(fk.resets) != 0 {
		t.Fatalf("reset ran: %v", fk.calls)
	}
}

// signinFailed is a Provision that installed the server and could not sign
// in to it: the password comes back with the coded error.
func signinFailed(fk *fake) {
	fk.install = Installed{BaseURL: "https://share.example.com", APIBase: "https://203.0.113.9", Username: "admin", Password: "admin-pw-9Kz"}
	fk.instErr = &CodedError{Code: "signin-failed", Message: "the server is installed, but Server Management could not sign in to it"}
}

func TestAnInstallWhoseSignInFailedRevealsThePassword(t *testing.T) {
	fk := okFake()
	signinFailed(fk)
	rec := &recorder{}
	f := toDomain(t, fk, rec)
	startRun(f, map[string]string{"kind": "custom", "domain": "share.example.com", "adminUser": "admin"})
	f.Wait()
	s := rec.last()
	if pw, ok := reveal(s, "password"); !ok || pw != "admin-pw-9Kz" {
		t.Fatalf("screen %q reveals %+v", s.Screen, s.Reveal)
	}
	if !strings.Contains(s.Notice, "could not sign in") || hasAction(s, "retry") {
		t.Fatalf("notice %q actions %+v", s.Notice, s.Actions)
	}
	if !slices.Contains(fk.calls, "joincode https://share.example.com admin") {
		t.Fatalf("calls %v", fk.calls)
	}
}

// With no sign-in there is nothing to claim a free name with: the password
// is revealed all the same.
func TestAFreeNameInstallWhoseSignInFailedRevealsThePassword(t *testing.T) {
	fk := okFake()
	signinFailed(fk)
	fk.install.BaseURL = "https://203.0.113.9"
	rec := &recorder{}
	installFree(t, fk, rec)
	s := rec.last()
	if pw, ok := reveal(s, "password"); !ok || pw != "admin-pw-9Kz" {
		t.Fatalf("screen %q reveals %+v", s.Screen, s.Reveal)
	}
	for _, c := range fk.calls {
		if strings.HasPrefix(c, "claim") {
			t.Fatalf("claimed without a sign-in: %v", fk.calls)
		}
	}
}

// Closing the window while the free name awaits approval, or after the
// claim failed, must not lose the password: the approve screen shows it.
func TestTheApproveScreenRevealsThePassword(t *testing.T) {
	for _, fk := range []*fake{
		{install: Installed{BaseURL: "https://203.0.113.9", Password: "admin-pw-9Kz", Token: "tok"},
			claims: []Claim{{ApprovalURL: "https://gethyperdrop.com/approve/abc"}}},
		{install: Installed{BaseURL: "https://203.0.113.9", Password: "admin-pw-9Kz", Token: "tok"},
			claimErr: errors.New("the names service is down")},
	} {
		rec := &recorder{}
		installFree(t, fk, rec)
		s := rec.last()
		if pw, ok := reveal(s, "password"); s.Screen != "approve" || !ok || pw != "admin-pw-9Kz" {
			t.Fatalf("screen %q reveals %+v", s.Screen, s.Reveal)
		}
		if s.Sub != "Save the password now. It is shown only this once." {
			t.Fatalf("sub %q", s.Sub)
		}
	}
}

func TestTheSynologySignInNeedsHTTPS(t *testing.T) {
	fk := okFake()
	fk.publicIP = "198.51.100.7"
	rec := &recorder{}
	f := New(Synology, fk, rec.emit, nil)
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "continue", Values: map[string]string{"kind": "custom", "domain": "nas.example.com", "publicIP": "198.51.100.7", "adminUser": "admin"}})
	f.Act(context.Background(), Input{Action: "continue"})
	f.Act(context.Background(), Input{Action: "sign-in", Values: map[string]string{"server": "http://nas.example.com", "user": "admin", "password": "pw"}})
	f.Wait()
	s := rec.last()
	if s.Screen != "nas-signin" || !strings.Contains(field(s, "server").Error, "https://") {
		t.Fatalf("screen %q server %+v", s.Screen, field(s, "server"))
	}
	for _, c := range fk.calls {
		if strings.HasPrefix(c, "signin") {
			t.Fatalf("signed in over plain HTTP: %v", fk.calls)
		}
	}
}
