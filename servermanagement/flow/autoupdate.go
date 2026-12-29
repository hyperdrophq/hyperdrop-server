package flow

import (
	"context"
	"errors"
	"strings"
)

// The automatic-update flow (Updates) changes a listed server's
// automatic-update switch one of two ways: signed in as an administrator,
// over the server's API, or over the server's SSH login, through the
// server's own auto-update subcommand. It opens from a row of the list:
// updates-how chooses the way, updates-signin or updates-connect reaches
// the server and reads the switch, updates-set turns it, updates-done says
// what it is now. The administrator's sign-in lives only in memory and is
// signed out once the switch is saved or the flow is left; the SSH secret
// is dropped once the switch is saved.

var updatesRail = []RailItem{
	{ID: "updates-how", Title: "How"},
	{ID: "updates-access", Title: "Sign in"},
	{ID: "updates-set", Title: "Choose"},
	{ID: "updates-done", Title: "Done"},
}

// updatesAct handles every step of the automatic-update flow.
func (f *Flow) updatesAct(ctx context.Context, step string, in Input) {
	switch step {
	case "updates-how":
		switch in.Action {
		case "back":
			if f.canGoBack() {
				f.goHome(ctx, "", "")
			}
		case "continue":
			f.mu.Lock()
			f.updHow = "admin"
			if in.Values["how"] == "ssh" {
				f.updHow = "ssh"
			}
			f.errs = map[string]string{}
			f.step = "updates-signin"
			if f.updHow == "ssh" {
				f.step = "updates-connect"
			}
			f.say("", "")
			f.mu.Unlock()
			f.show()
		}
	case "updates-signin", "updates-connect":
		switch in.Action {
		case "back":
			f.mu.Lock()
			f.errs = map[string]string{}
			f.step = "updates-how"
			f.say("", "")
			f.mu.Unlock()
			f.show()
		case "sign-in":
			if step == "updates-signin" {
				f.updatesSignIn(ctx, in.Values)
			}
		case "connect":
			if step == "updates-connect" {
				f.updatesConnect(ctx, in.Values)
			}
		}
	case "updates-set":
		switch in.Action {
		case "cancel":
			f.leaveUpdates(ctx)
		case "save":
			f.updatesSave(ctx, in.Values)
		}
	case "updates-code":
		switch in.Action {
		case "back":
			f.mu.Lock()
			f.errs = map[string]string{}
			f.step = "updates-set"
			f.say("", "")
			f.mu.Unlock()
			f.show()
		case "confirm":
			f.updatesConfirm(ctx, in.Values)
		}
	case "updates-done":
		if in.Action == "finish" {
			f.leaveUpdates(ctx)
		}
	}
}

// updatesSignIn signs in as an administrator and reads the switch. A
// missing or wrong code lands on the code field, an account that is not an
// administrator on the username, a refused password on the password.
func (f *Flow) updatesSignIn(ctx context.Context, v map[string]string) {
	f.mu.Lock()
	f.errs = map[string]string{}
	f.signinServer = strings.TrimSpace(v["server"])
	f.signinUser = strings.TrimSpace(v["user"])
	password, code := v["password"], strings.TrimSpace(v["code"])
	if f.signinServer == "" {
		f.errs["server"] = "Enter the server's address, like https://share.example.com."
	}
	if f.signinUser == "" {
		f.errs["user"] = "Enter an administrator's username."
	}
	if password == "" {
		f.errs["password"] = "Enter the account's password."
	}
	if len(f.errs) > 0 {
		f.mu.Unlock()
		f.show()
		return
	}
	server, user, expect := normalizeServer(f.signinServer), f.signinUser, f.updServerID
	f.say("", "")
	f.mu.Unlock()

	f.busy("Signing in to " + server + "…")
	// A sign-in an earlier try kept (its read failed) goes before a new one.
	outErr := f.signOut(ctx)
	f.mu.Lock()
	f.signOutFailed(outErr)
	f.mu.Unlock()
	in, err := f.a.AdminSignIn(ctx, server, expect, user, password, code)
	if err != nil {
		f.mu.Lock()
		f.busyText = ""
		var ce *CodedError
		switch {
		case errors.As(err, &ce) && (ce.Code == "totp-required" || ce.Code == "totp-invalid"):
			f.errs["code"] = ce.Message
		case errors.As(err, &ce) && ce.Code == "not-admin":
			f.errs["user"] = ce.Message
		default:
			f.say(err.Error(), ToneError)
		}
		f.mu.Unlock()
		f.show()
		return
	}
	f.mu.Lock()
	f.installed = &in
	f.mu.Unlock()
	st, err := f.a.AutoUpdateAsAdmin(ctx, in, nil, "")
	f.mu.Lock()
	f.busyText = ""
	if err != nil {
		f.say(err.Error(), ToneError)
		f.mu.Unlock()
		f.show()
		return
	}
	f.updatesRead(st)
	f.mu.Unlock()
	f.show()
}

// normalizeServer is a typed address with https:// added when it names no
// scheme.
func normalizeServer(s string) string {
	if strings.Contains(s, "://") {
		return strings.TrimRight(s, "/")
	}
	return "https://" + strings.TrimRight(s, "/")
}

// updatesConnect reads the switch over SSH, drawing each step as a row.
func (f *Flow) updatesConnect(ctx context.Context, v map[string]string) {
	f.mu.Lock()
	f.errs = map[string]string{}
	c := f.readConnect(v)
	if len(f.errs) > 0 {
		f.mu.Unlock()
		f.show()
		return
	}
	f.say("", "")
	f.rows = nil
	f.mu.Unlock()
	f.busy("Connecting to " + c.Host + "…")
	st, err := f.a.AutoUpdateOverSSH(ctx, c, nil, f.stepRows(AutoUpdateStepLabel))
	f.mu.Lock()
	f.busyText = ""
	if err != nil {
		f.finishRunning("failed")
		if sshAuthError(err) != nil {
			f.placeConnectError(err)
		} else {
			f.say(err.Error(), ToneError)
		}
		f.mu.Unlock()
		f.show()
		return
	}
	f.finishRunning("done")
	f.updatesRead(st)
	f.mu.Unlock()
	f.show()
}

// updatesRead keeps the switch as read and moves to the choice, which
// starts at the switch's current value. Called with f.mu held.
func (f *Flow) updatesRead(st AutoUpdateState) {
	f.updState = &st
	f.updChoice = "off"
	if st.On {
		f.updChoice = "on"
	}
	f.errs = map[string]string{}
	f.step = "updates-set"
}

// updatesSave takes the choice. An administrator whose account has a second
// factor is asked for a fresh authenticator code first (updates-code): the
// sign-in's was spent. Every other save goes through at once.
func (f *Flow) updatesSave(ctx context.Context, v map[string]string) {
	f.mu.Lock()
	if f.updState == nil || f.updState.Unavailable != "" {
		f.mu.Unlock()
		return
	}
	choice := v["autoUpdate"]
	if choice != "on" && choice != "off" {
		choice = f.updChoice
	}
	f.updChoice = choice
	if f.updHow != "ssh" && f.installed != nil && f.installed.TwoFactor {
		f.errs = map[string]string{}
		f.step = "updates-code"
		f.say("", "")
		f.mu.Unlock()
		f.show()
		return
	}
	f.mu.Unlock()
	f.updatesApply(ctx, "")
}

// updatesConfirm turns the switch with the fresh code typed on updates-code.
func (f *Flow) updatesConfirm(ctx context.Context, v map[string]string) {
	code := strings.TrimSpace(v["code"])
	if code == "" {
		f.mu.Lock()
		f.errs = map[string]string{"code": "Enter a new code from the authenticator app."}
		f.mu.Unlock()
		f.show()
		return
	}
	f.updatesApply(ctx, code)
}

// updatesApply turns the switch the way the choice says, the same way it was
// read, then signs the administrator out or drops the SSH secret. A refused
// code returns to updates-code.
func (f *Flow) updatesApply(ctx context.Context, code string) {
	f.mu.Lock()
	on := f.updChoice == "on"
	how, c := f.updHow, f.connect
	var in Installed
	if f.installed != nil {
		in = *f.installed
	}
	f.say("", "")
	f.rows = nil
	f.mu.Unlock()

	f.busy("Saving…")
	var st AutoUpdateState
	var err error
	if how == "ssh" {
		st, err = f.a.AutoUpdateOverSSH(ctx, c, &on, f.stepRows(AutoUpdateStepLabel))
	} else {
		st, err = f.a.AutoUpdateAsAdmin(ctx, in, &on, code)
	}
	if err != nil {
		f.mu.Lock()
		f.busyText = ""
		f.finishRunning("failed")
		var ce *CodedError
		if errors.As(err, &ce) && (ce.Code == "totp-required" || ce.Code == "totp-invalid") {
			f.errs = map[string]string{"code": ce.Message}
			f.step = "updates-code"
		} else {
			f.say(err.Error(), ToneError)
		}
		f.mu.Unlock()
		f.show()
		return
	}
	outErr := f.signOut(ctx)
	f.mu.Lock()
	f.busyText = ""
	f.finishRunning("done")
	f.signOutFailed(outErr)
	f.connect.Password, f.connect.KeyPassphrase = "", ""
	f.dropHeldPassword()
	f.updState = &st
	f.step = "updates-done"
	f.mu.Unlock()
	f.show()
}

// leaveUpdates signs a held sign-in out and finishes the flow.
func (f *Flow) leaveUpdates(ctx context.Context) {
	outErr := f.signOut(ctx)
	f.mu.Lock()
	f.signOutFailed(outErr)
	f.dropHeldPassword()
	f.mu.Unlock()
	f.finishRun(ctx)
}

// dropHeldPassword forgets the administrator's password the sign-in kept for
// the step-up. Called with f.mu held.
func (f *Flow) dropHeldPassword() {
	if f.installed != nil {
		f.installed.Password = ""
	}
}

// renderUpdates draws the automatic-update flow's steps.
func (f *Flow) renderUpdates(s *Screen) {
	switch f.step {
	case "updates-how":
		s.Title = "Automatic updates for " + f.checkTitle
		how := f.updHow
		if how == "" {
			how = "admin"
		}
		s.Fields = []Field{
			{ID: "how", Kind: KindChoice, Label: "How to reach the server", Value: how, Options: []Option{
				{ID: "admin", Title: "Sign in as an administrator"},
				{ID: "ssh", Title: "Use the server's SSH login"},
			}},
			{ID: "how-note", Kind: KindSafe, Value: "The password and code are used for this change only and never stored."},
		}
		s.Actions = append(f.backHome(), Action{ID: "continue", Label: "Continue", Primary: true, Enter: true})
	case "updates-signin":
		s.Title = "Sign in as an administrator"
		s.Fields = []Field{
			{ID: "server", Kind: KindText, Label: "Server", Value: f.signinServer, Error: f.errs["server"],
				Help: "The address the server answers on."},
			{ID: "user", Kind: KindText, Label: "Administrator username", Value: f.signinUser, Error: f.errs["user"]},
			{ID: "password", Kind: KindSecret, Label: "Password", Error: f.errs["password"]},
			{ID: "code", Kind: KindText, Label: "Authenticator code", Error: f.errs["code"],
				Help: "Only for an account with two-factor turned on."},
		}
		s.Actions = []Action{{ID: "back", Label: "Back"}, {ID: "sign-in", Label: "Sign in", Primary: true, Enter: true}}
	case "updates-code":
		s.Title = "Confirm with a new code"
		s.Fields = []Field{
			{ID: "code", Kind: KindText, Label: "Authenticator code, a new one", Error: f.errs["code"],
				Help: "The server asks for a fresh code to change this setting: wait for the authenticator app to show the next one."},
		}
		s.Actions = []Action{{ID: "back", Label: "Back"}, {ID: "confirm", Label: "Confirm", Primary: true, Enter: true}}
	case "updates-connect":
		s.Title = "Connect over SSH"
		s.Fields = f.connectFields()
		s.Progress = append([]ProgressRow(nil), f.rows...)
		s.Actions = []Action{{ID: "back", Label: "Back"}, {ID: "connect", Label: "Connect", Primary: true, Enter: true}}
	case "updates-set":
		s.Title = "Automatic updates"
		s.Progress = append([]ProgressRow(nil), f.rows...)
		if f.updState.Unavailable != "" {
			s.Fields = []Field{{ID: "unavailable", Kind: KindNote, Label: "", Value: f.updState.Unavailable}}
			s.Actions = []Action{{ID: "cancel", Label: "Done", Primary: true}}
			return
		}
		s.Fields = []Field{
			{ID: "current", Kind: KindNote, Label: "", Value: autoUpdateNow(f.updState.On)},
			{ID: "autoUpdate", Kind: KindChoice, Label: AutoUpdateLabel, Value: f.updChoice, Options: []Option{
				{ID: "on", Title: "On: the server installs each new signed HyperDrop release on its own, restarting for a moment"},
				{ID: "off", Title: "Off: an administrator installs each update from HyperDrop"},
			}},
		}
		s.Actions = []Action{{ID: "cancel", Label: "Cancel"}, {ID: "save", Label: "Save", Primary: true}}
	case "updates-done":
		s.Title = "Automatic updates are off"
		note := "An administrator installs each update from HyperDrop (Update Server)."
		if f.updState.On {
			s.Title = "Automatic updates are on"
			note = "The server installs each new signed HyperDrop release on its own, and checks for one now."
		}
		s.Fields = []Field{{ID: "outcome", Kind: KindNote, Label: "", Value: note}}
		s.Progress = append([]ProgressRow(nil), f.rows...)
		s.Actions = []Action{{ID: "finish", Label: "Done", Primary: true}}
	}
}

// autoUpdateNow is the updates-set step's line on the switch as read.
func autoUpdateNow(on bool) string {
	if on {
		return "Automatic updates are on now."
	}
	return "Automatic updates are off now."
}

// AutoUpdateStepLabel is the row label of each step of a change over SSH.
func AutoUpdateStepLabel(step string) string {
	switch step {
	case "connect":
		return "Connecting over SSH"
	case "check":
		return "Checking the server"
	case "switch":
		return "Changing the setting"
	case "notify":
		return "Asking the server to check for a release now"
	}
	return step
}
