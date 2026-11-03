package jobs

import (
	"encoding/json"
	"strings"
	"testing"

	"hyperdrop/servermanagement/flow"
	"hyperdrop/servermanagement/native"
)

func rescueList() flow.AccountList {
	return flow.AccountList{Version: "1.6.3", ServerID: "9fd50944021c8ecb", Accounts: []flow.RescueAccount{
		{Name: "alice", Role: "admin", Standing: "active", TwoFactor: "on"},
		{Name: "carol", Role: "user", Standing: "active", TwoFactor: "on"},
	}}
}

func rescueWorld(t *testing.T) *runWorld {
	w := newRunWorld(t)
	w.fake.accountList = rescueList()
	w.fake.rescueRes = flow.RescueResult{Account: flow.RescueAccount{Name: "carol", Role: "user", Standing: "active", TwoFactor: "on"},
		Version: "1.6.3", PasswordSet: true, TwoFactorCleared: true}
	return w
}

// toRescueConfirm walks the page from the pick screen to the confirmation,
// asking for a new password and two-factor off for carol.
func toRescueConfirm(t *testing.T, j *Job) {
	t.Helper()
	waitFor(t, j, "the rescue's screens", waiting(WaitRescue))
	if sc := j.Screen(); sc.Screen != "job-rescue" || sc.Title != "Account rescue · 203.0.113.9 (HyperDrop 1.6.3)" {
		t.Fatalf("pick screen %+v", sc)
	}
	j.Act(flow.Input{Action: ActRescueNext, Values: map[string]string{"account": "carol"}})
	if sc := j.Screen(); sc.Title != "Rescue carol on 203.0.113.9" {
		t.Fatalf("action screen %+v", sc)
	}
	j.Act(flow.Input{Action: ActRescueNext, Values: map[string]string{"setPassword": "on", "newPassword": rescuePW,
		"newPasswordAgain": rescuePW, "clearTwoFactor": "on"}})
	if sc := j.Screen(); sc.Title != "Rescue carol on 203.0.113.9?" {
		t.Fatalf("confirm screen %+v", sc)
	}
}

// The rescue asks for the SSH secret, lists the accounts, and waits on the
// page for the account, the choice and the confirmation; the agent can
// answer none of it, and the new password reaches the rescue and nothing
// else.
func TestARescueIsChosenAndConfirmedOnThePageAlone(t *testing.T) {
	w := rescueWorld(t)
	j := w.start(t, KindRescueAccount, box, Params{Account: "carol"})
	givePassword(t, j)
	s := waitFor(t, j, "the rescue's screens", waiting(WaitRescue))
	if !strings.Contains(s.Next, "never in chat") {
		t.Fatalf("next %q", s.Next)
	}
	sameCalls(t, w.fake.callList(), "ListAccounts")
	pick := j.Screen()
	if f := screenField(pick, "account"); f.Value != "carol" || len(f.Options) != 2 {
		t.Fatalf("pick %+v", f)
	}
	for _, a := range []string{"approved", "reset", "confirm", "carol", rescuePW} {
		refused(t, j.Answer(a), "answer-refused")
	}
	toRescueConfirm(t, j)
	for _, a := range []string{"approved", "confirm", "rescue"} {
		refused(t, j.Answer(a), "answer-refused")
	}
	sameCalls(t, w.fake.callList(), "ListAccounts")
	j.Act(flow.Input{Action: ActConfirm})
	s = ended(t, j)
	if s.Status != StatusDone {
		t.Fatalf("final %+v", s)
	}
	sameCalls(t, w.fake.callList(), "ListAccounts", "RescueAccount")
	if r := w.fake.rescues[0]; r != (flow.RescueRequest{Account: "carol", NewPassword: rescuePW, ClearTwoFactor: true, ExpectServerID: "9fd50944021c8ecb"}) {
		t.Fatalf("rescue %+v", r)
	}
	want := map[string]any{"account": "carol", "role": "user", "passwordSet": true, "twoFactorCleared": true,
		"serverVersion": "1.6.3", "othersHidden": false}
	for k, v := range want {
		if s.Result[k] != v {
			t.Fatalf("result %v, want %s = %v", s.Result, k, v)
		}
	}
	if len(s.Result) != len(want) {
		t.Fatalf("result %v", s.Result)
	}
	if !strings.Contains(s.Next, "new password is set for carol") {
		t.Fatalf("next %q", s.Next)
	}
}

// The page refuses what cannot run: no account, nothing chosen, two
// passwords that differ, a short one; Back drops the typed password.
func TestTheRescuePageRefusesWhatCannotRun(t *testing.T) {
	w := rescueWorld(t)
	j := w.start(t, KindRescueAccount, flow.ConnectForm{Host: "203.0.113.9", Auth: "agent"}, Params{})
	waitFor(t, j, "the rescue's screens", waiting(WaitRescue))
	j.Act(flow.Input{Action: ActRescueNext, Values: map[string]string{"account": "mallory"}})
	if sc := j.Screen(); sc.Notice == "" || !strings.HasPrefix(sc.Title, "Account rescue") {
		t.Fatalf("pick %+v", sc)
	}
	j.Act(flow.Input{Action: ActRescueNext, Values: map[string]string{"account": "carol"}})
	for _, c := range []struct {
		values map[string]string
		field  string
	}{
		{map[string]string{}, "setPassword"},
		{map[string]string{"setPassword": "on", "newPassword": rescuePW, "newPasswordAgain": rescuePW + "x"}, "newPasswordAgain"},
		{map[string]string{"setPassword": "on", "newPassword": "short", "newPasswordAgain": "short"}, "newPassword"},
	} {
		j.Act(flow.Input{Action: ActRescueNext, Values: c.values})
		sc := j.Screen()
		if screenField(sc, c.field).Error == "" || sc.Title != "Rescue carol on 203.0.113.9" {
			t.Fatalf("%v: %+v", c.values, sc)
		}
	}
	j.Act(flow.Input{Action: ActRescueNext, Values: map[string]string{"setPassword": "on", "newPassword": rescuePW, "newPasswordAgain": rescuePW}})
	j.Act(flow.Input{Action: ActRescueBack})
	j.mu.Lock()
	held := j.wait.rescue.password
	j.mu.Unlock()
	if held != "" {
		t.Fatal("the new password outlived Back")
	}
	if b, _ := json.Marshal(j.Screen()); strings.Contains(string(b), rescuePW) {
		t.Fatal("the page carries the new password")
	}
}

// Whatever a run prints that holds the new password is hidden in the log.
func TestTheNewPasswordIsHiddenInTheLog(t *testing.T) {
	w := rescueWorld(t)
	w.fake.rescueEcho = true
	j := w.start(t, KindRescueAccount, flow.ConnectForm{Host: "203.0.113.9", Auth: "agent"}, Params{})
	toRescueConfirm(t, j)
	j.Act(flow.Input{Action: ActConfirm})
	s := ended(t, j)
	if strings.Join(s.Log, "\n") != "the box said [hidden]" {
		t.Fatalf("log %q", s.Log)
	}
}

// A refusal from the box keeps its code; the job fails.
func TestARescueFailureKeepsItsCode(t *testing.T) {
	for _, code := range []string{"password-common", "unit-not-back", "admins-only", "server-changed"} {
		w := rescueWorld(t)
		w.fake.rescueErr = &flow.CodedError{Code: code, Message: code}
		j := w.start(t, KindRescueAccount, flow.ConnectForm{Host: "203.0.113.9", Auth: "agent"}, Params{})
		toRescueConfirm(t, j)
		j.Act(flow.Input{Action: ActConfirm})
		s := ended(t, j)
		if s.Status != StatusFailed || s.Error.Code != code {
			t.Fatalf("final %+v", s)
		}
	}
}

// A changed listed server is refused before anything is asked or dialled,
// as the reset and the removal are.
func TestARescueRefusesAChangedServerBeforeAskingAnything(t *testing.T) {
	w := newRunWorld(t, listedBox)
	w.fake.status = native.Status{State: "changed", ServerID: "sid-new"}
	j := w.start(t, KindRescueAccount, box, Params{})
	s := ended(t, j)
	if s.Status != StatusFailed || s.Error == nil || s.Error.Code != "server-changed" {
		t.Fatalf("final %+v", s)
	}
	sameCalls(t, w.fake.callList(), "Identity")
}

// Below 1.6.3 the list's note reaches the log, and the result says others
// are hidden.
func TestAnOlderServersRescueSaysOthersAreHidden(t *testing.T) {
	w := rescueWorld(t)
	w.fake.accountList = flow.AccountList{Version: "1.4.0", AdminsOnly: true, Note: "This server (1.4.0) lists administrators only.",
		Accounts: []flow.RescueAccount{{Name: "carol", Role: "admin", Standing: "unknown"}}}
	w.fake.rescueRes = flow.RescueResult{Account: flow.RescueAccount{Name: "carol", Role: "admin"}, Version: "1.4.0", AdminsOnly: true, PasswordSet: true}
	j := w.start(t, KindRescueAccount, flow.ConnectForm{Host: "203.0.113.9", Auth: "agent"}, Params{})
	waitFor(t, j, "the rescue's screens", waiting(WaitRescue))
	if sc := j.Screen(); !strings.Contains(screenField(sc, "admins-only").Value, "lists administrators only") {
		t.Fatalf("pick %+v", sc)
	}
	j.Act(flow.Input{Action: ActRescueNext, Values: map[string]string{"account": "carol"}})
	j.Act(flow.Input{Action: ActRescueNext, Values: map[string]string{"setPassword": "on", "newPassword": rescuePW, "newPasswordAgain": rescuePW}})
	j.Act(flow.Input{Action: ActConfirm})
	s := ended(t, j)
	if s.Status != StatusDone || s.Result["othersHidden"] != true || !strings.Contains(strings.Join(s.Log, "\n"), "administrators only") {
		t.Fatalf("final %+v", s)
	}
}

func TestARescueRefusesABadAccountName(t *testing.T) {
	w := rescueWorld(t)
	j := w.start(t, KindRescueAccount, box, Params{Account: "carol;reboot"})
	if s := ended(t, j); s.Status != StatusFailed || s.Error.Code != "bad-params" {
		t.Fatalf("final %+v", s)
	}
	sameCalls(t, w.fake.callList())
}

func screenField(s flow.Screen, id string) flow.Field {
	for _, f := range s.Fields {
		if f.ID == id {
			return f
		}
	}
	return flow.Field{}
}

// On a server that lists administrators only, the job window offers an
// account it does not list (the proposed one filled in) for turning
// two-factor off alone.
func TestAJobOffersAnUnlistedAccountsFactorOnAnOlderServer(t *testing.T) {
	w := rescueWorld(t)
	w.fake.accountList = flow.AccountList{Version: "1.4.0", AdminsOnly: true, Note: "lists administrators only",
		Accounts: []flow.RescueAccount{{Name: "alice", Role: "admin", Standing: "active"}}}
	w.fake.rescueRes = flow.RescueResult{Account: flow.RescueAccount{Name: "bob"}, Version: "1.4.0", AdminsOnly: true, TwoFactorCleared: true}
	j := w.start(t, KindRescueAccount, flow.ConnectForm{Host: "203.0.113.9", Auth: "agent"}, Params{Account: "bob", ClearTwoFactor: true})
	waitFor(t, j, "the rescue's screens", waiting(WaitRescue))
	sc := j.Screen()
	if screenField(sc, "account").Value != flow.RescueOtherAccount || screenField(sc, "otherAccount").Value != "bob" {
		t.Fatalf("pick %+v", sc.Fields)
	}
	j.Act(flow.Input{Action: ActRescueNext, Values: map[string]string{"account": flow.RescueOtherAccount, "otherAccount": "bob"}})
	sc = j.Screen()
	if sc.Title != "Rescue bob on 203.0.113.9" || screenField(sc, "setPassword").ID != "" || screenField(sc, "clearTwoFactor").Value != "on" {
		t.Fatalf("action %+v", sc)
	}
	j.Act(flow.Input{Action: ActRescueNext, Values: map[string]string{"setPassword": "on", "newPassword": rescuePW, "newPasswordAgain": rescuePW}})
	if sc := j.Screen(); sc.Title != "Rescue bob on 203.0.113.9" {
		t.Fatalf("a password for an unlisted account went through: %+v", sc)
	}
	j.Act(flow.Input{Action: ActRescueNext, Values: map[string]string{"clearTwoFactor": "on"}})
	j.Act(flow.Input{Action: ActConfirm})
	if s := ended(t, j); s.Status != StatusDone {
		t.Fatalf("final %+v", s)
	}
	if r := w.fake.rescues[0]; r.Account != "bob" || r.NewPassword != "" || !r.ClearTwoFactor {
		t.Fatalf("rescue %+v", r)
	}
}

// A rescue that fails once the box saved the change still reports it.
func TestAFailureAfterTheChangeReportsWhatWasSaved(t *testing.T) {
	w := rescueWorld(t)
	w.fake.rescueErr = &flow.CodedError{Message: "the change is saved, but starting the service failed (exit 1)"}
	w.fake.rescueRes = flow.RescueResult{PasswordSet: true, TwoFactorCleared: true}
	j := w.start(t, KindRescueAccount, flow.ConnectForm{Host: "203.0.113.9", Auth: "agent"}, Params{})
	toRescueConfirm(t, j)
	j.Act(flow.Input{Action: ActConfirm})
	s := ended(t, j)
	if s.Status != StatusFailed || s.Result["passwordSet"] != true || s.Result["twoFactorCleared"] != true ||
		!strings.Contains(s.Error.Message, "change is saved") {
		t.Fatalf("final %+v", s)
	}
}
