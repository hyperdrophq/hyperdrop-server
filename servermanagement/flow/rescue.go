package flow

import (
	"context"
	"errors"
	"net"
	"regexp"
	"strconv"
	"strings"

	"hyperdrop/core/accountrule"
	"hyperdrop/servermanagement/servers"
)

// Account rescue: the Recover flow. It lists every account on a box over
// SSH, the person picks one, chooses a new password, turning its second
// factor off, or both, and confirms once, naming the account and the host.
// The screens' fields and sentences are exported for the job window, which
// asks the same things.

// The pick and action screens' field IDs. FieldRescueOther is the name
// typed for RescueOtherAccount, the pick a server that lists
// administrators only offers for any other account.
const (
	FieldRescueAccount       = "account"
	FieldRescueOther         = "otherAccount"
	FieldRescueSetPassword   = "setPassword"
	FieldRescuePassword      = "newPassword"
	FieldRescuePasswordAgain = "newPasswordAgain"
	FieldRescueClearFactor   = "clearTwoFactor"
)

// RescueChoice is what the action screen chose: SetPassword with the new
// password typed twice, ClearTwoFactor, or both.
type RescueChoice struct {
	SetPassword    bool
	Password       string
	Again          string
	ClearTwoFactor bool
}

// ReadRescueChoice reads the action screen's values. A password is taken
// exactly as typed: spaces may belong to it.
func ReadRescueChoice(v map[string]string) RescueChoice {
	return RescueChoice{
		SetPassword:    v[FieldRescueSetPassword] == "on",
		Password:       v[FieldRescuePassword],
		Again:          v[FieldRescuePasswordAgain],
		ClearTwoFactor: v[FieldRescueClearFactor] == "on",
	}
}

// RescueOtherAccount is the pick screen's choice of an account a server
// that lists administrators only does not list.
const RescueOtherAccount = "*other"

// rescueNameRe is the names a rescue's commands carry: the server's rule
// (metadb.ValidUsername) without a leading "." or "-"
// (provision.ValidAccountName).
var rescueNameRe = regexp.MustCompile(`^[a-z0-9_][a-z0-9._-]{2,31}$`)

// ProposeRescuePick is the pick screen's choice for a proposed account: the
// account itself when list holds it, RescueOtherAccount with the name
// typed in when a list of administrators only does not, else nothing.
func ProposeRescuePick(list AccountList, proposed string) (selected, other string) {
	proposed = strings.TrimSpace(proposed)
	if _, ok := list.Find(proposed); ok {
		return proposed, ""
	}
	if list.AdminsOnly && proposed != "" {
		return RescueOtherAccount, proposed
	}
	return "", ""
}

// PickRescueAccount reads the pick screen's values: a listed account, or,
// on a list of administrators only, another name typed in, which only has
// its second factor turned off. It answers the refusal sentence instead
// when the values pick nothing it can rescue.
func PickRescueAccount(list AccountList, v map[string]string) (RescueAccount, string) {
	name := strings.TrimSpace(v[FieldRescueAccount])
	if name == RescueOtherAccount && list.AdminsOnly {
		name = strings.TrimSpace(v[FieldRescueOther])
		if a, ok := list.Find(name); ok {
			return a, ""
		}
		if !rescueNameRe.MatchString(name) {
			return RescueAccount{}, "Type the account's name: 3 to 32 lowercase letters, digits, dots, underscores and hyphens, not starting with a dot or a hyphen."
		}
		return RescueAccount{Name: name, Standing: "unknown", Unlisted: true}, ""
	}
	if a, ok := list.Find(name); ok {
		return a, ""
	}
	return RescueAccount{}, "Choose the account to rescue."
}

// CheckRescueChoice is the action screen's refusals by field ID, empty when
// c can run on acct: something chosen, a new password both times alike and
// within the server's length rule, and a factor to turn off only on an
// account that may have one. An unlisted account takes no password.
func CheckRescueChoice(acct RescueAccount, c RescueChoice) map[string]string {
	errs := map[string]string{}
	clear := c.ClearTwoFactor && acct.TwoFactor != "off"
	if acct.Unlisted && c.SetPassword {
		errs[FieldRescueSetPassword] = "This server lists administrators only, so only two-factor can be turned off for " + acct.Name + "."
		return errs
	}
	if !c.SetPassword && !clear {
		errs[FieldRescueSetPassword] = "Choose what to change: a new password, turning off two-factor, or both."
		return errs
	}
	if c.SetPassword {
		switch {
		case c.Password == "":
			errs[FieldRescuePassword] = "Enter the new password."
		case c.Again != c.Password:
			errs[FieldRescuePasswordAgain] = "The two passwords differ: type the same one twice."
		}
		if c.Password != "" {
			if _, sentence := accountrule.ChosenPasswordRefusal(c.Password); sentence != "" {
				errs[FieldRescuePassword] = sentence
			}
		}
	}
	return errs
}

// standingText is how a listed account's standing reads.
func standingText(standing string) string {
	switch standing {
	case "active":
		return "can sign in"
	case "suspended":
		return "suspended"
	case "expired":
		return "expired"
	}
	return "sign-in unknown"
}

// RescueOptionTitle is one account's line on the pick screen: name, role,
// whether it can sign in and its two-factor.
func RescueOptionTitle(a RescueAccount) string {
	role := "user"
	if a.Role == "admin" {
		role = "administrator"
	}
	parts := []string{a.Name, role, standingText(a.Standing)}
	switch a.TwoFactor {
	case "on":
		parts = append(parts, "two-factor on")
	case "off":
		parts = append(parts, "two-factor off")
	}
	return strings.Join(parts, " · ")
}

// RescuePickFields are the pick screen's fields: the accounts as one
// choice, with selected chosen; on a list of administrators only, a last
// choice for any other account (two-factor only) with its name field
// holding other, and the note saying why; and the sentence naming the
// accounts left out, when there are any. A list with nothing to pick says
// so instead.
func RescuePickFields(list AccountList, selected, other, err string) []Field {
	var out []Field
	if len(list.Accounts) == 0 && !list.AdminsOnly {
		out = append(out, Field{ID: "empty", Kind: KindNote, Value: "This server holds no account to rescue."})
	} else {
		pick := Field{ID: FieldRescueAccount, Kind: KindChoice, Label: "Account", Value: selected, Error: err}
		for _, a := range list.Accounts {
			pick.Options = append(pick.Options, Option{ID: a.Name, Title: RescueOptionTitle(a)})
		}
		if list.AdminsOnly {
			pick.Options = append(pick.Options, Option{ID: RescueOtherAccount, Title: "Another account: turn off two-factor only"})
		}
		out = append(out, pick)
		if list.AdminsOnly {
			out = append(out, Field{ID: FieldRescueOther, Kind: KindText, Label: "Account name", Value: other,
				When: &When{Field: FieldRescueAccount, Equals: RescueOtherAccount}})
		}
	}
	if list.Note != "" {
		out = append(out, Field{ID: "admins-only", Kind: KindNote, Value: list.Note})
	}
	if list.Hidden != "" {
		out = append(out, Field{ID: "hidden", Kind: KindNote, Value: list.Hidden})
	}
	return out
}

// RescueCanPick reports whether the pick screen offers anything to pick.
func RescueCanPick(list AccountList) bool { return len(list.Accounts) > 0 || list.AdminsOnly }

// RescueActionFields are the action screen's fields for acct: the new
// password typed twice and turning two-factor off, each behind its toggle
// (setPassword and clearTwoFactor are "on" or ""), and what either does.
// The secret fields are never filled.
func RescueActionFields(acct RescueAccount, setPassword, clearTwoFactor string, errs map[string]string) []Field {
	name := acct.Name
	if acct.Unlisted {
		return []Field{
			{ID: "unlisted", Kind: KindNote, Value: "This server lists administrators only, so for " + name +
				" only two-factor can be turned off here. Update the server to set its password, or reset it in HyperDrop signed in as an administrator."},
			{ID: FieldRescueClearFactor, Kind: KindToggle, Label: "Turn off two-factor", Value: clearTwoFactor, Error: errs[FieldRescueSetPassword],
				Help: name + " signs in with just the password, then sets up a fresh second factor."},
		}
	}
	out := []Field{
		{ID: FieldRescueSetPassword, Kind: KindToggle, Label: "Set a new password", Value: setPassword, Error: errs[FieldRescueSetPassword]},
		{ID: FieldRescuePassword, Kind: KindSecret, Label: "New password", Error: errs[FieldRescuePassword],
			When: &When{Field: FieldRescueSetPassword, Equals: "on"},
			Help: name + " is signed out on every device. Shares and links are untouched."},
		{ID: FieldRescuePasswordAgain, Kind: KindSecret, Label: "New password again", Error: errs[FieldRescuePasswordAgain],
			When: &When{Field: FieldRescueSetPassword, Equals: "on"}},
	}
	if acct.TwoFactor == "off" {
		out = append(out, Field{ID: "factor-off", Kind: KindNote, Value: "Two-factor is already off for " + name + "."})
	} else {
		out = append(out, Field{ID: FieldRescueClearFactor, Kind: KindToggle, Label: "Turn off two-factor",
			Value: clearTwoFactor, Help: name + " signs in with just the password, then sets up a fresh second factor."})
	}
	if note := standingNote(acct); note != "" {
		out = append(out, Field{ID: "standing", Kind: KindNote, Value: note})
	}
	return out
}

// standingNote says that a rescued account still cannot sign in when it
// is suspended or expired.
func standingNote(acct RescueAccount) string {
	switch acct.Standing {
	case "suspended":
		return acct.Name + " is suspended: it still cannot sign in until an administrator reactivates it."
	case "expired":
		return acct.Name + " has expired: it still cannot sign in until an administrator extends it."
	}
	return ""
}

// RescueConfirmTitle is the confirmation's title, naming the account and
// the host.
func RescueConfirmTitle(account, host string) string {
	return "Rescue " + account + " on " + host + "?"
}

// RescueConfirmText is the confirmation's sentences: what changes, and that
// the server pauses while it does. serverID, when set, is the identity of
// a box the list does not hold, which the person checks before confirming.
func RescueConfirmText(account, host string, setPassword, clearTwoFactor bool, serverID string) []string {
	var what string
	switch {
	case setPassword && clearTwoFactor:
		what = "Sets a new password for " + account + " and turns its two-factor off. " + account + " is signed out on every device."
	case setPassword:
		what = "Sets a new password for " + account + ". " + account + " is signed out on every device."
	default:
		what = "Turns two-factor off for " + account + ". " + account + " then signs in with just the password and sets up a fresh second factor."
	}
	out := []string{what, "HyperDrop on " + host + " stops for a few seconds while this runs. Shares and links are untouched."}
	if serverID != "" {
		out = append(out, "This box answers as HyperDrop server "+serverID+".")
	}
	return out
}

// RescueOutcome is the sentences a finished rescue reports.
func RescueOutcome(res RescueResult, asked RescueRequest) []string {
	name := res.Account.Name
	if name == "" {
		name = asked.Account
	}
	var out []string
	if res.PasswordSet {
		out = append(out, "The new password is set for "+name+", who is signed out on every device.")
	}
	switch {
	case asked.ClearTwoFactor && res.TwoFactorCleared:
		out = append(out, "Two-factor is off for "+name+": sign in with just the password, then set up a fresh second factor.")
	case asked.ClearTwoFactor:
		out = append(out, name+" had no second factor on this server; there was nothing to turn off.")
	}
	if note := standingNote(res.Account); note != "" {
		out = append(out, note)
	}
	return out
}

// RescueStepLabel is the row title for one of the account rescue's steps;
// an unknown step shows its own name.
func RescueStepLabel(step string) string {
	switch step {
	case "connect":
		return "Connecting over SSH"
	case "check":
		return "Reading the accounts"
	case "stop":
		return "Pausing the server"
	case "edit":
		return "Changing the account"
	case "start":
		return "Starting the server again"
	case "verify":
		return "Checking it came back"
	}
	return step
}

// ---- the wizard's screens ----

// rescueList runs the read pass on the connect screen's values and, once it
// answers, shows the pick screen. The screen stays busy while it runs; a
// refused credential lands on its field, anything else is the notice.
func (f *Flow) rescueList(ctx context.Context, v map[string]string) {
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
	f.rescuing = true
	f.busyText = "Reading the accounts on " + c.Host + "…"
	f.mu.Unlock()
	f.show()
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		list, err := f.a.ListAccounts(ctx, c, f.stepRows(RescueStepLabel))
		listed := f.isListed(c.Host, c.Port)
		f.mu.Lock()
		f.rescuing = false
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
		f.rows = nil
		f.accounts = &list
		f.rescueUnlisted = !listed
		f.account, f.otherAccount = ProposeRescuePick(list, f.account)
		f.step = "recover-pick"
		f.mu.Unlock()
		f.show()
	}()
}

// rescueAct handles the account rescue past its connect screen.
func (f *Flow) rescueAct(ctx context.Context, step string, in Input) {
	f.mu.Lock()
	f.errs = map[string]string{}
	f.say("", "")
	switch {
	case step == "recover-pick" && in.Action == "back":
		f.step = "recover-connect"
		f.accounts = nil
	case step == "recover-pick" && in.Action == "next":
		f.account, f.otherAccount = strings.TrimSpace(in.Values[FieldRescueAccount]), strings.TrimSpace(in.Values[FieldRescueOther])
		acct, refusal := PickRescueAccount(*f.accounts, in.Values)
		if refusal != "" {
			id := FieldRescueAccount
			if f.account == RescueOtherAccount {
				id = FieldRescueOther
			}
			f.errs[id] = refusal
			break
		}
		if f.picked.Name != "" && acct.Name != f.picked.Name {
			f.setPassword, f.clearTwoFactor = "", ""
		}
		if acct.Unlisted {
			f.setPassword, f.clearTwoFactor = "", "on"
		}
		f.picked = acct
		f.step = "recover-action"
	case step == "recover-action" && in.Action == "back":
		f.step = "recover-pick"
		f.newPassword = ""
	case step == "recover-action" && in.Action == "next":
		c := ReadRescueChoice(in.Values)
		f.setPassword, f.clearTwoFactor = in.Values[FieldRescueSetPassword], in.Values[FieldRescueClearFactor]
		if errs := CheckRescueChoice(f.picked, c); len(errs) > 0 {
			f.errs = errs
			break
		}
		f.newPassword = ""
		if c.SetPassword {
			f.newPassword = c.Password
		}
		f.step = "recover-confirm"
	case step == "recover-confirm" && in.Action == "back":
		f.step = "recover-action"
		f.newPassword = ""
		f.rows = nil
	case step == "recover-confirm" && in.Action == "rescue":
		f.mu.Unlock()
		f.rescueStart(ctx)
		return
	case step == "recover-done" && in.Action == "finish":
		f.mu.Unlock()
		f.finishRun(ctx)
		return
	default:
		f.mu.Unlock()
		return
	}
	f.mu.Unlock()
	f.show()
}

// rescueRequest is the rescue the confirm screen runs. Called with f.mu
// held.
func (f *Flow) rescueRequest() RescueRequest {
	r := RescueRequest{Account: f.picked.Name, NewPassword: f.newPassword,
		ClearTwoFactor: f.clearTwoFactor == "on" && f.picked.TwoFactor != "off"}
	if f.accounts != nil {
		r.ExpectServerID = f.accounts.ServerID
	}
	return r
}

// rescueStart runs the rescue on its own goroutine, drawing each of its
// steps as a row. On success the done screen follows and the SSH secrets
// and the new password are dropped. A password the server refuses goes
// back to the action screen with the refusal on the field; a refused SSH
// credential goes back to the connect screen; anything else stays on the
// confirm screen as the notice.
func (f *Flow) rescueStart(ctx context.Context) {
	f.mu.Lock()
	c, r := f.connect, f.rescueRequest()
	f.rows = nil
	f.rescuing = true
	f.busyText = "Rescuing " + r.Account + " on " + c.Host + "…"
	f.mu.Unlock()
	f.show()
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		res, err := f.a.RescueAccount(ctx, c, r, f.stepRows(RescueStepLabel))
		f.mu.Lock()
		f.rescuing = false
		f.busyText = ""
		if err != nil {
			f.finishRunning("failed")
			var code string
			var ce *CodedError
			if errors.As(err, &ce) {
				code = ce.Code
			}
			switch {
			case strings.HasPrefix(code, "password-"):
				f.step = "recover-action"
				f.newPassword = ""
				f.rows = nil
				f.errs = map[string]string{FieldRescuePassword: err.Error()}
			case sshAuthError(err) != nil:
				f.step = "recover-connect"
				f.newPassword = ""
				f.accounts = nil
				f.rows = nil
				f.placeConnectError(err)
			default:
				f.say(err.Error(), ToneError)
			}
			f.mu.Unlock()
			f.show()
			return
		}
		f.finishRunning("done")
		f.rescued = &res
		f.rescueAsked = r
		f.rescueAsked.NewPassword = ""
		f.newPassword = ""
		f.connect.Password, f.connect.KeyPassphrase = "", ""
		f.step = "recover-done"
		f.mu.Unlock()
		f.show()
	}()
}

// renderRescue draws the account rescue's screens. Called with f.mu held.
func (f *Flow) renderRescue(s *Screen) {
	host := f.connect.Host
	switch f.step {
	case "recover-connect":
		s.Title = "Account rescue over SSH"
		s.Sub = "Lists every account on the server. HyperDrop keeps running until you confirm a change."
		s.Fields = f.connectFields()
		s.Progress = append([]ProgressRow(nil), f.rows...)
		s.Actions = append(f.backHome(), Action{ID: "list", Label: "List accounts", Primary: true, Enter: true})
	case "recover-pick":
		s.Title = "Account rescue · " + host
		if f.accounts.Version != "" {
			s.Title += " (HyperDrop " + f.accounts.Version + ")"
		}
		s.Sub = "Pick the account to rescue. HyperDrop keeps running until you confirm."
		s.Fields = RescuePickFields(*f.accounts, f.account, f.otherAccount, f.errs[FieldRescueAccount])
		for i := range s.Fields {
			if s.Fields[i].ID == FieldRescueOther {
				s.Fields[i].Error = f.errs[FieldRescueOther]
			}
		}
		s.Actions = []Action{{ID: "back", Label: "Back"}}
		if RescueCanPick(*f.accounts) {
			s.Actions = append(s.Actions, Action{ID: "next", Label: "Next", Primary: true, Enter: true})
		}
	case "recover-action":
		s.Title = "Rescue " + f.picked.Name + " on " + host
		s.Fields = RescueActionFields(f.picked, f.setPassword, f.clearTwoFactor, f.errs)
		s.Actions = []Action{{ID: "back", Label: "Back"}, {ID: "next", Label: "Continue", Primary: true, Enter: true}}
	case "recover-confirm":
		r := f.rescueRequest()
		s.Title = RescueConfirmTitle(r.Account, host)
		serverID := ""
		if f.rescueUnlisted {
			serverID = f.accounts.ServerID
		}
		for i, text := range RescueConfirmText(r.Account, host, r.NewPassword != "", r.ClearTwoFactor, serverID) {
			s.Fields = append(s.Fields, Field{ID: "confirm-" + string(rune('a'+i)), Kind: KindNote, Value: text})
		}
		s.Progress = append([]ProgressRow(nil), f.rows...)
		s.Actions = []Action{{ID: "back", Label: "Back"}, {ID: "rescue", Label: "Rescue " + r.Account, Primary: true}}
	case "recover-done":
		s.Title = f.rescued.Account.Name + " is rescued"
		if f.rescued.Account.Name == "" {
			s.Title = "The account is rescued"
		}
		for i, text := range RescueOutcome(*f.rescued, f.rescueAsked) {
			s.Fields = append(s.Fields, Field{ID: "result-" + string(rune('a'+i)), Kind: KindNote, Value: text})
		}
		s.Progress = append([]ProgressRow(nil), f.rows...)
		s.Actions = []Action{{ID: "finish", Label: "Done", Primary: true}}
	}
}

// isListed reports whether the server list holds host and port; without a
// list, or with one that cannot be read, nothing is listed. A port of 0 is
// 22.
func (f *Flow) isListed(host string, port int) bool {
	if f.List == nil {
		return false
	}
	rows, err := f.List.Load()
	if err != nil {
		return false
	}
	if port == 0 {
		port = 22
	}
	_, ok := servers.Find(rows, net.JoinHostPort(host, strconv.Itoa(port)))
	return ok
}
