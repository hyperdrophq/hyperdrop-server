package jobs

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"hyperdrop/core/accountrule"
	"hyperdrop/servermanagement/flow"
)

// DesktopDownloadURL is where the credentials screen sends a person who
// has no HyperDrop Desktop to open the join code in.
const DesktopDownloadURL = "https://gethyperdrop.com/downloads/macos/"

// nothingToDo is the line under the title while the job waits for nobody.
// A window closed now opens again at the job's next wait
// (Windows.Show), so it comes back when it is needed.
const nothingToDo = "Nothing to do right now. You can close this window; it comes back when you're needed."

// Screen is what the job's page draws now, in the wizard's field kinds.
// The panel names the job, who asked and the job's steps, with Cancel job
// on every screen but the final one; the content has a title saying what
// the job needs now, the fields and actions of the current wait, and the
// log. A secret field is never filled, and the credentials appear only in
// the reveal while the credentials wait shows them.
func (j *Job) Screen() flow.Screen {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.render()
}

// render builds the screen. The caller holds j.mu.
func (j *Job) render() flow.Screen {
	s := flow.Screen{
		Screen:     "job-running",
		Flow:       string(j.kind),
		Panel:      flow.Panel{Title: j.panelTitle(), Who: "Requested by " + j.agentName()},
		Notice:     j.notice,
		NoticeTone: noticeTone(j.notice),
		Finished:   j.ended(),
	}
	for _, st := range j.steps {
		s.Panel.Steps = append(s.Panel.Steps, flow.RailItem{ID: st.ID, Title: st.Label, State: stepState(st.State)})
	}
	if len(j.log) > 0 {
		s.Log = append([]string(nil), j.log...)
	}

	if j.ended() {
		j.renderEnd(&s)
		return s
	}
	s.Title, s.Sub = j.progressTitle(), nothingToDo
	if w := j.wait; w != nil {
		s.Screen = "job-" + string(w.kind)
		s.Sub = ""
		switch w.kind {
		case WaitPassword:
			j.renderPassword(&s, w)
		case WaitConfirm:
			j.renderConfirm(&s, w)
		case WaitQuestion:
			j.renderQuestion(&s, w.question)
		case WaitApproval:
			j.renderApproval(&s, w)
		case WaitCredentials:
			j.renderCredentials(&s)
		case WaitHostKey:
			j.renderHostKey(&s, w)
		case WaitRescue:
			j.renderRescue(&s, w)
		}
	}
	s.Panel.Actions = []flow.Action{{ID: ActCancel, Label: "Cancel job"}}
	return s
}

// panelTitle names the job, and once it has finished where the server is
// now: an install shows the server it revealed or reported. The caller
// holds j.mu.
func (j *Job) panelTitle() string {
	host := j.target.Host
	finished := j.final == StatusDone
	switch j.kind {
	case KindInstall:
		if server := j.creds.Server; server != "" {
			return "HyperDrop is running on " + hostOf(server)
		}
		if finished {
			if server, _ := j.result["server"].(string); server != "" {
				host = hostOf(server)
			}
			return "HyperDrop is running on " + host
		}
	case KindResetTwoFactor:
		if finished {
			account, _ := j.result["account"].(string)
			if account == "" {
				account = strings.TrimSpace(j.params.Account)
			}
			return "Two-factor is off for " + account + " on " + host
		}
	case KindRescueAccount:
		if finished {
			account, _ := j.result["account"].(string)
			return account + " is rescued on " + host
		}
	case KindRemove:
		if finished {
			return "HyperDrop is removed from " + host
		}
	case KindConfirmIdentity:
		if finished {
			return "The identity of " + host + " is recorded"
		}
	}
	return title(j.kind, host)
}

// hostOf is the host a server URL names, or the URL itself when it names
// none.
func hostOf(server string) string {
	if u, err := url.Parse(server); err == nil && u.Host != "" {
		return u.Host
	}
	return server
}

// progressTitle says what the job is doing while it waits for nobody: the
// running step, else the kind's work. The caller holds j.mu.
func (j *Job) progressTitle() string {
	for i := len(j.steps) - 1; i >= 0; i-- {
		if st := j.steps[i]; st.State == "running" && st.Label != "" {
			return st.Label + "\u2026"
		}
	}
	switch j.kind {
	case KindResetTwoFactor:
		return "Resetting two-factor\u2026"
	case KindRescueAccount:
		return "Rescuing an account\u2026"
	case KindRemove:
		return "Removing HyperDrop\u2026"
	case KindConfirmIdentity:
		return "Checking the server\u2026"
	}
	return "Installing\u2026"
}

// stepState is a job step's state as the panel draws it: a running step
// is the current one and a pending step is upcoming.
func stepState(state string) string {
	switch state {
	case "running":
		return "current"
	case "pending":
		return "upcoming"
	}
	return state
}

func title(k Kind, host string) string {
	switch k {
	case KindResetTwoFactor:
		return "Resetting two-factor on " + host
	case KindRescueAccount:
		return "Account rescue on " + host
	case KindRemove:
		return "Removing HyperDrop from " + host
	case KindConfirmIdentity:
		return "Confirming the identity of " + host
	}
	return "Setting up HyperDrop on " + host
}

func noticeTone(notice string) string {
	if notice == "" {
		return ""
	}
	return flow.ToneError
}

// agentName is who the page says asked for the job.
func (j *Job) agentName() string {
	if a := strings.TrimSpace(j.agent); a != "" {
		return a
	}
	return "your AI agent"
}

// agentSubject is agentName at the start of a sentence.
func (j *Job) agentSubject() string {
	a := j.agentName()
	if strings.TrimSpace(j.agent) == "" {
		return "Y" + a[1:]
	}
	return a
}

// renderPassword asks for the SSH password, or the key's passphrase, with
// the login and the host key the server must present under the title and
// a tip toward a key when the job signs in with a password.
func (j *Job) renderPassword(s *flow.Screen, w *pending) {
	s.Sub = "for " + j.login()
	if j.hostKey != "" {
		s.Sub += ", which must present host key " + j.hostKey
	}
	if w.needPassphrase {
		s.Title = "Your agent needs your SSH key's passphrase"
		if j.target.KeyPath != "" {
			s.Sub = "for " + j.target.KeyPath + ", signing in as " + strings.TrimPrefix(s.Sub, "for ")
		}
		s.Fields = append(s.Fields,
			flow.Field{ID: "keyPassphrase", Kind: flow.KindSecret, Label: "SSH key passphrase"},
			flow.Field{ID: "secrecy", Kind: flow.KindSafe,
				Value: "The passphrase unlocks your SSH key on this computer. " + j.agentSubject() + " never sees it, and it is not saved."})
	} else {
		s.Title = "Your agent needs the SSH password"
		s.Fields = append(s.Fields,
			flow.Field{ID: "password", Kind: flow.KindSecret, Label: "SSH password"},
			flow.Field{ID: "secrecy", Kind: flow.KindSafe,
				Value: "The password goes straight to your server over SSH. " + j.agentSubject() + " never sees it, and it is not saved."})
		if j.target.Auth == "password" {
			key := "your SSH key"
			if j.target.KeyPath != "" {
				key = j.target.KeyPath
			}
			s.Foot = "Tip: an SSH key means no password at all. Ask your agent to use " + key + "."
		}
	}
	s.Actions = []flow.Action{{ID: ActPassword, Label: "Continue", Primary: true, Enter: true}}
}

// login is the SSH login the job signs in with, user@host.
func (j *Job) login() string {
	if j.target.User == "" {
		return j.target.Host
	}
	return j.target.User + "@" + j.target.Host
}

func (j *Job) renderConfirm(s *flow.Screen, w *pending) {
	if w.install != "" {
		j.renderConfirmInstall(s, w)
		return
	}
	if w.account != "" {
		j.renderConfirmReset(s, w)
		return
	}
	s.Title = "Confirm the removal"
	s.Sub = j.agentSubject() + " asks to remove HyperDrop from " + w.host + "."
	purge := "Kept: the data directory with every share, the DNS records, a free HyperDrop name (release it from your account page) and the box's own login."
	if j.params.Purge {
		purge = "Also deleted: the data directory with every share, and the service user. Kept: the DNS records, a free HyperDrop name (release it from your account page) and the box's own login."
	}
	s.Fields = append(s.Fields,
		flow.Field{ID: "deleted", Kind: flow.KindNote,
			Value: "This removes from " + w.host + ": the HyperDrop service and its update units, the server program, and its configuration."},
		flow.Field{ID: "purge", Kind: flow.KindNote, Value: purge},
		flow.Field{ID: "confirmHost", Kind: flow.KindText, Label: "Type the host name to confirm"})
	s.Actions = []flow.Action{{ID: ActConfirm, Label: "Remove HyperDrop", Primary: true}}
}

// FieldAuditLog is the agent install confirmation's audit log toggle.
const FieldAuditLog = "auditLog"

// renderConfirmInstall asks the person to confirm an install an agent
// started: the login it signs in with, what it puts on the box, the address
// that box then serves, and the new server's audit log, a toggle ticked
// unless the job's parameters chose off.
func (j *Job) renderConfirmInstall(s *flow.Screen, w *pending) {
	s.Title = "Install HyperDrop on " + w.host + "?"
	s.Sub = j.agentSubject() + " asks to install HyperDrop on " + w.host + "."
	user := j.target.User
	if user == "" {
		user = "root"
	}
	login := "Signs in as " + user + " with a password you type next."
	switch j.target.Auth {
	case "agent":
		login = "Signs in as " + user + " with your SSH agent."
	case "key":
		login = "Signs in as " + user + " with the key " + j.target.KeyPath + "."
	}
	s.Fields = append(s.Fields,
		flow.Field{ID: "login", Kind: flow.KindNote, Value: login},
		flow.Field{ID: "installs", Kind: flow.KindNote,
			Value: "This installs on " + w.host + ": the HyperDrop server and its service, which serves " + w.install +
				" on ports 80 and 443, a service user and its data folder, and a swap file when the box has none."},
		flow.Field{ID: FieldAuditLog, Kind: flow.KindToggle, Label: accountrule.AuditTitle, Value: w.auditLog, Help: accountrule.AuditConfirm},
		flow.Field{ID: "until", Kind: flow.KindNote, Value: "Nothing is installed until you confirm."})
	s.Actions = []flow.Action{{ID: ActConfirm, Label: "Install HyperDrop", Primary: true}}
}

// renderConfirmReset asks the person to confirm turning the second factor
// of w.account off on w.host.
func (j *Job) renderConfirmReset(s *flow.Screen, w *pending) {
	s.Title = "Turn off two-factor for " + w.account + "?"
	s.Sub = j.agentSubject() + " asks to turn two-factor off for " + w.account + " on " + w.host + "."
	s.Fields = append(s.Fields, flow.Field{ID: "reset", Kind: flow.KindNote,
		Value: w.account + " then signs in with just the password and sets up a fresh second factor. Nothing else on the server changes."})
	s.Actions = []flow.Action{{ID: ActConfirm, Label: "Turn off two-factor", Primary: true}}
}

// renderRescue draws an account rescue's current screen: the pick, the
// action (the new password typed twice and two-factor off, each behind its
// toggle) or the confirmation naming the account and the host. The secret
// fields are never filled.
func (j *Job) renderRescue(s *flow.Screen, w *pending) {
	rw := w.rescue
	switch rw.stage {
	case "pick":
		s.Title = "Account rescue · " + w.host
		if rw.list.Version != "" {
			s.Title += " (HyperDrop " + rw.list.Version + ")"
		}
		s.Sub = j.agentSubject() + " asks to rescue an account. Pick it here; HyperDrop keeps running until you confirm."
		s.Fields = append(s.Fields, flow.RescuePickFields(rw.list, rw.account, rw.other, "")...)
		s.Actions = []flow.Action{{ID: ActRescueNext, Label: "Next", Primary: true, Enter: true}}
	case "action":
		s.Title = "Rescue " + rw.picked.Name + " on " + w.host
		s.Fields = append(s.Fields, flow.RescueActionFields(rw.picked, rw.setPassword, rw.clearTwoFactor, rw.errs)...)
		s.Fields = append(s.Fields, flow.Field{ID: "secrecy", Kind: flow.KindSafe,
			Value: "A new password goes straight to your server over SSH. " + j.agentSubject() + " never sees it, and it is not saved."})
		s.Actions = []flow.Action{{ID: ActRescueBack, Label: "Back"}, {ID: ActRescueNext, Label: "Continue", Primary: true, Enter: true}}
	case "confirm":
		r := rescueRequest(rw)
		s.Title = flow.RescueConfirmTitle(r.Account, w.host)
		for i, text := range flow.RescueConfirmText(r.Account, w.host, r.NewPassword != "", r.ClearTwoFactor, rw.list.ServerID) {
			s.Fields = append(s.Fields, flow.Field{ID: "confirm-" + string(rune('a'+i)), Kind: flow.KindNote, Value: text})
		}
		s.Actions = []flow.Action{{ID: ActRescueBack, Label: "Back"}, {ID: ActConfirm, Label: "Rescue " + r.Account, Primary: true}}
	}
}

// renderHostKey asks the person to trust the new SSH host key the box
// presented, next to the recorded one.
func (j *Job) renderHostKey(s *flow.Screen, w *pending) {
	recorded := w.recorded
	if recorded == "" {
		recorded = "unknown"
	}
	s.Title = "This server presents a new SSH host key"
	s.Sub = j.agentSubject() + " asks to confirm the identity of " + j.target.Host + ", which now presents a different SSH host key than the one Server Management recorded."
	s.Fields = append(s.Fields,
		flow.Field{ID: "hostkey-recorded", Kind: flow.KindNote, Value: "Recorded key: " + recorded},
		flow.Field{ID: "hostkey-presented", Kind: flow.KindNote, Value: "Key it presents now: " + w.presented},
		flow.Field{ID: "hostkey-warning", Kind: flow.KindNote,
			Value: "Trust it only if you rebuilt or reinstalled this server on purpose and the new key matches the one your provider shows. Otherwise another machine may be answering at this address: cancel the job and nothing is sent to it."})
	s.Actions = []flow.Action{{ID: ActTrustHostKey, Label: "Trust the new key", Primary: true}}
}

// renderQuestion draws a question as the wizard's install screen does.
func (j *Job) renderQuestion(s *flow.Screen, q flow.Question) {
	if q.Kind == "totp" {
		help := ""
		if q.Retry {
			help = "That code was wrong or already used."
		}
		account := strings.TrimSpace(q.Account)
		s.Title = "Enter your authenticator code"
		switch {
		case q.Purpose == flow.PurposeClaim:
			who := "the admin account"
			if account != "" {
				who = account
			}
			s.Title = "Confirm with a new code"
			s.Sub = "Claiming the free name needs a fresh code from " + who + "'s authenticator app: wait for the app to show the next one."
		case account == "":
			s.Sub = "The admin account has two-factor on. Server Management signs in as that account to finish the install."
		default:
			s.Sub = account + " has two-factor on. Server Management signs in as " + account + " to finish the install."
		}
		s.Fields = append(s.Fields,
			flow.Field{ID: "code", Kind: flow.KindText, Label: "Authenticator code", Help: help},
			flow.Field{ID: "secrecy", Kind: flow.KindSafe, Value: "The code goes straight to your server. " + j.agentSubject() + " never sees it."})
		s.Actions = []flow.Action{{ID: ActAnswerCode, Label: "Continue", Primary: true, Enter: true}}
		return
	}
	s.Title = "HyperDrop is already on this server"
	text := "This server already holds HyperDrop data with an admin account"
	if len(q.Admins) > 0 {
		text += " (" + strings.Join(q.Admins, ", ") + ")"
	}
	text += ", and re-installing cannot change its password. Your shares are kept."
	s.Fields = append(s.Fields, flow.Field{ID: "existing", Kind: flow.KindNote, Value: text})
	s.Actions = []flow.Action{{ID: ActAnswerCancel, Label: "Keep it as it is"},
		{ID: ActAnswerReset, Label: "Set a new admin password", Primary: true}}
	if q.DomainChanging {
		s.Fields = append(s.Fields, flow.Field{ID: "keep", Kind: flow.KindNote,
			Value: fmt.Sprintf("It currently serves %s. Installing a different domain would break every link already shared from it.", q.CurrentDomain)})
		s.Actions = []flow.Action{{ID: ActAnswerCancel, Label: "Keep it as it is"},
			{ID: ActAnswerResetKeepDomain, Label: "New password, keep " + q.CurrentDomain, Primary: true},
			{ID: ActAnswerReset, Label: "New password and new domain"}}
	}
}

func (j *Job) renderApproval(s *flow.Screen, w *pending) {
	address := "your address"
	if n := flow.NormalizeName(j.params.FreeName); n != "" {
		address = flow.FQDN(n)
	}
	s.Title = "Approve your address"
	note := "Sign in to your HyperDrop account and approve this server for " + address + ", then come back and press I approved it."
	if v := j.approvalValidity(); v != "" {
		note += " " + v
	}
	s.Fields = append(s.Fields, flow.Field{ID: "approval", Kind: flow.KindNote, Value: note, Help: w.approvalURL})
	s.Actions = []flow.Action{{ID: ActApproved, Label: "I approved it", Primary: true}}
}

// approvalValidity says how long the job still waits for the approval.
func (j *Job) approvalValidity() string {
	if j.approvalDeadline.IsZero() {
		return ""
	}
	left := j.approvalDeadline.Sub(j.clock.Now()).Round(time.Minute)
	switch {
	case left <= 0:
		return "The link has expired."
	case left < 2*time.Minute:
		return "The link is valid for about a minute."
	}
	return fmt.Sprintf("The link is valid for about %d minutes.", int(left/time.Minute))
}

// renderCredentials hands the new server over: the admin account, its
// password and the join code as the reveal (the address too when there is
// no join code to carry it), what to do next, Open in HyperDrop or where
// to download it, and the tick that lets Done end the reveal. Every secret
// is in the reveal and the join code; no other field names one.
func (j *Job) renderCredentials(s *flow.Screen) {
	c := j.creds
	s.Title = "Save these now"
	s.Sub = "Shown once, kept nowhere, and never sent to " + j.agentName() + "."
	if c.JoinCode == "" {
		s.Reveal = append(s.Reveal, flow.RevealItem{Key: "server", Label: "Server address", Value: c.Server})
	}
	if c.AdminUser != "" {
		s.Reveal = append(s.Reveal, flow.RevealItem{Key: "login", Label: "Admin account", Value: c.AdminUser, Plain: true})
	}
	s.Reveal = append(s.Reveal, flow.RevealItem{Key: "password", Label: "Admin password", Value: c.Password})
	s.JoinCode, s.JoinLink = c.JoinCode, c.JoinLink
	next := "Next: Open in HyperDrop signs you in to HyperDrop Desktop on this computer; on another computer, open the join link there or sign in with the password."
	saved := "I have saved the password and the join link"
	if c.JoinCode == "" {
		next = "Next: in HyperDrop Desktop sign in to " + c.Server
		if c.AdminUser != "" {
			next += " as " + c.AdminUser
		}
		next += " with the admin password."
		saved = "I have saved the password"
	}
	s.Fields = append(s.Fields, flow.Field{ID: "next", Kind: flow.KindNote, Value: next + " It will ask you to turn on two-factor."})
	if !j.appInstalled {
		s.Fields = append(s.Fields, flow.Field{ID: "download", Kind: flow.KindLink, Label: "Download HyperDrop Desktop", Value: DesktopDownloadURL})
	}
	s.Fields = append(s.Fields, flow.Field{ID: "saved", Kind: flow.KindToggle, Label: saved})
	if j.appInstalled && j.openLink != nil && c.JoinLink != "" {
		s.Actions = append(s.Actions, flow.Action{ID: ActOpenApp, Label: "Open in HyperDrop"})
	}
	s.Actions = append(s.Actions, flow.Action{ID: ActSaved, Label: "Done", Primary: true})
}

// renderEnd draws the job's final screen: how it ended as its title, the
// reason or what to do now as its notice, and no action.
func (j *Job) renderEnd(s *flow.Screen) {
	s.Screen = "job-" + j.final
	switch j.final {
	case StatusDone:
		s.Title = "Finished"
		s.Notice, s.NoticeTone = "You can close this window.", flow.ToneSuccess
	case StatusFailed:
		s.Title = "The job failed"
		msg := "Server Management reported no reason."
		if j.err != nil && j.err.Message != "" {
			msg = j.err.Message
		}
		s.Notice, s.NoticeTone = msg, flow.ToneError
	case StatusCancelled:
		s.Title = "The job was cancelled"
		s.Notice, s.NoticeTone = "You can close this window.", flow.ToneInfo
	}
}
