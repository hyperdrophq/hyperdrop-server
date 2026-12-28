package flow

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"

	"hyperdrop/servermanagement/servers"
)

// The list is Server Management's home once it has installed or added a server:
// one row per server, drawn at once with every status "Checking…" and
// filled from one probe of every row that runs in the background. A row
// starts the flow its action names with the row's connection filled in,
// and a flow started from the list or the welcome returns to the list when
// it finishes. A row whose server answers with another identity offers no
// Account rescue or Remove until Check has recorded that identity.

// appLink opens HyperDrop Desktop.
const appLink = "hyperdrop://"

// Listed reports whether the wizard opens on the list: the list holds
// servers, or cannot be read (the list then says why).
func Listed(l ServerList) bool {
	if l == nil {
		return false
	}
	rows, err := l.Load()
	return err != nil || len(rows) > 0
}

// showServers opens the list: it reads the rows and the connected agents,
// shows every row still being checked, and probes them in the background.
// A list holding no row opens the welcome instead. notice is shown on
// whichever opens.
func (f *Flow) showServers(ctx context.Context, notice, tone string) {
	rows, err := f.List.Load()
	var connected []string
	if f.Connectors != nil {
		connected = f.Connectors.Connected(ctx)
	}
	f.mu.Lock()
	if err == nil && len(rows) == 0 {
		f.begin(Choose, nil)
		f.say(notice, tone)
		f.mu.Unlock()
		f.show()
		return
	}
	f.begin(Servers, nil)
	f.listed, f.connected = rows, connected
	f.statuses = map[string]ServerStatus{}
	if err != nil {
		f.say(err.Error(), ToneError)
	} else {
		f.say(notice, tone)
	}
	f.probeGen++
	gen := f.probeGen
	f.mu.Unlock()
	f.show()
	if len(rows) > 0 {
		f.probe(ctx, gen, rows)
	}
}

// probe runs one Probe of rows on its own goroutine and draws its answer,
// unless a newer probe has started or the list is no longer up by then.
func (f *Flow) probe(ctx context.Context, gen int, rows []servers.Row) {
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		st := f.List.Probe(ctx, rows)
		f.mu.Lock()
		if gen != f.probeGen || f.step != "servers" {
			f.mu.Unlock()
			return
		}
		for i, r := range rows {
			if i < len(st) {
				f.statuses[r.ID] = st[i]
			}
		}
		f.mu.Unlock()
		f.show()
	}()
}

// goHome returns to the list, or to the welcome when there is no list or it
// holds no row, with notice shown there.
func (f *Flow) goHome(ctx context.Context, notice, tone string) {
	if f.List != nil {
		f.showServers(ctx, notice, tone)
		return
	}
	f.mu.Lock()
	f.begin(Choose, nil)
	f.say(notice, tone)
	f.mu.Unlock()
	f.show()
}

// finishRun ends a flow at its last screen: a flow a door opened, or any
// flow while there is no list, finishes, which closes the window; any
// other returns to the list.
func (f *Flow) finishRun(ctx context.Context) {
	f.mu.Lock()
	if f.door || f.List == nil {
		f.finished = true
		f.mu.Unlock()
		f.show()
		return
	}
	f.mu.Unlock()
	f.goHome(ctx, "", "")
}

// canGoBack says whether the current screen offers Back: the welcome when
// the list opened it, and the first step of a flow no door opened. Called
// with f.mu held.
func (f *Flow) canGoBack() bool {
	if f.step == "choose" {
		return f.fromList
	}
	return !f.door
}

// backHome is the Back action a flow's first step offers when it can go
// back, else nothing. Called with f.mu held.
func (f *Flow) backHome() []Action {
	if !f.canGoBack() {
		return nil
	}
	return []Action{{ID: "back", Label: "Back"}}
}

// serversAct handles the list. Every row action must be one the row offers
// as drawn, so a stale page cannot reset or remove a server whose identity
// changed.
func (f *Flow) serversAct(ctx context.Context, in Input) {
	switch in.Action {
	case "refresh":
		f.showServers(ctx, "", "")
		return
	case "choose-add":
		f.mu.Lock()
		f.begin(Add, nil)
		f.mu.Unlock()
		f.show()
		return
	case "new":
		f.mu.Lock()
		f.begin(Choose, nil)
		f.fromList = true
		f.mu.Unlock()
		f.show()
		return
	case "choose-agents":
		f.openAgents(ctx)
		return
	case "forget-no":
		f.mu.Lock()
		f.forgetAsk = ""
		f.mu.Unlock()
		f.show()
		return
	}
	f.mu.Lock()
	row, ok := f.offered(in.Action)
	f.mu.Unlock()
	if !ok {
		return
	}
	verb, _, _ := strings.Cut(in.Action, ":")
	switch verb {
	case "open-app":
		f.openApp()
	case "row-forget":
		f.mu.Lock()
		f.forgetAsk = row.ID
		f.mu.Unlock()
		f.show()
	case "forget-yes":
		f.forget(row)
	case "row-check":
		f.startFromRow(Check, row)
	case "row-rescue":
		f.startFromRow(Recover, row)
	case "row-remove":
		f.startFromRow(Remove, row)
	case "row-updates":
		f.startFromRow(Updates, row)
	}
}

// offered finds the row whose drawn actions include action, and answers
// false when none does. Called with f.mu held.
func (f *Flow) offered(action string) (servers.Row, bool) {
	for _, r := range f.listed {
		for _, a := range f.serverRow(r).Actions {
			if a.ID == action {
				return r, true
			}
		}
	}
	return servers.Row{}, false
}

// openApp opens HyperDrop Desktop; a failure is the list's notice.
func (f *Flow) openApp() {
	if f.OpenLink == nil {
		return
	}
	if err := f.OpenLink(appLink); err != nil {
		f.mu.Lock()
		f.say(err.Error(), ToneError)
		f.mu.Unlock()
		f.show()
	}
}

// forget removes row from the list, keeping every other row's status; the
// last row gone opens the welcome.
func (f *Flow) forget(row servers.Row) {
	err := f.List.Forget(row.Host, row.Port)
	f.mu.Lock()
	f.forgetAsk = ""
	if err != nil {
		f.say(err.Error(), ToneError)
		f.mu.Unlock()
		f.show()
		return
	}
	f.listed = servers.Remove(f.listed, row.Host, row.Port)
	notice := "Forgot " + rowTitle(row) + ". The server keeps running."
	if len(f.listed) == 0 {
		f.begin(Choose, nil)
	}
	f.say(notice, ToneSuccess)
	f.mu.Unlock()
	f.show()
}

// startFromRow starts a flow of kind on row's connection: its host, port,
// login, how it signs in and its key file. A password or passphrase is
// typed on the form, never stored. A rescue proposes the row's
// administrator as the account, and the automatic-update flow signs in at
// the row's domain (else its host) as that administrator.
func (f *Flow) startFromRow(kind Kind, row servers.Row) {
	f.mu.Lock()
	f.begin(kind, nil)
	port := row.Port
	if port == 0 {
		port = 22
	}
	auth := row.Auth
	if auth == "" {
		auth = "password"
	}
	f.connect = ConnectForm{Host: row.Host, Port: port, User: row.User, Auth: auth, KeyPath: row.KeyPath}
	if f.connect.User == "" {
		f.connect.User = "root"
	}
	if kind == Recover {
		f.account = row.AdminUser
	}
	if kind == Updates {
		f.signinServer, f.signinUser = "https://"+rowTitle(row), row.AdminUser
		f.updServerID = row.ServerID
	}
	f.checkTitle = rowTitle(row)
	f.mu.Unlock()
	f.show()
}

// serversPanel is the list's panel: what the list is, which agents are
// connected with a link to manage them, and the running version.
func (f *Flow) serversPanel() Panel {
	p := Panel{Title: "Server Management",
		Text: []string{"Servers you installed or added here. Users, updates and domains are managed in HyperDrop Desktop; a server's automatic updates can be turned on or off here too."}}
	chip := &PanelChip{Text: "No AI agent connected"}
	if len(f.connected) > 0 {
		chip.Text = "AI agent: " + strings.Join(f.connected, ", ") + " connected"
	}
	if f.Connectors != nil {
		chip.Action, chip.ActionLabel = "choose-agents", "Manage agents"
	}
	p.Chip = chip
	if f.Version != "" {
		p.Footer = "Version " + f.Version
	}
	return p
}

// renderServers draws the list: its header actions and one row per server.
func (f *Flow) renderServers(s *Screen) {
	s.Title = "Your servers"
	s.Actions = []Action{{ID: "refresh", Label: "Refresh"}, {ID: "choose-add", Label: "Add existing"},
		{ID: "new", Label: "+ New server", Primary: true}}
	s.Servers = []ServerRow{}
	for _, r := range f.listed {
		s.Servers = append(s.Servers, f.serverRow(r))
	}
	s.Log = f.homeLog
}

// rowTitle is the name a row goes by: its domain, else its host.
func rowTitle(r servers.Row) string {
	if r.Domain != "" {
		return r.Domain
	}
	return r.Host
}

// serverRow is what the list draws for r: its pills from the probe's
// answer (or "Checking…" before it), its meta line and the actions its
// status allows. Called with f.mu held.
func (f *Flow) serverRow(r servers.Row) ServerRow {
	out := ServerRow{ID: r.ID, Title: rowTitle(r), Meta: f.rowMeta(r)}
	if r.State == "unknown" {
		out.Pills = append(out.Pills, Pill{Tone: "warn", Text: "Install did not finish"})
	}
	st, probed := f.statuses[r.ID]
	switch {
	case !probed:
		out.Pills = append(out.Pills, Pill{Tone: "none", Text: "Checking…"})
	case st.State == "online":
		text := "Online"
		if v := firstNonEmpty(st.Version, r.Version); v != "" {
			text += " · " + v
		}
		out.Pills = append(out.Pills, Pill{Tone: "ok", Text: text})
		if st.Latest != "" {
			out.Pills = append(out.Pills, Pill{Tone: "warn", Text: "Update in HyperDrop Desktop"})
		}
	case st.State == "changed":
		out.Pills = append(out.Pills, Pill{Tone: "bad", Text: "Different server"})
	default:
		out.Pills = append(out.Pills, Pill{Tone: "bad", Text: "Unreachable"})
	}
	if f.forgetAsk == r.ID {
		out.Ask = "Forget " + out.Title + "? The server keeps running."
		out.Actions = []Action{{ID: "forget-no", Label: "Cancel"}, {ID: "forget-yes:" + r.ID, Label: "Forget", Primary: true}}
		return out
	}
	check := Action{ID: "row-check:" + r.ID, Label: "Check"}
	forget := Action{ID: "row-forget:" + r.ID, Label: "Forget"}
	switch {
	case !probed:
		out.Actions = []Action{check, forget}
	case st.State == "changed":
		out.Actions = []Action{check, forget}
	default:
		out.Actions = []Action{check, {ID: "row-rescue:" + r.ID, Label: "Account rescue"},
			{ID: "row-updates:" + r.ID, Label: "Automatic updates…"}, {ID: "row-remove:" + r.ID, Label: "Remove"}, forget}
	}
	if probed && st.State != "unreachable" && f.AppInstalled && f.OpenLink != nil {
		out.Actions = append(out.Actions, Action{ID: "open-app", Label: "Open HyperDrop"})
	}
	return out
}

// rowMeta is a row's second line: its SSH address (with the port when it
// is not 22), login, how it signs in, and when it was installed, added or,
// for an install that did not finish (state unknown), started.
func (f *Flow) rowMeta(r servers.Row) string {
	addr := r.Host
	if r.Port != 0 && r.Port != 22 {
		addr += ":" + strconv.Itoa(r.Port)
	}
	parts := []string{addr}
	if r.User != "" {
		parts = append(parts, r.User)
	}
	switch r.Auth {
	case "key":
		parts = append(parts, strings.TrimSpace("key "+f.tilde(r.KeyPath)))
	case "agent":
		parts = append(parts, "ssh-agent")
	case "password":
		parts = append(parts, "password")
	}
	if !r.Since.IsZero() {
		verb := "installed"
		switch r.State {
		case "added":
			verb = "added"
		case "unknown":
			verb = "started"
		}
		parts = append(parts, verb+" "+r.Since.Local().Format("2 Jan"))
	}
	return strings.Join(parts, " · ")
}

// tilde shortens a path under the home directory to one starting with ~.
func (f *Flow) tilde(p string) string {
	if f.home == "" || p == "" {
		return p
	}
	if p == f.home {
		return "~"
	}
	if rest, ok := strings.CutPrefix(p, f.home+string(filepath.Separator)); ok {
		return "~" + string(filepath.Separator) + rest
	}
	if rest, ok := strings.CutPrefix(p, f.home+"/"); ok {
		return "~/" + rest
	}
	return p
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// ---- check ----

// checkPanel is the Check flow's panel.
var checkPanel = Panel{Title: "Check a server", Text: []string{
	"Signs in over SSH to confirm the server is yours, then records the identity it answers with, which clears a \"Different server\" status."}}

// renderCheck draws the Check flow's one form, and under it, once a check
// found a changed host key, both keys and Trust the new key.
func (f *Flow) renderCheck(s *Screen) {
	s.Title = "Check " + f.checkTitle
	s.Fields = f.connectFields()
	s.Actions = append(f.backHome(), Action{ID: "check", Label: "Check connection", Primary: f.hostKeyAsk == nil, Enter: true})
	f.renderHostKeyAsk(s)
}

// checkAct handles the Check flow: back returns to the list; check dials
// the box and, once it answers, records the identity the listed server
// reports and returns to the list with a notice. A refused credential lands
// on its field and any other dial failure on the host; a changed host key
// asks the person to trust the key the box presented, and trust-host-key
// checks again adopting exactly that key.
func (f *Flow) checkAct(ctx context.Context, in Input) {
	c, ok := f.dialForm(ctx, in)
	if !ok {
		return
	}
	f.busy("Connecting to " + c.Host + "…")
	res, err := f.a.Check(ctx, c)
	if err != nil {
		f.mu.Lock()
		f.busyText = ""
		f.placeDialError(err)
		f.mu.Unlock()
		f.show()
		return
	}
	_, repinned, perr := f.List.Repin(ctx, c.Host, c.Port)
	f.mu.Lock()
	f.busyText = ""
	f.homeLog = logLines(res.Log)
	title := f.checkTitle
	f.mu.Unlock()
	trusted := ""
	if c.AdoptHostKey {
		trusted = " Its new host key is trusted."
	}
	switch {
	case perr != nil:
		f.goHome(ctx, title+" answers over SSH, but the list could not be updated: "+perr.Error(), ToneWarning)
	case repinned:
		f.goHome(ctx, title+" answers over SSH, and the identity it reports is recorded."+trusted, ToneSuccess)
	default:
		f.goHome(ctx, title+" answers over SSH."+trusted, ToneSuccess)
	}
}

// ---- a changed host key ----

// placeDialError places a check's failure: a changed host key the box
// presented is asked about (hostKeyAsk), anything else goes where
// placeConnectError puts it. Called with f.mu held.
func (f *Flow) placeDialError(err error) {
	var hk *HostKeyChanged
	if errors.As(err, &hk) && hk.Presented != "" {
		ask := *hk
		f.hostKeyAsk = &ask
		return
	}
	f.hostKeyAsk = nil
	f.placeConnectError(err)
}

// dialForm is the connection an action of a connect screen dials, with the
// notice cleared: check reads the form, trust-host-key takes the one last
// checked (trusting). It answers false when there is nothing to dial: back
// returns home, a form with errors is shown again and any other action does
// nothing.
func (f *Flow) dialForm(ctx context.Context, in Input) (c ConnectForm, ok bool) {
	switch in.Action {
	case "back":
		f.goHome(ctx, "", "")
		return c, false
	case "check":
		f.mu.Lock()
		f.errs = map[string]string{}
		f.hostKeyAsk = nil
		c = f.readConnect(in.Values)
		if len(f.errs) > 0 {
			f.mu.Unlock()
			f.show()
			return c, false
		}
	case "trust-host-key":
		f.mu.Lock()
		if c, ok = f.trusting(); !ok {
			f.mu.Unlock()
			return c, false
		}
	default:
		return c, false
	}
	f.say("", "")
	f.mu.Unlock()
	return c, true
}

// trusting is the connection that trusts the host key being asked about:
// the one last checked, with the password or passphrase typed for it,
// adopting exactly the key the box presented. It clears the question, and
// answers false when nothing is asked. Called with f.mu held.
func (f *Flow) trusting() (ConnectForm, bool) {
	ask := f.hostKeyAsk
	if ask == nil {
		return ConnectForm{}, false
	}
	f.hostKeyAsk = nil
	f.errs = map[string]string{}
	c := f.connect
	c.HostKey, c.AdoptHostKey = ask.Presented, true
	return c, true
}

// renderHostKeyAsk adds, while a changed host key is asked about, both
// keys, what trusting means, and Trust the new key as the primary action.
// Called with f.mu held.
func (f *Flow) renderHostKeyAsk(s *Screen) {
	ask := f.hostKeyAsk
	if ask == nil {
		return
	}
	recorded := ask.Recorded
	if recorded == "" {
		recorded = "unknown"
	}
	s.Fields = append(s.Fields,
		Field{ID: "hostkey-changed", Kind: KindNote,
			Value: ask.Host + " presents a different SSH host key than the one Server Management recorded for it. Nothing was sent to it."},
		Field{ID: "hostkey-recorded", Kind: KindNote, Value: "Recorded key: " + recorded},
		Field{ID: "hostkey-presented", Kind: KindNote, Value: "Key it presents now: " + ask.Presented},
		Field{ID: "hostkey-warning", Kind: KindNote,
			Value: "Trust it only if you rebuilt or reinstalled this box on purpose and the new key matches the one your provider shows. Otherwise another machine may be answering at this address."})
	s.Actions = append(s.Actions, Action{ID: "trust-host-key", Label: "Trust the new key", Primary: true})
}

// logLines splits a check's log for the page's log panel; nothing for an
// empty log, so a box without a server shows no panel.
func logLines(log string) []string {
	log = strings.TrimRight(log, "\n")
	if log == "" {
		return nil
	}
	return strings.Split(log, "\n")
}
