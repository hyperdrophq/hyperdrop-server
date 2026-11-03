package flow

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/servermanagement/servers"
)

// fakeList scripts every ServerList answer and records every call.
type fakeList struct {
	mu      sync.Mutex
	rows    []servers.Row
	loadErr error
	// status answers Probe per row ID; a row it does not name is unreachable.
	status map[string]ServerStatus
	// probeStarted, when set, is told each time Probe begins;
	// probeRelease, when set, holds Probe until it closes.
	probeStarted chan struct{}
	probeRelease chan struct{}
	probes       int
	forgot       []string
	forgetErr    error
	repinned     []string
	repinOK      bool
	repinErr     error
}

func (l *fakeList) Load() ([]servers.Row, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]servers.Row(nil), l.rows...), l.loadErr
}

func (l *fakeList) Probe(_ context.Context, rows []servers.Row) []ServerStatus {
	l.mu.Lock()
	l.probes++
	started, release := l.probeStarted, l.probeRelease
	l.mu.Unlock()
	if started != nil {
		started <- struct{}{}
	}
	if release != nil {
		<-release
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]ServerStatus, len(rows))
	for i, r := range rows {
		st, ok := l.status[r.ID]
		if !ok {
			st = ServerStatus{State: "unreachable"}
		}
		out[i] = st
	}
	return out
}

func (l *fakeList) Forget(host string, port int) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.forgot = append(l.forgot, host+":"+strconv.Itoa(port))
	if l.forgetErr != nil {
		return l.forgetErr
	}
	l.rows = servers.Remove(l.rows, host, port)
	return nil
}

func (l *fakeList) Repin(_ context.Context, host string, port int) (servers.Row, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.repinned = append(l.repinned, host+":"+strconv.Itoa(port))
	return servers.Row{}, l.repinOK, l.repinErr
}

func (l *fakeList) probeCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.probes
}

// since is a fixed local date the rows were installed or added on.
var since = time.Date(2026, time.September, 27, 10, 0, 0, 0, time.Local)

// listRows are one row per kind of status the list draws.
func listRows() []servers.Row {
	return []servers.Row{
		{ID: "aaa111", Host: "203.0.113.7", Port: 22, User: "root", Auth: "key", KeyPath: "/home/me/.ssh/id_ed25519",
			Domain: "share.example.com", AdminUser: "admin", Version: "4.2.0", State: "installed", Since: since, ServerID: "s1"},
		{ID: "bbb222", Host: "198.51.100.20", Port: 2222, User: "deploy", Auth: "agent",
			Domain: "files.myhome.net", Version: "4.1.0", State: "added", Since: time.Date(2026, time.September, 12, 9, 0, 0, 0, time.Local)},
		{ID: "ccc333", Host: "192.0.2.44", Port: 22, User: "root", Auth: "password", State: "installed",
			Since: time.Date(2026, time.September, 3, 9, 0, 0, 0, time.Local)},
		{ID: "ddd444", Host: "192.0.2.50", Port: 22, User: "root", Auth: "password", Domain: "old.example.com", State: "added", Since: since},
		{ID: "eee555", Host: "192.0.2.60", Port: 22, User: "root", Auth: "password", State: "unknown", Since: since},
	}
}

func listFake() *fakeList {
	return &fakeList{rows: listRows(), status: map[string]ServerStatus{
		"aaa111": {State: "online", Version: "4.2.0", ServerID: "s1"},
		"bbb222": {State: "online", Version: "4.1.0", ServerID: "s2", Latest: "4.2.0"},
		"ccc333": {State: "unreachable"},
		"ddd444": {State: "changed", Version: "4.2.0", ServerID: "other"},
		"eee555": {State: "online", Version: "4.2.0"},
	}}
}

// toList opens the wizard on the list, as it opens once servers exist, and
// waits for the probe.
func toList(t *testing.T, fk *fake, l *fakeList, rec *recorder) *Flow {
	t.Helper()
	f := New(Servers, fk, rec.emit, nil)
	f.List = l
	f.home = "/home/me"
	f.Start(context.Background())
	f.Wait()
	if s := rec.last(); s.Screen != "servers" {
		t.Fatalf("screen %q", s.Screen)
	}
	return f
}

func serverRow(s Screen, id string) ServerRow {
	for _, r := range s.Servers {
		if r.ID == id {
			return r
		}
	}
	return ServerRow{}
}

func rowActionIDs(r ServerRow) []string {
	var out []string
	for _, a := range r.Actions {
		out = append(out, a.ID)
	}
	return out
}

// The wizard opens on the list when the list holds servers, or cannot be
// read, and on the welcome when it holds none.
func TestListedSaysWhetherTheWizardOpensOnTheList(t *testing.T) {
	if Listed(nil) || Listed(&fakeList{}) {
		t.Fatal("no list, or an empty one, opens the list")
	}
	if !Listed(listFake()) || !Listed(&fakeList{loadErr: errors.New("bad file")}) {
		t.Fatal("a list with rows, or one that cannot be read, does not open the list")
	}
}

// The list draws at once, every row "Checking…", while one probe runs in
// the background; the probe's answer is pushed as a new screen.
func TestTheListDrawsAtOnceAndFillsFromOneProbe(t *testing.T) {
	l := listFake()
	l.probeStarted, l.probeRelease = make(chan struct{}, 1), make(chan struct{})
	rec := &recorder{}
	f := New(Servers, &fake{}, rec.emit, nil)
	f.List = l
	f.Version = "0.5.0"
	done := make(chan struct{})
	go func() { f.Start(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a slow probe blocks the first screen")
	}
	<-l.probeStarted
	s := rec.last()
	if s.Screen != "servers" || s.Flow != "servers" || s.Title != "Your servers" || len(s.Servers) != 5 {
		t.Fatalf("%+v", s)
	}
	for _, r := range s.Servers {
		if !reflect.DeepEqual(r.Pills[len(r.Pills)-1:], []Pill{{Tone: "none", Text: "Checking…"}}) {
			t.Fatalf("row %s pills %+v", r.ID, r.Pills)
		}
		if !reflect.DeepEqual(rowActionIDs(r), []string{"row-check:" + r.ID, "row-forget:" + r.ID}) {
			t.Fatalf("a row whose status is unknown offers %v", rowActionIDs(r))
		}
	}
	if f.Busy() {
		t.Fatal("the list is busy while it probes")
	}
	close(l.probeRelease)
	f.Wait()
	s = rec.last()
	if got := serverRow(s, "aaa111").Pills; !reflect.DeepEqual(got, []Pill{{Tone: "ok", Text: "Online · 4.2.0"}}) {
		t.Fatalf("pills after the probe %+v", got)
	}
	if l.probeCount() != 1 {
		t.Fatalf("probed %d times", l.probeCount())
	}
}

// The list's panel and header: what the list is, the agent chip, the
// version, and the two ways to add a server.
func TestTheListPanelAndHeader(t *testing.T) {
	rec := &recorder{}
	f := New(Servers, &fake{}, rec.emit, nil)
	f.List = listFake()
	f.Version = "0.5.0"
	c := connFake()
	c.connected = []string{"Claude Code"}
	f.Connectors = c
	f.Start(context.Background())
	f.Wait()
	s := rec.last()
	want := Panel{Title: "Server Management",
		Text:   []string{"Servers you installed or added here. Users, updates and domains are managed in HyperDrop Desktop; a server's automatic updates can be turned on or off here too."},
		Chip:   &PanelChip{Text: "AI agent: Claude Code connected", Action: "choose-agents", ActionLabel: "Manage agents"},
		Footer: "Version 0.5.0"}
	if !reflect.DeepEqual(s.Panel, want) {
		t.Fatalf("panel\n got %+v\nwant %+v", s.Panel, want)
	}
	if c.count("list") != 0 {
		t.Fatal("the chip ran the agents' self-checks")
	}
	var ids []string
	for _, a := range s.Actions {
		ids = append(ids, a.ID)
	}
	if !reflect.DeepEqual(ids, []string{"refresh", "choose-add", "new"}) {
		t.Fatalf("header actions %+v", s.Actions)
	}
	if a, _ := action(s, "new"); !a.Primary || a.Label != "+ New server" {
		t.Fatalf("new %+v", a)
	}
	if a, _ := action(s, "choose-add"); a.Label != "Add existing" {
		t.Fatalf("add %+v", a)
	}

	c.connected = nil
	f.Act(context.Background(), Input{Action: "refresh"})
	f.Wait()
	if chip := rec.last().Panel.Chip; chip == nil || chip.Text != "No AI agent connected" || chip.Action != "choose-agents" {
		t.Fatalf("chip %+v", chip)
	}
	// Manage agents opens the agents screen, whose Back returns to the list.
	f.Act(context.Background(), Input{Action: "choose-agents"})
	if rec.last().Screen != "agents" {
		t.Fatalf("screen %q", rec.last().Screen)
	}
	f.Act(context.Background(), Input{Action: "back"})
	f.Wait()
	if rec.last().Screen != "servers" {
		t.Fatalf("agents Back went to %q", rec.last().Screen)
	}
}

// With no Connectors the chip says no agent is connected and offers no
// link.
func TestTheListChipWithNoConnectors(t *testing.T) {
	rec := &recorder{}
	toList(t, &fake{}, listFake(), rec)
	chip := rec.last().Panel.Chip
	if chip == nil || chip.Text != "No AI agent connected" || chip.Action != "" {
		t.Fatalf("%+v", chip)
	}
}

// Every status draws its pills: online with the version, an update as a
// hint, unreachable, a different server, and an install that did not
// finish beside its live status. Each row's meta names the address, the
// login, how it signs in and when it was installed, added or, for an
// install that did not finish, started.
func TestEveryStatusDrawsItsPills(t *testing.T) {
	rec := &recorder{}
	toList(t, &fake{}, listFake(), rec)
	s := rec.last()
	for _, c := range []struct {
		id, title, meta string
		pills           []Pill
	}{
		{"aaa111", "share.example.com", "203.0.113.7 · root · key ~/.ssh/id_ed25519 · installed 27 Sep",
			[]Pill{{"ok", "Online · 4.2.0"}}},
		{"bbb222", "files.myhome.net", "198.51.100.20:2222 · deploy · ssh-agent · added 12 Sep",
			[]Pill{{"ok", "Online · 4.1.0"}, {"warn", "Update in HyperDrop Desktop"}}},
		{"ccc333", "192.0.2.44", "192.0.2.44 · root · password · installed 3 Sep",
			[]Pill{{"bad", "Unreachable"}}},
		{"ddd444", "old.example.com", "192.0.2.50 · root · password · added 27 Sep",
			[]Pill{{"bad", "Different server"}}},
		{"eee555", "192.0.2.60", "192.0.2.60 · root · password · started 27 Sep",
			[]Pill{{"warn", "Install did not finish"}, {"ok", "Online · 4.2.0"}}},
	} {
		r := serverRow(s, c.id)
		if r.Title != c.title || r.Meta != c.meta || !reflect.DeepEqual(r.Pills, c.pills) {
			t.Errorf("%s:\n got %q %q %+v\nwant %q %q %+v", c.id, r.Title, r.Meta, r.Pills, c.title, c.meta, c.pills)
		}
	}
}

// An online row offers every action and, with the desktop app installed,
// Open HyperDrop; an unreachable row offers no Open HyperDrop; a row whose
// server changed offers Check, Forget and Open HyperDrop only, and a stale
// page posting its Account rescue or Remove moves nothing.
func TestAChangedRowOffersCheckForgetAndOpenOnly(t *testing.T) {
	fk := &fake{}
	rec := &recorder{}
	f := New(Servers, fk, rec.emit, nil)
	f.List = listFake()
	f.AppInstalled = true
	f.OpenLink = func(string) error { return nil }
	f.Start(context.Background())
	f.Wait()
	s := rec.last()
	for id, want := range map[string][]string{
		"aaa111": {"row-check:aaa111", "row-rescue:aaa111", "row-updates:aaa111", "row-remove:aaa111", "row-forget:aaa111", "open-app"},
		"ccc333": {"row-check:ccc333", "row-rescue:ccc333", "row-updates:ccc333", "row-remove:ccc333", "row-forget:ccc333"},
		"ddd444": {"row-check:ddd444", "row-forget:ddd444", "open-app"},
	} {
		if got := rowActionIDs(serverRow(s, id)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s offers %v, want %v", id, got, want)
		}
	}
	if a := serverRow(s, "aaa111").Actions; a[0].Label != "Check" || a[1].Label != "Account rescue" || a[2].Label != "Automatic updates…" ||
		a[3].Label != "Remove" || a[4].Label != "Forget" || a[5].Label != "Open HyperDrop" {
		t.Fatalf("labels %+v", a)
	}
	for _, act := range []string{"row-rescue:ddd444", "row-remove:ddd444", "row-updates:ddd444", "row-rescue:nosuch"} {
		f.Act(context.Background(), Input{Action: act})
		if got := rec.last().Screen; got != "servers" {
			t.Fatalf("%s moved the list to %q", act, got)
		}
	}
	// Without the desktop app no row offers to open it.
	rec = &recorder{}
	toList(t, &fake{}, listFake(), rec)
	for _, r := range rec.last().Servers {
		if hasRowAction(r, "open-app") {
			t.Fatalf("row %s offers Open HyperDrop with no app", r.ID)
		}
	}
}

func hasRowAction(r ServerRow, id string) bool {
	for _, a := range r.Actions {
		if a.ID == id {
			return true
		}
	}
	return false
}

// Open HyperDrop opens the desktop app.
func TestOpenHyperDropOpensTheApp(t *testing.T) {
	var opened []string
	rec := &recorder{}
	f := New(Servers, &fake{}, rec.emit, nil)
	f.List = listFake()
	f.AppInstalled = true
	f.OpenLink = func(u string) error { opened = append(opened, u); return nil }
	f.Start(context.Background())
	f.Wait()
	f.Act(context.Background(), Input{Action: "open-app"})
	if !reflect.DeepEqual(opened, []string{"hyperdrop://"}) || rec.last().Screen != "servers" {
		t.Fatalf("opened %v, screen %q", opened, rec.last().Screen)
	}
}

// Each row action starts its flow with the row's connection filled in; the
// password is typed, never stored.
func TestEachRowActionPrefillsItsFlow(t *testing.T) {
	for _, c := range []struct{ action, screen, flow string }{
		{"row-check:aaa111", "check-connect", "check"},
		{"row-rescue:aaa111", "recover-connect", "recover"},
		{"row-remove:aaa111", "remove-connect", "remove"},
	} {
		rec := &recorder{}
		f := toList(t, &fake{}, listFake(), rec)
		f.Act(context.Background(), Input{Action: c.action})
		s := rec.last()
		if s.Screen != c.screen || s.Flow != c.flow || s.Title == "" || s.Panel.Title == "" {
			t.Fatalf("%s: %+v", c.action, s)
		}
		for id, want := range map[string]string{"host": "203.0.113.7", "port": "22", "user": "root", "auth": "key",
			"key": "/home/me/.ssh/id_ed25519", "password": ""} {
			if got := field(s, id).Value; got != want {
				t.Errorf("%s: %s = %q, want %q", c.action, id, got, want)
			}
		}
		if !hasAction(s, "back") {
			t.Fatalf("%s: no way back to the list", c.action)
		}
		if c.flow == "recover" && f.account != "admin" {
			t.Fatalf("account %q", f.account)
		}
		f.Act(context.Background(), Input{Action: "back"})
		f.Wait()
		if rec.last().Screen != "servers" {
			t.Fatalf("%s: back went to %q", c.action, rec.last().Screen)
		}
	}
}

// Check dials the box, re-pins the listed row and returns to the list with
// a notice, probing it again; a changed row is then offered in full.
func TestCheckRepinsAndReturnsToTheList(t *testing.T) {
	fk := &fake{check: CheckResult{Uname: "Linux"}}
	l := listFake()
	l.repinOK = true
	rec := &recorder{}
	f := toList(t, fk, l, rec)
	f.Act(context.Background(), Input{Action: "row-check:ddd444"})
	if s := rec.last(); s.Title != "Check old.example.com" {
		t.Fatalf("title %q", s.Title)
	}
	l.mu.Lock()
	l.status["ddd444"] = ServerStatus{State: "online", Version: "4.2.0", ServerID: "other"}
	l.mu.Unlock()
	v := map[string]string{"host": "192.0.2.50", "port": "22", "user": "root", "auth": "password", "password": "pw"}
	f.Act(context.Background(), Input{Action: "check", Values: v})
	f.Wait()
	s := rec.last()
	if s.Screen != "servers" || s.NoticeTone != ToneSuccess || !strings.Contains(s.Notice, "old.example.com") {
		t.Fatalf("screen %q notice %q (%s)", s.Screen, s.Notice, s.NoticeTone)
	}
	if !reflect.DeepEqual(l.repinned, []string{"192.0.2.50:22"}) || fk.calls[len(fk.calls)-1] != "check 192.0.2.50" {
		t.Fatalf("repinned %v calls %v", l.repinned, fk.calls)
	}
	if l.probeCount() != 2 || !hasRowAction(serverRow(s, "ddd444"), "row-rescue:ddd444") {
		t.Fatalf("probes %d, row %+v", l.probeCount(), serverRow(s, "ddd444"))
	}
	if b, _ := json.Marshal(s); strings.Contains(string(b), `"pw"`) {
		t.Fatal("the list carries the password")
	}
}

// A refused check stays on the form with the refusal on the credential.
func TestARefusedCheckStaysOnTheForm(t *testing.T) {
	fk := &fake{checkErr: &CodedError{Code: "ssh-auth", Message: "refused"}}
	l := listFake()
	rec := &recorder{}
	f := toList(t, fk, l, rec)
	f.Act(context.Background(), Input{Action: "row-check:ccc333"})
	f.Act(context.Background(), Input{Action: "check", Values: map[string]string{"host": "192.0.2.44", "auth": "password", "password": "x"}})
	s := rec.last()
	if s.Screen != "check-connect" || field(s, "password").Error != "refused" || len(l.repinned) != 0 {
		t.Fatalf("screen %q fields %+v repinned %v", s.Screen, s.Fields, l.repinned)
	}
}

// A check refused for a changed host key shows the key the box presents
// next to the recorded one and asks the person to trust it; only Trust
// dials again, adopting exactly that key, then records the identity and
// returns to the list.
func TestACheckWithAChangedHostKeyAsksThePersonToTrustTheNewKey(t *testing.T) {
	fk := &fake{check: CheckResult{Uname: "Linux"}, checkFn: rebuiltBox("SHA256:old-key", "SHA256:new-key")}
	l := listFake()
	l.repinOK = true
	rec := &recorder{}
	f := toList(t, fk, l, rec)
	f.Act(context.Background(), Input{Action: "row-check:ddd444"})
	v := map[string]string{"host": "192.0.2.50", "port": "22", "user": "root", "auth": "password", "password": "pw"}
	f.Act(context.Background(), Input{Action: "check", Values: v})
	s := rec.last()
	if s.Screen != "check-connect" || len(l.repinned) != 0 {
		t.Fatalf("screen %q repinned %v", s.Screen, l.repinned)
	}
	notes := strings.Join(noteValues(s), "\n")
	if !strings.Contains(notes, "SHA256:new-key") || !strings.Contains(notes, "SHA256:old-key") {
		t.Fatalf("the screen does not show both keys: %q", notes)
	}
	trust, ok := action(s, "trust-host-key")
	if !ok || !trust.Primary {
		t.Fatalf("actions %+v", s.Actions)
	}
	if len(fk.checked) != 1 || fk.checked[0].AdoptHostKey {
		t.Fatalf("checked %+v", fk.checked)
	}
	// Trust dials again with the password typed before, adopting the key
	// the box presented.
	f.Act(context.Background(), Input{Action: "trust-host-key", Values: map[string]string{"host": "192.0.2.50", "auth": "password"}})
	f.Wait()
	if len(fk.checked) != 2 || !fk.checked[1].AdoptHostKey || fk.checked[1].HostKey != "SHA256:new-key" || fk.checked[1].Password != "pw" {
		t.Fatalf("checked %+v", fk.checked)
	}
	s = rec.last()
	if s.Screen != "servers" || s.NoticeTone != ToneSuccess || !reflect.DeepEqual(l.repinned, []string{"192.0.2.50:22"}) {
		t.Fatalf("screen %q notice %q repinned %v", s.Screen, s.Notice, l.repinned)
	}
}

// Back from a host key question trusts nothing.
func TestBackFromAHostKeyQuestionTrustsNothing(t *testing.T) {
	fk := &fake{checkFn: rebuiltBox("SHA256:old-key", "SHA256:new-key")}
	l := listFake()
	rec := &recorder{}
	f := toList(t, fk, l, rec)
	f.Act(context.Background(), Input{Action: "row-check:ddd444"})
	f.Act(context.Background(), Input{Action: "check", Values: map[string]string{"host": "192.0.2.50", "auth": "agent"}})
	f.Act(context.Background(), Input{Action: "back"})
	f.Wait()
	if s := rec.last(); s.Screen != "servers" {
		t.Fatalf("screen %q", s.Screen)
	}
	for _, c := range fk.checked {
		if c.AdoptHostKey {
			t.Fatalf("adopted %+v", c)
		}
	}
}

// Forget asks on the row first; Cancel leaves it, Forget removes it.
func TestForgetAsksOnTheRowThenRemovesIt(t *testing.T) {
	l := listFake()
	rec := &recorder{}
	f := toList(t, &fake{}, l, rec)
	f.Act(context.Background(), Input{Action: "row-forget:aaa111"})
	r := serverRow(rec.last(), "aaa111")
	if r.Ask != "Forget share.example.com? The server keeps running." ||
		!reflect.DeepEqual(rowActionIDs(r), []string{"forget-no", "forget-yes:aaa111"}) || len(l.forgot) != 0 {
		t.Fatalf("%+v forgot %v", r, l.forgot)
	}
	if other := serverRow(rec.last(), "ccc333"); other.Ask != "" {
		t.Fatalf("another row asks %q", other.Ask)
	}
	f.Act(context.Background(), Input{Action: "forget-no"})
	if r := serverRow(rec.last(), "aaa111"); r.Ask != "" || len(l.forgot) != 0 {
		t.Fatalf("%+v", r)
	}
	// forget-yes counts only for the row that asked.
	f.Act(context.Background(), Input{Action: "forget-yes:aaa111"})
	if len(l.forgot) != 0 {
		t.Fatal("forgot a row that was not asked about")
	}
	f.Act(context.Background(), Input{Action: "row-forget:aaa111"})
	f.Act(context.Background(), Input{Action: "forget-yes:aaa111"})
	s := rec.last()
	if !reflect.DeepEqual(l.forgot, []string{"203.0.113.7:22"}) || serverRow(s, "aaa111").ID != "" || len(s.Servers) != 4 {
		t.Fatalf("forgot %v rows %+v", l.forgot, s.Servers)
	}
	if s.Screen != "servers" || s.NoticeTone != ToneSuccess || !strings.Contains(s.Notice, "share.example.com") {
		t.Fatalf("notice %q", s.Notice)
	}
	// The other rows keep the status the probe found.
	if got := serverRow(s, "ccc333").Pills; !reflect.DeepEqual(got, []Pill{{"bad", "Unreachable"}}) {
		t.Fatalf("pills %+v", got)
	}
}

// Forgetting the last row opens the welcome.
func TestForgettingTheLastRowOpensTheWelcome(t *testing.T) {
	l := &fakeList{rows: listRows()[:1], status: map[string]ServerStatus{"aaa111": {State: "online"}}}
	rec := &recorder{}
	f := toList(t, &fake{}, l, rec)
	f.Act(context.Background(), Input{Action: "row-forget:aaa111"})
	f.Act(context.Background(), Input{Action: "forget-yes:aaa111"})
	f.Wait()
	if s := rec.last(); s.Screen != "choose" || s.Welcome == nil {
		t.Fatalf("screen %q", s.Screen)
	}
}

// A failed forget stays on the list with the error.
func TestAFailedForgetSaysWhy(t *testing.T) {
	l := listFake()
	l.forgetErr = errors.New("locked")
	rec := &recorder{}
	f := toList(t, &fake{}, l, rec)
	f.Act(context.Background(), Input{Action: "row-forget:aaa111"})
	f.Act(context.Background(), Input{Action: "forget-yes:aaa111"})
	if s := rec.last(); s.Screen != "servers" || s.NoticeTone != ToneError || len(s.Servers) != 5 {
		t.Fatalf("%+v", s)
	}
}

// A flow started from the list returns to it when it finishes, with the
// list read again; nothing finishes, so the window stays.
func TestFinishingFromTheListReturnsToIt(t *testing.T) {
	fk := rescueFake()
	l := listFake()
	rec := &recorder{}
	f := toList(t, fk, l, rec)
	f.Act(context.Background(), Input{Action: "row-rescue:aaa111"})
	v := map[string]string{"host": "203.0.113.7", "port": "22", "user": "root", "auth": "key", "key": "/home/me/.ssh/id_ed25519"}
	toRescueAction(t, f, rec, v, "alice")
	f.Act(context.Background(), Input{Action: "next", Values: map[string]string{"clearTwoFactor": "on"}})
	f.Act(context.Background(), Input{Action: "rescue"})
	f.Wait()
	if s := rec.last(); s.Screen != "recover-done" {
		t.Fatalf("screen %q", s.Screen)
	}
	f.Act(context.Background(), Input{Action: "finish"})
	f.Wait()
	s := rec.last()
	if s.Screen != "servers" || s.Finished || f.Finished() || l.probeCount() != 2 {
		t.Fatalf("screen %q finished %v probes %d", s.Screen, s.Finished, l.probeCount())
	}
}

// Removing the server from the list returns to the list without its row,
// or to the welcome when it was the last one.
func TestARemovalFromTheListReturnsHome(t *testing.T) {
	fk := &fake{}
	l := &fakeList{rows: listRows()[:1], status: map[string]ServerStatus{"aaa111": {State: "online"}}}
	rec := &recorder{}
	f := toList(t, fk, l, rec)
	f.Act(context.Background(), Input{Action: "row-remove:aaa111"})
	v := map[string]string{"host": "203.0.113.7", "port": "22", "user": "root", "auth": "agent"}
	f.Act(context.Background(), Input{Action: "check", Values: v})
	f.Act(context.Background(), Input{Action: "remove-now", Values: map[string]string{"confirmHost": "203.0.113.7"}})
	f.Wait()
	if s := rec.last(); s.Screen != "remove-done" {
		t.Fatalf("screen %q notice %q", s.Screen, s.Notice)
	}
	// The uninstall forgets the row, as native's does.
	l.mu.Lock()
	l.rows = nil
	l.mu.Unlock()
	f.Act(context.Background(), Input{Action: "finish"})
	f.Wait()
	if s := rec.last(); s.Screen != "choose" || f.Finished() {
		t.Fatalf("screen %q finished %v", s.Screen, f.Finished())
	}
}

// A new install started from the list (through the welcome) returns to
// the list with its row once the done screen is finished.
func TestAnInstallFromTheListReturnsToTheListWithItsRow(t *testing.T) {
	fk := &fake{check: CheckResult{Uname: "Linux"}, install: Installed{BaseURL: "https://new.example.com", Username: "admin", Password: "pw", Token: "t"},
		joinCode: "code", joinLink: "hyperdrop://join?c=code"}
	l := listFake()
	rec := &recorder{}
	f := toList(t, fk, l, rec)
	f.Act(context.Background(), Input{Action: "new"})
	if s := rec.last(); s.Screen != "choose" || !hasAction(s, "back") {
		t.Fatalf("New server: %+v", s)
	}
	f.Act(context.Background(), Input{Action: "choose-setup"})
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	startRun(f, map[string]string{"kind": "custom", "domain": "new.example.com", "adminUser": "admin"})
	f.Wait()
	if s := rec.last(); s.Screen != "done" {
		t.Fatalf("screen %q notice %q", s.Screen, s.Notice)
	}
	l.mu.Lock()
	l.rows = append(l.rows, servers.Row{ID: "fff666", Host: "203.0.113.9", Port: 22, User: "root", Auth: "password", Domain: "new.example.com", State: "installed", Since: since})
	l.mu.Unlock()
	f.Act(context.Background(), Input{Action: "finish", Values: map[string]string{"saved": "on"}})
	f.Wait()
	s := rec.last()
	if s.Screen != "servers" || f.Finished() || serverRow(s, "fff666").Title != "new.example.com" {
		t.Fatalf("screen %q finished %v rows %+v", s.Screen, f.Finished(), s.Servers)
	}
	if b, _ := json.Marshal(s); strings.Contains(string(b), `"pw"`) || strings.Contains(string(b), `"code"`) {
		t.Fatal("the list carries the done screen's secrets")
	}
}

// A flow a door opened still finishes and closes, list or not.
func TestADoorFlowStillFinishes(t *testing.T) {
	fk := rescueFake()
	rec := &recorder{}
	f := New(Recover, fk, rec.emit, map[string]string{"host": "203.0.113.7"})
	f.List = listFake()
	f.Start(context.Background())
	if hasAction(rec.last(), "back") {
		t.Fatal("a door's flow offers a way back to a list it never showed")
	}
	rescueAlice := func(f *Flow, rec *recorder) {
		toRescueAction(t, f, rec, map[string]string{"host": "203.0.113.7", "auth": "agent"}, "alice")
		f.Act(context.Background(), Input{Action: "next", Values: map[string]string{"clearTwoFactor": "on"}})
		f.Act(context.Background(), Input{Action: "rescue"})
		f.Wait()
	}
	rescueAlice(f, rec)
	f.Act(context.Background(), Input{Action: "finish"})
	if s := rec.last(); !s.Finished || !f.Finished() {
		t.Fatalf("screen %q finished %v", s.Screen, s.Finished)
	}

	// A door arriving while the list is up opens its flow, which finishes.
	rec = &recorder{}
	f = toList(t, fk, listFake(), rec)
	if !f.Open(context.Background(), Recover, map[string]string{"host": "203.0.113.7"}) {
		t.Fatal("the list refused a door")
	}
	rescueAlice(f, rec)
	f.Act(context.Background(), Input{Action: "finish"})
	if !f.Finished() {
		t.Fatal("a door's flow opened over the list did not finish")
	}
}

// Add existing from the list lands back on the list, which holds the new
// row, with a notice naming it.
func TestAddExistingLandsOnTheList(t *testing.T) {
	fk := &fake{addRow: servers.Row{ID: "fff666", Host: "203.0.113.9", Port: 22, Domain: "added.example.com"}}
	l := listFake()
	rec := &recorder{}
	f := toList(t, fk, l, rec)
	f.Act(context.Background(), Input{Action: "choose-add"})
	if rec.last().Screen != "add-connect" {
		t.Fatalf("screen %q", rec.last().Screen)
	}
	l.mu.Lock()
	l.rows = append(l.rows, servers.Row{ID: "fff666", Host: "203.0.113.9", Port: 22, User: "root", Auth: "password", Domain: "added.example.com", State: "added", Since: since})
	l.mu.Unlock()
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	f.Wait()
	s := rec.last()
	if s.Screen != "servers" || s.NoticeTone != ToneSuccess || !strings.Contains(s.Notice, "added.example.com") ||
		serverRow(s, "fff666").ID == "" {
		t.Fatalf("screen %q notice %q rows %d", s.Screen, s.Notice, len(s.Servers))
	}
}

// With no servers yet, Add existing from the welcome lands on the list,
// which now holds the added server.
func TestAddExistingFromTheWelcomeOpensTheList(t *testing.T) {
	fk := &fake{addRow: servers.Row{ID: "fff666", Host: "203.0.113.9", Port: 22}}
	l := &fakeList{}
	rec := &recorder{}
	f := New(Choose, fk, rec.emit, nil)
	f.List = l
	f.Start(context.Background())
	if hasAction(rec.last(), "back") {
		t.Fatal("the welcome offers Back with no list to go back to")
	}
	f.Act(context.Background(), Input{Action: "choose-add"})
	l.mu.Lock()
	l.rows = []servers.Row{{ID: "fff666", Host: "203.0.113.9", Port: 22, User: "root", Auth: "password", State: "added", Since: since}}
	l.mu.Unlock()
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	f.Wait()
	if s := rec.last(); s.Screen != "servers" || len(s.Servers) != 1 {
		t.Fatalf("screen %q", s.Screen)
	}
}

// The welcome reached from the list goes back to it.
func TestTheWelcomeGoesBackToTheList(t *testing.T) {
	l := listFake()
	rec := &recorder{}
	f := toList(t, &fake{}, l, rec)
	f.Act(context.Background(), Input{Action: "new"})
	if s := rec.last(); s.Screen != "choose" || s.Welcome == nil {
		t.Fatalf("screen %q", s.Screen)
	}
	f.Act(context.Background(), Input{Action: "back"})
	f.Wait()
	if s := rec.last(); s.Screen != "servers" {
		t.Fatalf("screen %q", s.Screen)
	}
}

// A probe that ends after the person left the list does not overwrite the
// screen they went to.
func TestALateProbeDoesNotOverwriteAnotherScreen(t *testing.T) {
	l := listFake()
	l.probeStarted, l.probeRelease = make(chan struct{}, 1), make(chan struct{})
	rec := &recorder{}
	f := New(Servers, &fake{}, rec.emit, nil)
	f.List = l
	f.Start(context.Background())
	<-l.probeStarted
	f.Act(context.Background(), Input{Action: "choose-add"})
	close(l.probeRelease)
	f.Wait()
	if s := rec.last(); s.Screen != "add-connect" {
		t.Fatalf("the late probe drew %q", s.Screen)
	}
	// Back on the list, the rows are probed afresh.
	l.mu.Lock()
	l.probeStarted, l.probeRelease = nil, nil
	l.mu.Unlock()
	f.Act(context.Background(), Input{Action: "back"})
	f.Wait()
	if s := rec.last(); s.Screen != "servers" || serverRow(s, "aaa111").Pills[0].Tone != "ok" {
		t.Fatalf("%+v", s)
	}
}

// Refresh reads the list again and probes it again; a probe still running
// is superseded.
func TestRefreshProbesAgain(t *testing.T) {
	l := listFake()
	rec := &recorder{}
	f := toList(t, &fake{}, l, rec)
	f.Act(context.Background(), Input{Action: "refresh"})
	f.Wait()
	if l.probeCount() != 2 || rec.last().Screen != "servers" {
		t.Fatalf("probes %d", l.probeCount())
	}
}

// A list that cannot be read says so on the list, which still offers to
// add a server.
func TestAListThatCannotBeReadSaysSo(t *testing.T) {
	l := &fakeList{loadErr: errors.New("servers.json: unsupported version 9")}
	rec := &recorder{}
	f := New(Servers, &fake{}, rec.emit, nil)
	f.List = l
	f.Start(context.Background())
	f.Wait()
	s := rec.last()
	if s.Screen != "servers" || s.NoticeTone != ToneError || !strings.Contains(s.Notice, "unsupported version") || !hasAction(s, "choose-add") {
		t.Fatalf("%+v", s)
	}
	if l.probeCount() != 0 {
		t.Fatal("probed an unreadable list")
	}
}

// The first step of a flow started from the welcome offers a way back to
// it; a flow a door opened offers none.
func TestAFlowFromTheWelcomeCanGoBack(t *testing.T) {
	for _, c := range []struct{ action, screen string }{
		{"choose-setup", "connect"},
		{"choose-synology", "nas-domain"},
	} {
		rec := &recorder{}
		f := New(Choose, &fake{}, rec.emit, nil)
		f.Start(context.Background())
		f.Act(context.Background(), Input{Action: c.action})
		if s := rec.last(); s.Screen != c.screen || !hasAction(s, "back") {
			t.Fatalf("%s: %+v", c.action, s.Actions)
		}
		f.Act(context.Background(), Input{Action: "back"})
		if s := rec.last(); s.Screen != "choose" {
			t.Fatalf("%s: back went to %q", c.action, s.Screen)
		}
	}
	rec := &recorder{}
	f := New(Fresh, &fake{}, rec.emit, nil)
	f.Start(context.Background())
	if hasAction(rec.last(), "back") {
		t.Fatal("a door's connect step offers Back")
	}
}

// No list screen carries a secret field.
func TestTheListHoldsNoSecret(t *testing.T) {
	rec := &recorder{}
	toList(t, &fake{}, listFake(), rec)
	s := rec.last()
	if len(s.Fields) != 0 || len(s.Reveal) != 0 || s.JoinCode != "" {
		t.Fatalf("%+v", s)
	}
}

// A sign-out that failed on the done screen is not lost when the list
// replaces the run: Close tries it again.
func TestASignOutLeftBehindIsTriedAgainOnClose(t *testing.T) {
	fk := &fake{check: CheckResult{Uname: "Linux"}, install: Installed{BaseURL: "https://new.example.com", Username: "admin", Password: "pw", Token: "tok"},
		joinCode: "code", joinLink: "hyperdrop://join?c=code", signOutErr: errors.New("server gone")}
	rec := &recorder{}
	f := toList(t, fk, listFake(), rec)
	f.Act(context.Background(), Input{Action: "new"})
	f.Act(context.Background(), Input{Action: "choose-setup"})
	f.Act(context.Background(), Input{Action: "check", Values: vpsForm()})
	startRun(f, map[string]string{"kind": "custom", "domain": "new.example.com", "adminUser": "admin"})
	f.Wait()
	f.Act(context.Background(), Input{Action: "finish", Values: map[string]string{"saved": "on"}})
	f.Wait()
	if rec.last().Screen != "servers" {
		t.Fatalf("screen %q", rec.last().Screen)
	}
	before := len(fk.signedOut)
	if err := f.Close(context.Background()); err == nil || len(fk.signedOut) != before+1 || fk.signedOut[before].Token != "tok" {
		t.Fatalf("close %v signed out %v", err, fk.signedOut)
	}
}

// A passing check returns to the list with the server's log under the
// notice, which is what support asks for when a box misbehaves.
func TestAPassingCheckShowsTheServerLogOnTheList(t *testing.T) {
	fk := &fake{check: CheckResult{Uname: "Linux", Log: "boot\nhttp status=404\n"}}
	l := listFake()
	rec := &recorder{}
	f := toList(t, fk, l, rec)
	f.Act(context.Background(), Input{Action: "row-check:ddd444"})
	v := map[string]string{"host": "192.0.2.50", "port": "22", "user": "root", "auth": "password", "password": "pw"}
	f.Act(context.Background(), Input{Action: "check", Values: v})
	f.Wait()
	s := rec.last()
	if s.Screen != "servers" || !reflect.DeepEqual(s.Log, []string{"boot", "http status=404"}) {
		t.Fatalf("screen %q log %v", s.Screen, s.Log)
	}
	// The log belongs to that check: the next screen no longer carries it.
	f.Act(context.Background(), Input{Action: "row-check:ddd444"})
	if s := rec.last(); len(s.Log) != 0 {
		t.Fatalf("log survived onto %q: %v", s.Screen, s.Log)
	}
}
