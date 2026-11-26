package flow

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"hyperdrop/core/agents"
)

// fakeConn scripts every Connectors answer and records every call.
type fakeConn struct {
	mu   sync.Mutex
	rows []agents.Status
	// plans answers Plan by "<id> <op>", consumed in order; the last repeats.
	plans    map[string][]agents.Change
	planErr  error
	applyErr []error // consumed in order; nil after the last
	calls    []string
	applied  []agents.Change
	command  string
	snippet  string
	// connected answers Connected.
	connected []string
	// seen, when set, is asked for the screen as List begins.
	seen     func() Screen
	seenList []Screen
	// during, when set, is called as List and Apply begin.
	during func()
}

func (c *fakeConn) note(s string) { c.mu.Lock(); c.calls = append(c.calls, s); c.mu.Unlock() }

func (c *fakeConn) List(context.Context) []agents.Status {
	c.note("list")
	if c.during != nil {
		c.during()
	}
	if c.seen != nil {
		s := c.seen()
		c.mu.Lock()
		c.seenList = append(c.seenList, s)
		c.mu.Unlock()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]agents.Status(nil), c.rows...)
}

func (c *fakeConn) Plan(id, op string) (agents.Change, error) {
	c.note("plan " + id + " " + op)
	if c.planErr != nil {
		return agents.Change{}, c.planErr
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	q := c.plans[id+" "+op]
	if len(q) == 0 {
		return agents.Change{}, errors.New("no plan scripted")
	}
	ch := q[0]
	if len(q) > 1 {
		c.plans[id+" "+op] = q[1:]
	}
	return ch, nil
}

func (c *fakeConn) Apply(_ context.Context, ch agents.Change) error {
	c.note("apply " + ch.Agent + " " + ch.Op)
	if c.during != nil {
		c.during()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.applied = append(c.applied, ch)
	if len(c.applyErr) == 0 {
		return nil
	}
	err := c.applyErr[0]
	c.applyErr = c.applyErr[1:]
	return err
}

func (c *fakeConn) Generic() (string, string) { return c.command, c.snippet }

func (c *fakeConn) Connected(context.Context) []string {
	c.note("connected")
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.connected...)
}

func (c *fakeConn) count(prefix string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, s := range c.calls {
		if strings.HasPrefix(s, prefix) {
			n++
		}
	}
	return n
}

var claudeConnect = agents.Change{Agent: "claude-code", Op: "connect", How: agents.HowCLI,
	Command: []string{"/usr/local/bin/claude", "mcp", "add", "--scope", "user", "hyperdrop-server-management", "--", "/Applications/Server Management.app/bin", "mcp"},
	Display: "claude mcp add --scope user hyperdrop-server-management -- '/Applications/Server Management.app/bin' mcp",
	File:    "/Users/me/.claude.json", Restart: "Start a new Claude Code session or run /mcp"}

var desktopConnect = agents.Change{Agent: "claude-desktop", Op: "connect", How: agents.HowConfig,
	Display: "/Users/me/Library/Application Support/Claude/claude_desktop_config.json",
	File:    "/Users/me/Library/Application Support/Claude/claude_desktop_config.json",
	Entry:   "\"hyperdrop-server-management\": {\"command\": \"/bin/x\", \"args\": [\"mcp\"]}",
	Backup:  true, Restart: "Quit and reopen Claude Desktop", Sum: "sum-1"}

func connFake() *fakeConn {
	return &fakeConn{
		rows: []agents.Status{
			{ID: "claude-code", Name: "Claude Code", How: agents.HowCLI, Installed: true, State: "not-connected"},
			{ID: "claude-desktop", Name: "Claude Desktop", How: agents.HowConfig, Installed: true, State: "not-connected"},
		},
		plans: map[string][]agents.Change{
			"claude-code connect":    {claudeConnect},
			"claude-desktop connect": {desktopConnect},
		},
		command: "'/Applications/Server Management.app/bin' mcp",
		snippet: "{\n  \"mcpServers\": {}\n}",
	}
}

// toAgents opens the agents screen from the chooser, with the list's own
// refresh off so every listing is the test's.
func toAgents(t *testing.T, c *fakeConn, rec *recorder) *Flow {
	t.Helper()
	f := New(Choose, &fake{}, rec.emit, nil)
	f.Connectors = c
	f.AgentsEvery = 0
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "choose-agents"})
	if s := rec.last(); s.Screen != "agents" {
		t.Fatalf("screen %q", s.Screen)
	}
	return f
}

func agentRowOf(s Screen, id string) AgentRow {
	for _, r := range s.Agents {
		if r.ID == id {
			return r
		}
	}
	return AgentRow{}
}

func TestTheChooserOffersConnectMyAgentOnlyWithConnectors(t *testing.T) {
	rec := &recorder{}
	f := New(Choose, &fake{}, rec.emit, nil)
	f.Start(context.Background())
	if w := rec.last().Welcome; w == nil || w.AgentAction != nil {
		t.Fatal("offered with no connectors")
	}
	f.Act(context.Background(), Input{Action: "choose-agents"})
	if rec.last().Screen != "choose" {
		t.Fatal("choose-agents moved a flow with no connectors")
	}
	c := connFake()
	rec = &recorder{}
	f = toAgents(t, c, rec)
	s := rec.last()
	if s.Title != "Agents on this computer" || s.Sub != "Each is connected the way it prefers. You see every change before it happens." ||
		s.Panel.Steps != nil || s.Busy != "" || len(s.Agents) != 2 || s.AgentsToggle != nil {
		t.Fatalf("%+v", s)
	}
	if len(s.Actions) != 2 || !hasAction(s, "back") || !hasAction(s, "agents-next") {
		t.Fatalf("actions %+v", s.Actions)
	}
	g := field(s, "generic")
	if g.Kind != KindCode || g.Label != "Another agent (Windsurf, Zed, LM Studio, Goose)? Add this MCP server:" || g.Value != c.command {
		t.Fatalf("generic %+v", g)
	}
	if sn := field(s, "generic-snippet"); sn.Kind != KindCode || sn.Value != c.snippet {
		t.Fatalf("generic snippet %+v", sn)
	}
	if c.count("list") != 1 {
		t.Fatalf("calls %v", c.calls)
	}
	f.Act(context.Background(), Input{Action: "back"})
	if s := rec.last(); s.Screen != "choose" || s.Welcome == nil || s.Welcome.AgentAction == nil {
		t.Fatalf("back: %q", s.Screen)
	}
}

func TestTheChooserOffersConnectMyAgent(t *testing.T) {
	rec := &recorder{}
	f := New(Choose, &fake{}, rec.emit, nil)
	f.Connectors = connFake()
	f.Start(context.Background())
	a := rec.last().Welcome.AgentAction
	if a == nil || a.ID != "choose-agents" || a.Label != "Connect my agent" {
		t.Fatalf("agent action %+v", a)
	}
}

// The first listing runs in the busy state, so the page shows it and
// ignores clicks; a refresh while the list is up runs without it.
func TestListingAgentsIsBusyAndRefreshingIsQuiet(t *testing.T) {
	c := connFake()
	rec := &recorder{}
	c.seen = rec.last
	f := toAgents(t, c, rec)
	f.refreshAgents(context.Background())
	if len(c.seenList) != 2 {
		t.Fatalf("lists %d", len(c.seenList))
	}
	if s := c.seenList[0]; s.Screen != "agents" || s.Busy != "Checking your agents…" {
		t.Fatalf("while listing: %q busy %q", s.Screen, s.Busy)
	}
	if s := c.seenList[1]; s.Screen != "agents" || s.Busy != "" || f.Busy() {
		t.Fatalf("while refreshing: %q busy %q", s.Screen, s.Busy)
	}
	if s := rec.last(); s.Busy != "" || len(s.Agents) != 2 {
		t.Fatalf("after: busy %q rows %d", s.Busy, len(s.Agents))
	}
}

// Each row reads as a pill in its state's tone: Verified with its last
// use, Not loaded yet while a written entry waits for the agent to load it
// (Quit and reopen for Claude Desktop, which loads it only on a full quit;
// the agent's own step on the detail line either way), Connected when the
// self-check failed, Not connected, Needs repair with why, and Manual. An
// agent neither found nor connected is listed only after Show all agents.
func TestEachRowReadsItsState(t *testing.T) {
	used := time.Date(2026, 9, 28, 14, 3, 0, 0, time.Local)
	earlier := time.Date(2026, 9, 26, 9, 5, 0, 0, time.Local)
	c := connFake()
	c.rows = []agents.Status{
		{ID: "a", Name: "A", How: agents.HowCLI, Installed: true, State: "not-connected"},
		{ID: "b", Name: "B", How: agents.HowCLI, Installed: false, State: "not-connected"},
		{ID: "c", Name: "C", How: agents.HowConfig, Installed: true, State: "written", Detail: "the command did not answer", Restart: "Quit and reopen C"},
		{ID: "c2", Name: "C2", How: agents.HowConfig, Installed: true, State: "written", Detail: "the command did not answer"},
		{ID: "claude-desktop", Name: "Claude Desktop", How: agents.HowConfig, Installed: true, State: "written", Restart: "Quit and reopen Claude Desktop"},
		{ID: "d", Name: "D", How: agents.HowConfig, Installed: true, State: "verified"},
		{ID: "e", Name: "E", How: agents.HowCLI, Installed: true, State: "verified", UsedAt: &used, Restart: "Start a new E session"},
		{ID: "f", Name: "F", How: agents.HowCLI, Installed: true, State: "verified", UsedAt: &earlier},
		{ID: "f2", Name: "F2", How: agents.HowCLI, Installed: true, State: "verified", UsedAt: &used},
		{ID: "g", Name: "G", How: agents.HowLink, Installed: true, State: "needs-repair", Detail: "points at /old/bin"},
		{ID: "pi", Name: "Pi", How: agents.HowManual, Installed: true, State: "manual", Snippet: "Install the MCP adapter once"},
		{ID: "pi2", Name: "Pi2", How: agents.HowManual, Installed: true, State: "verified", Snippet: "steps"},
		{ID: "h", Name: "H", How: agents.HowConfig, Installed: false, State: "verified"},
	}
	rec := &recorder{}
	f := New(Choose, &fake{}, rec.emit, nil)
	f.now = func() time.Time { return time.Date(2026, 9, 28, 18, 0, 0, 0, time.Local) }
	f.Connectors = c
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "choose-agents"})
	s := rec.last()
	want := map[string]AgentRow{
		"a": {ID: "a", Name: "A", How: "via its command line", State: "not-connected", Status: "Not connected", Tone: "none",
			Action: "agent-connect:a", ActionLabel: "Connect"},
		"b": {ID: "b", Name: "B", How: "via its command line", State: "not-detected", Status: "Not detected", Tone: "none"},
		"c": {ID: "c", Name: "C", How: "edits its config (backed up)", State: "written", Status: "Not loaded yet", Tone: "warn",
			Detail: "the command did not answer", Restart: "Quit and reopen C", Action: "agent-disconnect:c", ActionLabel: "Disconnect"},
		"c2": {ID: "c2", Name: "C2", How: "edits its config (backed up)", State: "written", Status: "Connected", Tone: "none",
			Detail: "the command did not answer", Action: "agent-disconnect:c2", ActionLabel: "Disconnect"},
		"claude-desktop": {ID: "claude-desktop", Name: "Claude Desktop", How: "edits its config (backed up)", State: "written", Status: "Quit and reopen", Tone: "warn",
			Restart: "Quit and reopen Claude Desktop", Action: "agent-disconnect:claude-desktop", ActionLabel: "Disconnect"},
		"d": {ID: "d", Name: "D", How: "edits its config (backed up)", State: "verified", Status: "Verified", Tone: "ok",
			Action: "agent-disconnect:d", ActionLabel: "Disconnect"},
		"e": {ID: "e", Name: "E", How: "via its command line", State: "verified", Status: "Not loaded yet", Tone: "warn",
			Restart: "Start a new E session", Action: "agent-disconnect:e", ActionLabel: "Disconnect"},
		"f": {ID: "f", Name: "F", How: "via its command line", State: "verified", Status: "Verified", Tone: "ok", Used: "used Sep 26 09:05",
			Action: "agent-disconnect:f", ActionLabel: "Disconnect"},
		"f2": {ID: "f2", Name: "F2", How: "via its command line", State: "verified", Status: "Verified", Tone: "ok", Used: "used 14:03",
			Action: "agent-disconnect:f2", ActionLabel: "Disconnect"},
		"g": {ID: "g", Name: "G", How: "its install link", State: "needs-repair", Status: "Needs repair", Tone: "bad",
			Detail: "points at /old/bin", Action: "agent-repair:g", ActionLabel: "Repair"},
		"pi": {ID: "pi", Name: "Pi", How: "needs the pi-mcp-adapter extension", State: "manual", Status: "Manual", Tone: "none",
			Snippet: "Install the MCP adapter once"},
		"pi2": {ID: "pi2", Name: "Pi2", How: "set up by hand", State: "verified", Status: "Verified", Tone: "ok", Snippet: "steps"},
		"h": {ID: "h", Name: "H", How: "edits its config (backed up)", State: "verified", Status: "Verified", Tone: "ok",
			Action: "agent-disconnect:h", ActionLabel: "Disconnect"},
	}
	if len(s.Agents) != len(want)-1 || agentRowOf(s, "b").ID != "" {
		t.Fatalf("rows before Show all %+v", s.Agents)
	}
	if a := s.AgentsToggle; a == nil || *a != (Action{ID: "agents-show-all", Label: "Show all agents"}) {
		t.Fatalf("toggle %+v", a)
	}
	f.Act(context.Background(), Input{Action: "agents-show-all"})
	s = rec.last()
	if len(s.Agents) != len(want) {
		t.Fatalf("rows %+v", s.Agents)
	}
	for id, w := range want {
		if got := agentRowOf(s, id); got != w {
			t.Errorf("%s:\n got %+v\nwant %+v", id, got, w)
		}
	}
	for i, r := range s.Agents {
		if r.ID != c.rows[i].ID {
			t.Fatalf("order %d: %s", i, r.ID)
		}
	}
}

// Each agent says the way it is connected.
func TestEachAgentSaysHowItConnects(t *testing.T) {
	c := connFake()
	c.rows = nil
	for _, id := range []string{"claude-code", "claude-desktop", "cursor", "vscode", "codex", "gemini", "pi"} {
		c.rows = append(c.rows, agents.Status{ID: id, Name: id, How: agents.HowCLI, Installed: true, State: "not-connected"})
	}
	rec := &recorder{}
	toAgents(t, c, rec)
	s := rec.last()
	want := map[string]string{
		"claude-code":    "via claude mcp add",
		"claude-desktop": "edits its config (backed up)",
		"cursor":         "Cursor's install link",
		"vscode":         "code --add-mcp",
		"codex":          "edits its config (backed up)",
		"gemini":         "via gemini mcp add",
		"pi":             "needs the pi-mcp-adapter extension",
	}
	for id, how := range want {
		if got := agentRowOf(s, id).How; got != how {
			t.Errorf("%s: %q, want %q", id, got, how)
		}
	}
}

// Show all agents is the flow's own state: it lasts across a refresh and a
// change applied, hides again, and is offered only while an agent is hidden.
func TestShowAllAgentsLastsUntilHidden(t *testing.T) {
	c := connFake()
	c.rows = append(c.rows, agents.Status{ID: "gemini", Name: "Gemini CLI", How: agents.HowCLI, State: "not-connected"})
	rec := &recorder{}
	f := toAgents(t, c, rec)
	if s := rec.last(); len(s.Agents) != 2 || s.AgentsToggle == nil || s.AgentsToggle.ID != "agents-show-all" {
		t.Fatalf("%+v %+v", s.Agents, s.AgentsToggle)
	}
	f.Act(context.Background(), Input{Action: "agents-show-all"})
	if s := rec.last(); len(s.Agents) != 3 || s.AgentsToggle == nil ||
		*s.AgentsToggle != (Action{ID: "agents-show-found", Label: "Hide agents not found"}) {
		t.Fatalf("%+v %+v", s.Agents, s.AgentsToggle)
	}
	if c.count("list") != 1 {
		t.Fatalf("the toggle listed again: %v", c.calls)
	}
	f.refreshAgents(context.Background())
	if s := rec.last(); len(s.Agents) != 3 {
		t.Fatalf("refresh hid them: %+v", s.Agents)
	}
	f.Act(context.Background(), Input{Action: "agent-connect:claude-code"})
	if s := rec.last(); s.Screen != "agent-confirm" || len(s.Agents) != 3 {
		t.Fatalf("sheet over %q rows %d", s.Screen, len(s.Agents))
	}
	f.Act(context.Background(), Input{Action: "agents-show-found"})
	if s := rec.last(); s.Screen != "agent-confirm" {
		t.Fatalf("the toggle acted under the sheet: %q", s.Screen)
	}
	f.Act(context.Background(), Input{Action: "cancel"})
	f.Act(context.Background(), Input{Action: "agents-show-found"})
	if s := rec.last(); len(s.Agents) != 2 || s.AgentsToggle.ID != "agents-show-all" {
		t.Fatalf("%+v", s.Agents)
	}
	c.mu.Lock()
	c.rows = c.rows[:2]
	c.mu.Unlock()
	f.refreshAgents(context.Background())
	if s := rec.last(); s.AgentsToggle != nil {
		t.Fatalf("toggle with nothing hidden: %+v", s.AgentsToggle)
	}
}

func TestConnectShowsExactlyThePlannedChange(t *testing.T) {
	c := connFake()
	rec := &recorder{}
	f := toAgents(t, c, rec)
	f.Act(context.Background(), Input{Action: "agent-connect:claude-desktop"})
	s := rec.last()
	if s.Screen != "agent-confirm" || s.Title != "Agents on this computer" || s.Panel.Steps != nil || len(s.Agents) != 2 {
		t.Fatalf("%q %q %d", s.Screen, s.Title, len(s.Agents))
	}
	want := ChangeView{Title: "Connect Claude Desktop?", Agent: "Claude Desktop", Op: "connect", How: "config", Display: desktopConnect.Display,
		File: desktopConnect.File, Name: "hyperdrop-server-management", Entry: desktopConnect.Entry, Backup: true, Restart: desktopConnect.Restart}
	if s.Change == nil || *s.Change != want {
		t.Fatalf("change %+v", s.Change)
	}
	if !hasAction(s, "cancel") {
		t.Fatalf("actions %+v", s.Actions)
	}
	if a, ok := action(s, "confirm"); !ok || !a.Primary || a.Label != "Connect" {
		t.Fatalf("actions %+v", s.Actions)
	}
	if c.count("apply") != 0 {
		t.Fatalf("applied before Confirm: %v", c.calls)
	}
}

func TestAConfirmSheetSaysTheAgentAsks(t *testing.T) {
	c := connFake()
	c.rows = append(c.rows, agents.Status{ID: "cursor", Name: "Cursor", How: agents.HowLink, Installed: true, State: "not-connected", AsksToConfirm: true})
	c.plans["cursor connect"] = []agents.Change{{Agent: "cursor", Op: "connect", How: agents.HowLink,
		Display: "cursor://anysphere.cursor-deeplink/mcp/install?name=x", File: "/Users/me/.cursor/mcp.json", AsksToConfirm: true}}
	rec := &recorder{}
	f := toAgents(t, c, rec)
	f.Act(context.Background(), Input{Action: "agent-connect:cursor"})
	s := rec.last()
	if s.Change == nil || !s.Change.AsksToConfirm || s.Change.How != "link" || s.Change.Agent != "Cursor" {
		t.Fatalf("%+v", s.Change)
	}
}

func TestCancelAppliesNothing(t *testing.T) {
	c := connFake()
	rec := &recorder{}
	f := toAgents(t, c, rec)
	f.Act(context.Background(), Input{Action: "agent-connect:claude-code"})
	f.Act(context.Background(), Input{Action: "cancel"})
	s := rec.last()
	if s.Screen != "agents" || s.Change != nil || s.Notice != "" || len(s.Agents) != 2 {
		t.Fatalf("%+v", s)
	}
	if c.count("apply") != 0 {
		t.Fatalf("calls %v", c.calls)
	}
}

func TestConfirmAppliesThePlannedChangeOnce(t *testing.T) {
	c := connFake()
	rec := &recorder{}
	f := toAgents(t, c, rec)
	f.Act(context.Background(), Input{Action: "agent-connect:claude-code"})
	c.mu.Lock()
	c.rows[0].State = "written"
	c.mu.Unlock()
	f.Act(context.Background(), Input{Action: "confirm"})
	f.Act(context.Background(), Input{Action: "confirm"})
	if len(c.applied) != 1 || !reflect.DeepEqual(c.applied[0], claudeConnect) {
		t.Fatalf("applied %+v", c.applied)
	}
	s := rec.last()
	if s.Screen != "agents" || s.NoticeTone != ToneSuccess ||
		s.Notice != "Claude Code is connected. Start a new Claude Code session or run /mcp." {
		t.Fatalf("%q %q %q", s.Screen, s.NoticeTone, s.Notice)
	}
	if agentRowOf(s, "claude-code").Status != "Connected" || c.count("list") != 2 {
		t.Fatalf("rows not listed again: %+v %v", s.Agents, c.calls)
	}
}

func TestConfirmShowsBusyWhileApplying(t *testing.T) {
	c := connFake()
	rec := &recorder{}
	f := toAgents(t, c, rec)
	f.Act(context.Background(), Input{Action: "agent-connect:claude-code"})
	var during Screen
	c.seen = func() Screen { return rec.last() }
	f.Act(context.Background(), Input{Action: "confirm"})
	during = c.seenList[0]
	if during.Busy != "Checking your agents…" {
		t.Fatalf("busy %q", during.Busy)
	}
	var sawApplying bool
	for _, s := range rec.screens {
		if s.Busy == "Connecting Claude Code…" {
			sawApplying = true
		}
	}
	if !sawApplying {
		t.Fatal("no busy screen while applying")
	}
}

func TestDisconnectAndRepairPlanTheirOperation(t *testing.T) {
	c := connFake()
	c.rows = []agents.Status{
		{ID: "claude-code", Name: "Claude Code", How: agents.HowCLI, Installed: true, State: "verified"},
		{ID: "claude-desktop", Name: "Claude Desktop", How: agents.HowConfig, Installed: true, State: "needs-repair", Detail: "points at /old"},
	}
	dis := agents.Change{Agent: "claude-code", Op: "disconnect", How: agents.HowCLI, Command: []string{"claude", "mcp", "remove"},
		Display: "claude mcp remove --scope user hyperdrop-server-management", Restart: "Start a new Claude Code session or run /mcp"}
	c.plans["claude-code disconnect"] = []agents.Change{dis}
	rec := &recorder{}
	f := toAgents(t, c, rec)
	f.Act(context.Background(), Input{Action: "agent-disconnect:claude-code"})
	if s := rec.last(); s.Change == nil || s.Change.Title != "Disconnect Claude Code?" || s.Change.Name != "hyperdrop-server-management" {
		t.Fatalf("%+v", s.Change)
	}
	if a, _ := action(rec.last(), "confirm"); a.Label != "Disconnect" {
		t.Fatalf("%+v", rec.last().Actions)
	}
	f.Act(context.Background(), Input{Action: "confirm"})
	if s := rec.last(); s.Notice != "Claude Code is disconnected. Start a new Claude Code session or run /mcp." {
		t.Fatalf("%q", s.Notice)
	}
	f.Act(context.Background(), Input{Action: "agent-repair:claude-desktop"})
	if s := rec.last(); s.Screen != "agent-confirm" || s.Change == nil || s.Change.Title != "Repair Claude Desktop?" {
		t.Fatalf("%q %+v", s.Screen, s.Change)
	}
	if a, _ := action(rec.last(), "confirm"); a.Label != "Repair" {
		t.Fatalf("%+v", rec.last().Actions)
	}
	if c.count("plan claude-desktop connect") != 1 {
		t.Fatalf("calls %v", c.calls)
	}
}

// An action the rows do not offer is ignored: a stale page cannot plan
// something the screen never showed.
func TestAnActionNoRowOffersIsIgnored(t *testing.T) {
	c := connFake()
	rec := &recorder{}
	f := toAgents(t, c, rec)
	for _, a := range []string{"agent-disconnect:claude-code", "agent-connect:pi", "agent-connect:", "agent-install:claude-code"} {
		f.Act(context.Background(), Input{Action: a})
	}
	if c.count("plan") != 0 || rec.last().Screen != "agents" {
		t.Fatalf("calls %v", c.calls)
	}
}

func TestAChangedFileIsPlannedAgainAndShown(t *testing.T) {
	c := connFake()
	second := desktopConnect
	second.Sum, second.Entry = "sum-2", "\"hyperdrop-server-management\": {\"command\": \"/bin/y\"}"
	c.plans["claude-desktop connect"] = []agents.Change{desktopConnect, second}
	c.applyErr = []error{&agents.CodedError{Code: "config-changed", Message: "the file changed"}}
	rec := &recorder{}
	f := toAgents(t, c, rec)
	f.Act(context.Background(), Input{Action: "agent-connect:claude-desktop"})
	f.Act(context.Background(), Input{Action: "confirm"})
	s := rec.last()
	if s.Screen != "agent-confirm" || s.Change == nil || s.Change.Entry != second.Entry || s.NoticeTone != ToneWarning ||
		s.Notice != "The file changed since this change was shown. Here is the change as it stands now." {
		t.Fatalf("%q %+v %q %q", s.Screen, s.Change, s.Notice, s.NoticeTone)
	}
	f.Act(context.Background(), Input{Action: "confirm"})
	if len(c.applied) != 2 || c.applied[0].Sum != "sum-1" || c.applied[1].Sum != "sum-2" {
		t.Fatalf("applied %+v", c.applied)
	}
	if s := rec.last(); s.Screen != "agents" || s.NoticeTone != ToneSuccess {
		t.Fatalf("%q %q", s.Screen, s.Notice)
	}
}

func TestARefusalIsAnErrorNotice(t *testing.T) {
	c := connFake()
	c.applyErr = []error{&agents.CodedError{Code: "command-failed", Message: "claude mcp add failed: boom"}}
	rec := &recorder{}
	f := toAgents(t, c, rec)
	f.Act(context.Background(), Input{Action: "agent-connect:claude-code"})
	f.Act(context.Background(), Input{Action: "confirm"})
	s := rec.last()
	if s.Screen != "agents" || s.Change != nil || s.NoticeTone != ToneError || s.Notice != "claude mcp add failed: boom" {
		t.Fatalf("%q %q %q", s.Screen, s.Notice, s.NoticeTone)
	}
	if len(c.applied) != 1 {
		t.Fatalf("applied %d", len(c.applied))
	}
}

func TestAPlanRefusalIsAnErrorNotice(t *testing.T) {
	c := connFake()
	c.planErr = &agents.CodedError{Code: "not-installed", Message: "Claude Code was not found on this computer"}
	rec := &recorder{}
	f := toAgents(t, c, rec)
	f.Act(context.Background(), Input{Action: "agent-connect:claude-code"})
	s := rec.last()
	if s.Screen != "agents" || s.NoticeTone != ToneError || s.Notice != "Claude Code was not found on this computer" {
		t.Fatalf("%q %q", s.Screen, s.Notice)
	}
}

func TestATranslocatedAppIsToldToMove(t *testing.T) {
	c := connFake()
	c.planErr = &agents.CodedError{Code: "translocated", Message: "the app is running from a temporary location"}
	rec := &recorder{}
	f := toAgents(t, c, rec)
	f.Act(context.Background(), Input{Action: "agent-connect:claude-code"})
	if s := rec.last(); s.Notice != "Move Server Management to Applications, then connect" || s.NoticeTone != ToneError {
		t.Fatalf("%q", s.Notice)
	}
	c.planErr = nil
	c.applyErr = []error{&agents.CodedError{Code: "translocated", Message: "x"}}
	f.Act(context.Background(), Input{Action: "agent-connect:claude-code"})
	f.Act(context.Background(), Input{Action: "confirm"})
	if s := rec.last(); s.Screen != "agents" || s.Notice != "Move Server Management to Applications, then connect" {
		t.Fatalf("%q %q", s.Screen, s.Notice)
	}
}

// A door opens its flow over the agents screen, as over the chooser.
func TestADoorOpensOverTheAgentsScreen(t *testing.T) {
	rec := &recorder{}
	f := toAgents(t, connFake(), rec)
	if !f.Open(context.Background(), Recover, nil) {
		t.Fatal("a door was refused on the agents screen")
	}
	if s := rec.last(); s.Screen != "recover-connect" {
		t.Fatalf("%q", s.Screen)
	}
}

func TestTheAgentScreensJSON(t *testing.T) {
	s := Screen{Agents: []AgentRow{{ID: "pi", Name: "Pi", How: "h", State: "manual", Status: "Manual", Tone: "none", Snippet: "x"}},
		Change: &ChangeView{Title: "t", Agent: "Pi", AsksToConfirm: true}, AgentsToggle: &Action{ID: "agents-show-all", Label: "Show all agents"}}
	data, _ := json.Marshal(s)
	for _, want := range []string{`"agents":[{"id":"pi","name":"Pi","how":"h","state":"manual","status":"Manual","tone":"none","snippet":"x"}]`,
		`"change":{"title":"t","agent":"Pi","op":"","how":"","display":"","asksToConfirm":true}`,
		`"agentsToggle":{"id":"agents-show-all","label":"Show all agents"}`} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("%s lacks %s", data, want)
		}
	}
}

// The flow reads busy while it lists the agents or applies a change, so
// the idle rule never ends the process under a running agent CLI.
func TestTheFlowIsBusyWhileListingOrApplying(t *testing.T) {
	c := connFake()
	rec := &recorder{}
	f := toAgents(t, c, rec)
	var busy []bool
	c.during = func() { busy = append(busy, f.Busy()) }
	f.Act(context.Background(), Input{Action: "agent-connect:claude-code"})
	f.Act(context.Background(), Input{Action: "confirm"})
	if want := []bool{true, true}; !reflect.DeepEqual(busy, want) {
		t.Fatalf("busy while apply, list: %v", busy)
	}
	if f.Busy() {
		t.Fatal("busy after the actions ended")
	}
}

var wantPrompts = []string{
	"Install HyperDrop on my VPS",
	"Help me set up HyperDrop on my Synology NAS",
	"Check my HyperDrop server",
	"I can't sign in to my HyperDrop server, rescue my account",
	"Turn off two-factor for an account on my HyperDrop server",
	"Remove HyperDrop from my server",
}

// toAskScreen opens the agents screen and clicks I've connected it.
func toAskScreen(t *testing.T, c *fakeConn, rec *recorder) *Flow {
	t.Helper()
	f := toAgents(t, c, rec)
	f.Act(context.Background(), Input{Action: "agents-next"})
	if s := rec.last(); s.Screen != "agent-ready" {
		t.Fatalf("screen %q", s.Screen)
	}
	return f
}

func TestTheAgentsScreenOffersIveConnectedIt(t *testing.T) {
	rec := &recorder{}
	toAgents(t, connFake(), rec)
	a, ok := action(rec.last(), "agents-next")
	if !ok || !a.Primary || a.Label != "I've connected it" {
		t.Fatalf("actions %+v", rec.last().Actions)
	}
}

func TestTheConfirmSheetDoesNotOfferIveConnectedIt(t *testing.T) {
	rec := &recorder{}
	f := toAgents(t, connFake(), rec)
	f.Act(context.Background(), Input{Action: "agent-connect:claude-desktop"})
	if s := rec.last(); s.Screen != "agent-confirm" || hasAction(s, "agents-next") {
		t.Fatalf("%q %+v", s.Screen, s.Actions)
	}
}

func TestIveConnectedItShowsTheExamplePrompts(t *testing.T) {
	rec := &recorder{}
	toAskScreen(t, connFake(), rec)
	s := rec.last()
	if s.Title != "Ask your agent" || s.Sub != "Open your agent and ask in your own words, for example:" {
		t.Fatalf("%q %q", s.Title, s.Sub)
	}
	if !reflect.DeepEqual(s.Prompts, wantPrompts) {
		t.Fatalf("prompts %q", s.Prompts)
	}
	if len(s.Fields) != 1 || s.Fields[0].Kind != KindSafe ||
		s.Fields[0].Value != "When a password is needed, a Server Management window opens for it. The agent never sees it." {
		t.Fatalf("fields %+v", s.Fields)
	}
	if s.Panel.Title != agentsPanel.Title || s.Panel.Steps != nil || len(s.Agents) != 0 || s.Change != nil {
		t.Fatalf("panel %+v agents %d", s.Panel, len(s.Agents))
	}
	if a, ok := action(s, "back"); !ok || a.Label != "Back to agents" || a.Primary {
		t.Fatalf("actions %+v", s.Actions)
	}
	if a, ok := action(s, "done"); !ok || a.Label != "Done" || !a.Primary || len(s.Actions) != 2 {
		t.Fatalf("actions %+v", s.Actions)
	}
}

func TestTheAskScreenDoesNotAliasThePrompts(t *testing.T) {
	rec := &recorder{}
	f := toAskScreen(t, connFake(), rec)
	rec.last().Prompts[0] = "changed"
	f.Act(context.Background(), Input{Action: "nothing"})
	f.show()
	if p := rec.last().Prompts; len(p) == 0 || p[0] != wantPrompts[0] {
		t.Fatalf("prompts %q", p)
	}
}

func TestBackToAgentsListsThemAgain(t *testing.T) {
	c := connFake()
	rec := &recorder{}
	f := toAskScreen(t, c, rec)
	before := c.count("list")
	f.Act(context.Background(), Input{Action: "back"})
	if s := rec.last(); s.Screen != "agents" || len(s.Agents) != 2 || c.count("list") != before+1 {
		t.Fatalf("%q agents %d lists %d->%d", s.Screen, len(s.Agents), before, c.count("list"))
	}
}

func TestDoneOnTheAskScreenGoesHome(t *testing.T) {
	rec := &recorder{}
	f := toAskScreen(t, connFake(), rec)
	f.Act(context.Background(), Input{Action: "done"})
	if s := rec.last(); s.Screen != "choose" {
		t.Fatalf("%q", s.Screen)
	}
}

func TestTheAskScreenIgnoresActionsItDoesNotOffer(t *testing.T) {
	c := connFake()
	rec := &recorder{}
	f := toAskScreen(t, c, rec)
	f.Act(context.Background(), Input{Action: "agent-connect:claude-code"})
	if s := rec.last(); s.Screen != "agent-ready" || c.count("plan") != 0 {
		t.Fatalf("%q %v", s.Screen, c.calls)
	}
}

func TestTheAskScreenOffersUpdateNow(t *testing.T) {
	rec := &recorder{}
	f := toAskScreen(t, connFake(), rec)
	f.SetUpdate(UpdateNotice{Version: "0.4.0", URL: "https://d/"}, func(context.Context, func(string)) error { return nil })
	if s := rec.last(); s.Screen != "agent-ready" || s.Update == nil || !s.Update.Install {
		t.Fatalf("%q %+v", s.Screen, s.Update)
	}
}

func TestTheAgentsListRefreshesItself(t *testing.T) {
	c := connFake()
	rec := &recorder{}
	f := New(Choose, &fake{}, rec.emit, nil)
	f.Connectors = c
	f.AgentsEvery = 5 * time.Millisecond
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "choose-agents"})
	c.mu.Lock()
	c.rows[0].State = "verified"
	c.mu.Unlock()
	waitFor(t, rec, func(s Screen) bool { return s.Screen == "agents" && agentRowOf(s, "claude-code").Status == "Verified" })
	if s := rec.last(); s.Busy != "" {
		t.Fatalf("a refresh showed the busy line: %q", s.Busy)
	}
}

func TestARefreshRedrawsOnlyAChange(t *testing.T) {
	c := connFake()
	rec := &recorder{}
	f := toAgents(t, c, rec)
	rec.mu.Lock()
	n := len(rec.screens)
	rec.mu.Unlock()
	f.refreshAgents(context.Background())
	rec.mu.Lock()
	after := len(rec.screens)
	rec.mu.Unlock()
	if c.count("list") != 2 || after != n {
		t.Fatalf("lists %d, screens %d -> %d", c.count("list"), n, after)
	}
}

func TestNoRefreshUnderTheSheetOrOnTheAskScreen(t *testing.T) {
	c := connFake()
	rec := &recorder{}
	f := toAgents(t, c, rec)
	f.Act(context.Background(), Input{Action: "agent-connect:claude-code"})
	f.refreshAgents(context.Background())
	f.Act(context.Background(), Input{Action: "cancel"})
	f.Act(context.Background(), Input{Action: "agents-next"})
	f.refreshAgents(context.Background())
	if c.count("list") != 1 {
		t.Fatalf("calls %v", c.calls)
	}
}

func TestTheRefreshStopsOnceTheAgentsFlowEnds(t *testing.T) {
	c := connFake()
	rec := &recorder{}
	f := New(Choose, &fake{}, rec.emit, nil)
	f.Connectors = c
	f.AgentsEvery = 2 * time.Millisecond
	f.Start(context.Background())
	f.Act(context.Background(), Input{Action: "choose-agents"})
	f.Act(context.Background(), Input{Action: "back"})
	time.Sleep(30 * time.Millisecond)
	n := c.count("list")
	time.Sleep(30 * time.Millisecond)
	if c.count("list") != n {
		t.Fatalf("listed after the flow ended: %d -> %d", n, c.count("list"))
	}
}
