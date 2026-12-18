package flow

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"time"

	"hyperdrop/core/agents"
)

// The agents screen connects an AI agent to Server Management's own MCP server.
// Every connect, disconnect and repair plans first and shows the change on
// agent-confirm; only Confirm applies it, handing Apply the planned change
// unchanged.

// MCPName is the name Server Management's MCP server is entered under in every
// agent's settings.
const MCPName = "hyperdrop-server-management"

const (
	agentsListing = "Checking your agents…"
	// translocatedText replaces the engine's message for "translocated".
	translocatedText = "Move Server Management to Applications, then connect"
	// changedText is the notice over a change planned again because its
	// file changed after it was shown.
	changedText = "The file changed since this change was shown. Here is the change as it stands now."
)

// rowActions are the row buttons: the action's prefix, the operation it
// plans and the verb its button, sheet and busy line use.
var rowActions = []struct{ prefix, op, verb, busy string }{
	{"agent-connect:", "connect", "Connect", "Connecting "},
	{"agent-disconnect:", "disconnect", "Disconnect", "Disconnecting "},
	{"agent-repair:", "connect", "Repair", "Repairing "},
}

// openAgents starts the agents flow from the chooser and lists the agents.
func (f *Flow) openAgents(ctx context.Context) {
	if f.Connectors == nil {
		return
	}
	f.mu.Lock()
	f.begin(Agents, nil)
	f.mu.Unlock()
	f.listAgents(ctx)
	f.show()
	f.watchAgents(ctx)
}

// watchAgents refreshes the agents list every AgentsEvery until the agents
// flow ends or ctx does, so a row follows an agent installed, restarted or
// connected outside this window.
func (f *Flow) watchAgents(ctx context.Context) {
	f.mu.Lock()
	f.agentsWatch++
	gen, every := f.agentsWatch, f.AgentsEvery
	f.mu.Unlock()
	if every <= 0 {
		return
	}
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			f.mu.Lock()
			over := gen != f.agentsWatch || f.kind != Agents
			f.mu.Unlock()
			if over {
				return
			}
			f.refreshAgents(ctx)
		}
	}()
}

// refreshAgents re-reads the agents while their list is up and nothing
// runs, without the busy line, and redraws only when a row changed. A
// listing kept or an action begun while it read is left to stand.
func (f *Flow) refreshAgents(ctx context.Context) {
	f.mu.Lock()
	if f.step != "agents" || f.acting || f.busyText != "" {
		f.mu.Unlock()
		return
	}
	listed := f.agentsListed
	f.mu.Unlock()
	rows := f.Connectors.List(ctx)
	f.mu.Lock()
	if f.step != "agents" || f.acting || f.busyText != "" || f.agentsListed != listed || reflect.DeepEqual(rows, f.agentRows) {
		f.mu.Unlock()
		return
	}
	f.agentRows = rows
	f.agentsListed++
	f.mu.Unlock()
	f.show()
}

// listAgents lists the agents under the busy line and keeps the rows; the
// caller shows the screen that results.
func (f *Flow) listAgents(ctx context.Context) {
	f.busy(agentsListing)
	rows := f.Connectors.List(ctx)
	command, snippet := f.Connectors.Generic()
	f.mu.Lock()
	f.busyText = ""
	f.agentRows, f.genericCmd, f.genericSnippet = rows, command, snippet
	f.agentsListed++
	f.mu.Unlock()
}

func (f *Flow) agentsAct(ctx context.Context, in Input) {
	switch in.Action {
	case "back":
		f.goHome(ctx, "", "")
		return
	case "agents-next":
		f.mu.Lock()
		f.step = "agent-ready"
		f.say("", "")
		f.mu.Unlock()
		f.show()
		return
	case "agents-show-all", "agents-show-found":
		f.mu.Lock()
		f.agentsAll = in.Action == "agents-show-all"
		f.mu.Unlock()
		f.show()
		return
	}
	f.mu.Lock()
	var id, op, verb string
	for _, row := range f.agentRows {
		if r := agentRow(row, f.now()); r.Action != "" && r.Action == in.Action {
			for _, ra := range rowActions {
				if strings.HasPrefix(in.Action, ra.prefix) {
					id, op, verb = row.ID, ra.op, ra.verb
				}
			}
		}
	}
	f.mu.Unlock()
	if id == "" {
		return
	}
	c, err := f.Connectors.Plan(id, op)
	f.mu.Lock()
	if err != nil {
		f.say(agentErrorText(err), ToneError)
	} else {
		f.change, f.changeVerb, f.step = &c, verb, "agent-confirm"
		f.say("", "")
	}
	f.mu.Unlock()
	f.show()
}

func (f *Flow) agentConfirmAct(ctx context.Context, in Input) {
	f.mu.Lock()
	if f.change == nil {
		f.mu.Unlock()
		return
	}
	c, verb := *f.change, f.changeVerb
	name := f.agentName(c.Agent)
	switch in.Action {
	case "cancel":
		f.change, f.step = nil, "agents"
		f.say("", "")
		f.mu.Unlock()
		f.show()
		return
	case "confirm":
	default:
		f.mu.Unlock()
		return
	}
	f.mu.Unlock()
	busy := "Connecting "
	for _, ra := range rowActions {
		if ra.verb == verb {
			busy = ra.busy
		}
	}
	f.busy(busy + name + "…")
	err := f.Connectors.Apply(ctx, c)
	var ce *agents.CodedError
	if errors.As(err, &ce) && ce.Code == "config-changed" {
		again, perr := f.Connectors.Plan(c.Agent, c.Op)
		if perr == nil {
			f.mu.Lock()
			f.busyText = ""
			f.change = &again
			f.say(changedText, ToneWarning)
			f.mu.Unlock()
			f.show()
			return
		}
		err = perr
	}
	f.mu.Lock()
	f.busyText = ""
	f.change, f.step = nil, "agents"
	f.mu.Unlock()
	f.listAgents(ctx)
	f.mu.Lock()
	if err != nil {
		f.say(agentErrorText(err), ToneError)
	} else {
		f.say(doneText(name, c), ToneSuccess)
	}
	f.mu.Unlock()
	f.show()
}

// doneText is the notice after c was applied: what happened, then the step
// that loads it.
func doneText(name string, c agents.Change) string {
	text := name + " is connected."
	switch {
	case c.Op == "disconnect":
		text = name + " is disconnected."
	case c.How == agents.HowLink:
		text = name + " opened its install link: confirm there to finish connecting."
	}
	if c.Restart != "" {
		text += " " + strings.TrimSuffix(c.Restart, ".") + "."
	}
	return text
}

// agentErrorText is the notice for an engine refusal.
func agentErrorText(err error) string {
	var ce *agents.CodedError
	if errors.As(err, &ce) && ce.Code == "translocated" {
		return translocatedText
	}
	return err.Error()
}

// agentName is the listed name of agent id, or id itself. Called with the
// lock held.
func (f *Flow) agentName(id string) string {
	for _, r := range f.agentRows {
		if r.ID == id {
			return r.Name
		}
	}
	return id
}

// agentHows say how each known agent is connected; an agent not named
// here says it by the way it connects (howByWay).
var agentHows = map[string]string{
	"claude-code":    "via claude mcp add",
	"claude-desktop": "edits its config (backed up)",
	"cursor":         "Cursor's install link",
	"vscode":         "code --add-mcp",
	"codex":          "edits its config (backed up)",
	"gemini":         "via gemini mcp add",
	"pi":             "needs the pi-mcp-adapter extension",
}

var howByWay = map[agents.How]string{
	agents.HowCLI:    "via its command line",
	agents.HowConfig: "edits its config (backed up)",
	agents.HowLink:   "its install link",
	agents.HowManual: "set up by hand",
}

// agentHidden is true for an agent neither found on this computer nor
// connected: it is listed only after Show all agents.
func agentHidden(st agents.Status) bool { return !st.Installed && st.State == "not-connected" }

// agentRow is what a row draws for st: how it connects, its pill by state,
// the detail and restart step, and the one button it offers. An entry
// waiting for the agent to load it (a restart step) reads Not loaded yet
// whether or not its self-check passed, and Quit and reopen for Claude
// Desktop, which loads it only on a full quit; the step itself is the
// row's Restart line. An agent connected by hand offers no button, since
// the engine plans nothing for it.
func agentRow(st agents.Status, now time.Time) AgentRow {
	how, ok := agentHows[st.ID]
	if !ok {
		how = howByWay[st.How]
	}
	r := AgentRow{ID: st.ID, Name: st.Name, How: how, State: st.State, Tone: "none", Detail: st.Detail, Snippet: st.Snippet}
	act := func(prefix, label string) {
		if st.How != agents.HowManual {
			r.Action, r.ActionLabel = prefix+st.ID, label
		}
	}
	switch st.State {
	case "not-connected":
		if !st.Installed {
			r.State, r.Status = "not-detected", "Not detected"
			break
		}
		r.Status = "Not connected"
		act("agent-connect:", "Connect")
	case "written", "verified":
		switch {
		case st.Restart != "":
			r.Status, r.Tone, r.Restart = "Not loaded yet", "warn", st.Restart
			if st.ID == "claude-desktop" {
				r.Status = "Quit and reopen"
			}
		case st.State == "verified":
			r.Status, r.Tone = "Verified", "ok"
			if st.UsedAt != nil {
				r.Used = "used " + usedText(*st.UsedAt, now)
			}
		default:
			r.Status = "Connected"
		}
		act("agent-disconnect:", "Disconnect")
	case "needs-repair":
		r.Status, r.Tone = "Needs repair", "bad"
		act("agent-repair:", "Repair")
	case "manual":
		r.Status = "Manual"
	default:
		r.Status = st.State
	}
	return r
}

// usedText is a use's local time: "14:03" on now's day, "Sep 26 09:05"
// before it.
func usedText(t, now time.Time) string {
	t, now = t.Local(), now.Local()
	if y, m, d := t.Date(); now.Year() == y && now.Month() == m && now.Day() == d {
		return t.Format("15:04")
	}
	return t.Format("Jan 2 15:04")
}

// renderAgents draws the agents list, with the confirmation sheet over it
// while a change waits for Confirm. Neither is a wizard step, so the panel
// carries no steps.
func (f *Flow) renderAgents(s *Screen) {
	s.Title = "Agents on this computer"
	s.Sub = "Each is connected the way it prefers. You see every change before it happens."
	now := f.now()
	hidden := 0
	for _, st := range f.agentRows {
		if agentHidden(st) {
			hidden++
			if !f.agentsAll {
				continue
			}
		}
		s.Agents = append(s.Agents, agentRow(st, now))
	}
	switch {
	case hidden > 0 && f.agentsAll:
		s.AgentsToggle = &Action{ID: "agents-show-found", Label: "Hide agents not found"}
	case hidden > 0:
		s.AgentsToggle = &Action{ID: "agents-show-all", Label: "Show all agents"}
	}
	if f.genericCmd != "" {
		s.Fields = append(s.Fields, Field{ID: "generic", Kind: KindCode,
			Label: "Another agent (Windsurf, Zed, LM Studio, Goose)? Add this MCP server:", Value: f.genericCmd})
	}
	if f.genericSnippet != "" {
		s.Fields = append(s.Fields, Field{ID: "generic-snippet", Kind: KindCode, Label: "Or add this to its MCP settings",
			Value: f.genericSnippet})
	}
	if f.step == "agent-confirm" && f.change != nil {
		c := f.change
		name := f.agentName(c.Agent)
		s.Change = &ChangeView{Title: f.changeVerb + " " + name + "?", Agent: name, Op: c.Op, How: string(c.How), Display: c.Display,
			File: c.File, Name: MCPName, Entry: c.Entry, Backup: c.Backup, Restart: c.Restart, AsksToConfirm: c.AsksToConfirm}
		s.Actions = []Action{{ID: "cancel", Label: "Cancel"}, {ID: "confirm", Label: f.changeVerb, Primary: true}}
		return
	}
	s.Actions = []Action{{ID: "back", Label: "Back"}, {ID: "agents-next", Label: "I've connected it", Primary: true}}
}

// agentPrompts are the example requests the agent-ready screen offers to
// copy: one per thing the MCP tools do, each worded so it works pasted as it
// is, the agent asking for the address or account it needs.
var agentPrompts = []string{
	"Install HyperDrop on my VPS",
	"Help me set up HyperDrop on my Synology NAS",
	"Check my HyperDrop server",
	"I can't sign in to my HyperDrop server, rescue my account",
	"Turn off two-factor for an account on my HyperDrop server",
	"Remove HyperDrop from my server",
}

// agentReadyAct answers the agent-ready screen: back re-lists the agents,
// so each row shows whether its agent has loaded since; done goes home.
func (f *Flow) agentReadyAct(ctx context.Context, in Input) {
	switch in.Action {
	case "back":
		f.mu.Lock()
		f.step = "agents"
		f.say("", "")
		f.mu.Unlock()
		f.listAgents(ctx)
		f.show()
	case "done":
		f.goHome(ctx, "", "")
	}
}

// renderAgentReady draws what to ask a connected agent: the example
// requests, and where a password is typed.
func (f *Flow) renderAgentReady(s *Screen) {
	s.Title = "Ask your agent"
	s.Sub = "Open your agent and ask in your own words, for example:"
	s.Prompts = append([]string(nil), agentPrompts...)
	s.Fields = []Field{{ID: "safe", Kind: KindSafe,
		Value: "When a password is needed, a Server Management window opens for it. The agent never sees it."}}
	s.Actions = []Action{{ID: "back", Label: "Back to agents"}, {ID: "done", Label: "Done", Primary: true}}
}
