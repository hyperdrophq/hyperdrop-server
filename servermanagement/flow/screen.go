// Package flow is the wizard: a state machine that emits screens and
// consumes actions, with every side effect behind the Actions interface.
package flow

import "context"

// FieldKind is the closed set of things the page knows how to draw.
type FieldKind string

const (
	KindText   FieldKind = "text"
	KindSecret FieldKind = "secret"
	KindPath   FieldKind = "path"
	KindChoice FieldKind = "choice"
	KindNote   FieldKind = "note"
	// KindToggle is a checkbox; its value is "on" or "".
	KindToggle FieldKind = "toggle"
	// KindCode is a read-only monospace block, one line per "\n", with its
	// own Copy button.
	KindCode FieldKind = "code"
	// KindSafe is a note drawn as the padlock callout that says where a
	// secret goes and who never sees it.
	KindSafe FieldKind = "safe"
	// KindLink is a link that opens outside the window: Label is its text
	// and Value its URL.
	KindLink FieldKind = "link"
)

type Option struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// When shows a field only while another field holds a value.
type When struct {
	Field  string `json:"field"`
	Equals string `json:"equals"`
}

type Field struct {
	ID          string    `json:"id"`
	Kind        FieldKind `json:"kind"`
	Label       string    `json:"label"`
	Value       string    `json:"value"`
	Error       string    `json:"error,omitempty"`
	Help        string    `json:"help,omitempty"`
	Options     []Option  `json:"options,omitempty"`
	When        *When     `json:"when,omitempty"`
	Suggestions []string  `json:"suggestions,omitempty"`
}

// Action is one button. Enter marks the one action the Return key fires on
// its screen; on a screen with none, Return does nothing.
type Action struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Primary bool   `json:"primary,omitempty"`
	Enter   bool   `json:"enter,omitempty"`
}

// RailItem is one step drawn on the panel: done, current, upcoming or
// failed. A done item the person may go back to carries the action the page
// posts when it is clicked.
type RailItem struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	State  string `json:"state"`
	Action string `json:"action,omitempty"`
}

// Panel is the gradient left side of every screen: a title, paragraphs, a
// numbered list, who asked for a job, the steps, an agent chip, a footer
// line and the panel's own buttons. It never holds a secret.
type Panel struct {
	Title   string     `json:"title"`
	Text    []string   `json:"text,omitempty"`
	Items   []string   `json:"items,omitempty"`
	Who     string     `json:"who,omitempty"`
	Steps   []RailItem `json:"steps,omitempty"`
	Chip    *PanelChip `json:"chip,omitempty"`
	Footer  string     `json:"footer,omitempty"`
	Actions []Action   `json:"actions,omitempty"`
}

// PanelChip is a short line on the panel with one link-styled action.
type PanelChip struct {
	Text        string `json:"text"`
	Action      string `json:"action,omitempty"`
	ActionLabel string `json:"actionLabel,omitempty"`
}

// ProgressRow is one line of the install checklist.
type ProgressRow struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	State  string `json:"state"` // pending | running | done | failed
	Detail string `json:"detail,omitempty"`
}

// Record is one DNS record the operator creates by hand.
type Record struct {
	Type  string `json:"type"`
	Host  string `json:"host"`
	Value string `json:"value"`
	TTL   int    `json:"ttl"`
}

// RevealItem is one value the done screen shows once, with Copy unless it
// is Plain. A multiline value holds one entry per line.
type RevealItem struct {
	Key       string `json:"key"`
	Label     string `json:"label"`
	Value     string `json:"value"`
	Multiline bool   `json:"multiline,omitempty"`
	Plain     bool   `json:"plain,omitempty"`
}

// The tones a notice is drawn in.
const (
	ToneInfo    = "info"
	ToneSuccess = "success"
	ToneWarning = "warning"
	ToneError   = "error"
)

// UpdateNotice names a release of Server Management newer than the one running,
// drawn as a banner above every screen's title with a link to URL. Install
// is set when the banner also offers Update now (action "update-now"):
// only while the flow holds an Installer for the release, the screen is
// outside a run (Flow.updateAllowed) and the busy lock is free
// (Flow.UpdateFree).
type UpdateNotice struct {
	Version string   `json:"version"`
	Notes   []string `json:"notes"`
	URL     string   `json:"url"`
	Install bool     `json:"install,omitempty"`
	// Command is the package manager's command that installs the release on
	// a copy installed from a package (servermanagement.UpgradeCommand), "" on
	// any other copy; URL then names the repository page.
	Command string `json:"command,omitempty"`
}

// Installer installs the release an UpdateNotice names over the running
// Server Management and starts the new version; progress receives one line per
// step. It answers once the new version is started, after which the
// running one ends, or with a refusal (a CodedError's sentence is shown).
// A refusal coded CodeRelaunchFailed means the release is installed on
// disk but did not start, so Update now is not offered again.
type Installer func(ctx context.Context, progress func(string)) error

// CodeRelaunchFailed is the refusal of an Installer whose release is
// installed but whose new version did not start.
const CodeRelaunchFailed = "relaunch-failed"

// Screen is everything the page draws. It is the whole UI contract. Busy is
// the sentence shown under the actions while the flow runs one; the page
// keeps the buttons disabled while it is set.
type Screen struct {
	Screen string `json:"screen"`
	Flow   string `json:"flow"`
	Title  string `json:"title"`
	// Sub is the line under the title; empty on most screens.
	Sub string `json:"sub,omitempty"`
	// Foot is a muted line under the actions; empty on most screens.
	Foot       string        `json:"foot,omitempty"`
	Panel      Panel         `json:"panel"`
	Fields     []Field       `json:"fields"`
	Actions    []Action      `json:"actions"`
	Progress   []ProgressRow `json:"progress,omitempty"`
	Records    []Record      `json:"records,omitempty"`
	Log        []string      `json:"log,omitempty"`
	Notice     string        `json:"notice,omitempty"`
	NoticeTone string        `json:"noticeTone,omitempty"`
	Busy       string        `json:"busy,omitempty"`
	Reveal     []RevealItem  `json:"reveal,omitempty"`
	// JoinCode is the done screen's code the app joins the new server
	// with, and JoinLink the hyperdrop:// link that carries it.
	JoinCode string `json:"joinCode,omitempty"`
	JoinLink string `json:"joinLink,omitempty"`
	Finished bool   `json:"finished,omitempty"`
	// Update names a newer release of Server Management, shown as a banner on
	// every screen once the flow learns of one; nil until then.
	Update *UpdateNotice `json:"update,omitempty"`
	// Agents are the agents screen's rows, one per agent listed, drawn
	// under the confirmation sheet too.
	Agents []AgentRow `json:"agents,omitempty"`
	// AgentsToggle is the link under the rows that lists the agents not
	// found on this computer, or hides them again; nil while none is.
	AgentsToggle *Action `json:"agentsToggle,omitempty"`
	// Prompts are the example requests the agent-ready screen lists, each
	// drawn with its own Copy button.
	Prompts []string `json:"prompts,omitempty"`
	// Change is the planned change the agent-confirm screen shows as a
	// sheet over the rows, with the screen's actions as its buttons.
	Change *ChangeView `json:"change,omitempty"`
	// Welcome is the chooser's two cards and its add link; nil on every
	// other screen.
	Welcome *Welcome `json:"welcome,omitempty"`
	// Servers are the list's rows, one per listed server: never nil on the
	// list, whose header carries the screen's actions, and nil on every
	// other screen.
	Servers []ServerRow `json:"servers"`
}

// ServerRow is one server on the list: its name, a line saying how it is
// reached and when it was installed or added, its status pills and the
// actions it offers ("row-check:<id>", "row-rescue:<id>", "row-remove:<id>",
// "row-forget:<id>", "open-app"). While the row asks before forgetting,
// Ask is the question and Actions its two answers ("forget-no",
// "forget-yes:<id>").
type ServerRow struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Meta    string   `json:"meta"`
	Pills   []Pill   `json:"pills"`
	Actions []Action `json:"actions"`
	Ask     string   `json:"ask,omitempty"`
}

// Pill is one status on a row: Tone is "ok", "warn", "bad" or "none".
type Pill struct {
	Tone string `json:"tone"`
	Text string `json:"text"`
}

// Welcome is what the chooser offers: the agent card, the card of flows to
// run by hand, and the link that adds a server installed elsewhere. The
// agent card's button is AgentAction; with no way to connect an agent from
// this app it is nil, and AgentHelp says where the command that connects
// one by hand is.
type Welcome struct {
	AgentTitle  string          `json:"agentTitle"`
	AgentText   string          `json:"agentText"`
	AgentSafe   string          `json:"agentSafe"`
	AgentAction *Action         `json:"agentAction,omitempty"`
	AgentHelp   string          `json:"agentHelp,omitempty"`
	ManualTitle string          `json:"manualTitle"`
	Manual      []WelcomeChoice `json:"manual"`
	AddText     string          `json:"addText"`
	AddAction   Action          `json:"addAction"`
}

// WelcomeChoice is one row of the welcome's manual card: the action it
// posts, its label and the line under it.
type WelcomeChoice struct {
	Action string `json:"action"`
	Label  string `json:"label"`
	Sub    string `json:"sub"`
}

// AgentRow is one agent on the agents screen. How is the way it is
// connected; Status is the text of its pill, drawn in Tone ("ok", "warn",
// "bad" or "none"), and Used the muted line beside it naming its last use.
// Detail and Restart are drawn under the row when set. Action is the one
// button the row offers ("agent-connect:<id>", "agent-disconnect:<id>" or
// "agent-repair:<id>"), empty for an agent connected by hand or not found
// on this computer. Snippet is the steps to connect by hand, with Copy.
type AgentRow struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	How         string `json:"how,omitempty"`
	State       string `json:"state"` // the engine's state, or "not-detected"
	Status      string `json:"status"`
	Tone        string `json:"tone"`
	Used        string `json:"used,omitempty"`
	Detail      string `json:"detail,omitempty"`
	Restart     string `json:"restart,omitempty"`
	Action      string `json:"action,omitempty"`
	ActionLabel string `json:"actionLabel,omitempty"`
	Snippet     string `json:"snippet,omitempty"`
}

// ChangeView is a planned connect or disconnect as the confirmation sheet
// draws it under Title. How is "cli" (Display is the command run), "link"
// (the link opened) or "config" (the file edited); File is the file
// changed, Name the entry's name in it, Entry the entry written, Backup
// whether a backup of File is saved first.
type ChangeView struct {
	Title         string `json:"title"`
	Agent         string `json:"agent"`
	Op            string `json:"op"`
	How           string `json:"how"`
	Display       string `json:"display"`
	File          string `json:"file,omitempty"`
	Name          string `json:"name,omitempty"`
	Entry         string `json:"entry,omitempty"`
	Backup        bool   `json:"backup,omitempty"`
	Restart       string `json:"restart,omitempty"`
	AsksToConfirm bool   `json:"asksToConfirm,omitempty"`
}

// Input is one action the page sent back with the form's values.
type Input struct {
	Action string            `json:"action"`
	Values map[string]string `json:"values"`
}
