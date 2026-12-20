package page

import (
	"encoding/json"
	"io/fs"
	"os/exec"
	"strings"
	"testing"

	"hyperdrop/servermanagement/flow"
)

// The page is three files the server can find, references only its own
// static files, loads nothing from the network and renders every field
// kind the flow can emit.
func TestTheEmbeddedPage(t *testing.T) {
	for _, name := range []string{"index.html", "static/app.js", "static/style.css"} {
		if _, err := fs.Stat(Assets, name); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	html, _ := fs.ReadFile(Assets, "index.html")
	for _, want := range []string{`src="/static/app.js"`, `href="/static/style.css"`} {
		if !strings.Contains(string(html), want) {
			t.Fatalf("index lacks %q", want)
		}
	}
	for _, bad := range []string{"http://", "https://"} {
		if strings.Contains(string(html), bad) {
			t.Fatalf("index references the network: %q", bad)
		}
	}
	js, _ := fs.ReadFile(Assets, "static/app.js")
	for _, kind := range []string{`"text"`, `"secret"`, `"path"`, `"choice"`, `"note"`, `"toggle"`, `"code"`, `"safe"`, `"link"`} {
		if !strings.Contains(string(js), kind) {
			t.Fatalf("app.js does not render field kind %s", kind)
		}
	}
	for _, want := range []string{"location.hash", "/session", "EventSource", "/act", "reveal", "progress", "records", "s.joinLink", `a.id === "open-app"`} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js lacks %q", want)
		}
	}
	// The Ask your agent screen's example requests are drawn, each with Copy.
	if !strings.Contains(string(js), "s.prompts") || !strings.Contains(string(html), `id="prompts"`) {
		t.Fatal("the page does not draw the agent-ready screen's prompts")
	}
	// Each prompt's Copy is named after its prompt, so a screen reader tells them apart.
	if !strings.Contains(string(js), `"aria-label": "Copy " + prompt`) {
		t.Fatal("the prompts' Copy buttons all share one accessible name")
	}
	// Screens are drawn with textContent only, and a reconnected event
	// stream clears the disconnected banner.
	if strings.Contains(string(js), "innerHTML") {
		t.Fatal("app.js writes markup")
	}
	if !strings.Contains(string(js), "es.onopen") {
		t.Fatal("app.js never clears the disconnected banner")
	}
	if !strings.Contains(string(js), `getElementById("finished")`) || !strings.Contains(string(html), `id="finished"`) {
		t.Fatal("a finished run must say so instead of reporting the closed stream as unreachable")
	}
	// A finished job screen (its name starts with "job-") stays open on its
	// own final notice with a Close button, rather than closing itself the
	// way the wizard's own finish does.
	if !strings.Contains(string(js), `"job-"`) {
		t.Fatal("app.js does not tell a job screen from the wizard's own by its screen name")
	}
	if !strings.Contains(string(js), `getElementById("job-close")`) || !strings.Contains(string(html), `id="job-close"`) {
		t.Fatal("app.js does not offer a Close button on a finished job screen")
	}
	// A job page that loses its server says the job ended or Server Management
	// quit; the wizard keeps its own sentence.
	if !strings.Contains(string(html), `data-job-text="This job has ended or Server Management quit."`) ||
		!strings.Contains(string(html), "The wizard is not reachable.") {
		t.Fatal("index lacks the job page's or the wizard's not-reachable sentence")
	}
	if !strings.Contains(string(js), "isJobScreen(screen.screen)") || !strings.Contains(string(js), "dataset.jobText") {
		t.Fatal("app.js does not show a job page's own not-reachable sentence")
	}
	// A newer release is drawn as a banner above the title, built without
	// innerHTML, and links out to the download page.
	if !strings.Contains(string(js), "s.update") || !strings.Contains(string(html), `id="update"`) {
		t.Fatal("app.js does not draw the update notice")
	}
	if !strings.Contains(string(js), `target: "_blank", rel: "noopener",`) || !strings.Contains(string(js), `"Download it"`) {
		t.Fatal("the update notice does not link to the download page")
	}
	// A packaged copy's notice shows the package manager's command and links
	// to the repository instead.
	if !strings.Contains(string(js), "s.update.command") || !strings.Contains(string(js), `"Add the package repository"`) {
		t.Fatal("the update notice of a packaged copy names no command or repository")
	}
	// Update now is a button only on a notice that offers it, posting
	// update-now, and disabled with every other button while busy.
	if !strings.Contains(string(js), "s.update.install") || !strings.Contains(string(js), `act("update-now")`) ||
		!strings.Contains(string(js), "#update button") {
		t.Fatal("app.js does not offer Update now on an installable notice")
	}
	// Return fires the action the screen marks, the busy line and the
	// notice tone are drawn, and the rail's back steps post their action.
	for _, want := range []string{"a.enter", "s.busy", "noticeTone", "r.action", "item.multiline", "log-copy"} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js lacks %q", want)
		}
	}
	// The notice, the busy line and every field error are announced.
	for _, want := range []string{`id="notice"`, `id="busy"`} {
		i := strings.Index(string(html), want)
		if i < 0 || !strings.Contains(string(html)[i:i+80], `aria-live="polite"`) {
			t.Fatalf("index: %s is not a live region", want)
		}
	}
	if !strings.Contains(string(js), `"aria-live": "polite"`) {
		t.Fatal("field errors are not live regions")
	}
	if !strings.Contains(string(html), "<title>HyperDrop Server Management</title>") {
		t.Fatal("the page title is not the window's")
	}
	// A refused async clipboard falls back to the selection copy, and a step
	// that opens takes the flow's values even when empty.
	for _, want := range []string{".catch(() => copyBySelection(text))", `f.value !== "" || opened`} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js lacks %q", want)
		}
	}
	css, _ := fs.ReadFile(Assets, "static/style.css")
	// The QR PNG is drawn at its own 220 px, never resampled by padding.
	for _, line := range strings.Split(string(css), "\n") {
		if strings.HasPrefix(line, ".image ") && strings.Contains(line, "padding") {
			t.Fatalf("the image rule pads the QR code: %s", line)
		}
	}
	for _, want := range []string{"prefers-color-scheme: dark", ":focus-visible", `content: "\2713"`, "--accent-soft: rgba(0, 113, 227, 0.1)", ".notice-error"} {
		if !strings.Contains(string(css), want) {
			t.Fatalf("style.css lacks %q", want)
		}
	}
}

// The agents screen draws every row field and every field of the planned
// change the flow sends: each row's pill in its tone and its one button
// posting its own action, a manual row's How to revealing the steps with
// Copy, the Show all toggle, and the change as a sheet over a veil that
// says exactly what changes and when the agent asks too, with the sheet's
// own buttons.
func TestThePageDrawsTheAgentScreens(t *testing.T) {
	js, _ := fs.ReadFile(Assets, "static/app.js")
	html, _ := fs.ReadFile(Assets, "index.html")
	for _, id := range []string{`id="agents"`, `id="change"`, `id="sub"`} {
		if !strings.Contains(string(html), id) {
			t.Fatalf("index lacks %s", id)
		}
	}
	// The sheet sits outside the app, which it makes inert while it is up.
	if i, j := strings.Index(string(html), `id="change"`), strings.Index(string(html), "</main>"); i < j {
		t.Fatal("the sheet is inside main, so making the app inert would make the sheet inert too")
	}
	row, _ := json.Marshal(flow.AgentRow{ID: "a", Name: "a", How: "a", State: "a", Status: "a", Tone: "a", Used: "a", Detail: "a", Restart: "a",
		Action: "a", ActionLabel: "a", Snippet: "a"})
	change, _ := json.Marshal(flow.ChangeView{Title: "a", Agent: "a", Op: "a", How: "a", Display: "a", File: "a", Name: "a", Entry: "a",
		Backup: true, Restart: "a", AsksToConfirm: true})
	for prefix, data := range map[string][]byte{"row.": row, "change.": change} {
		var keys map[string]any
		json.Unmarshal(data, &keys)
		for k := range keys {
			if k == "id" {
				continue // the row's id only names its action
			}
			if !strings.Contains(string(js), prefix+k) {
				t.Errorf("app.js does not draw %s%s", prefix, k)
			}
		}
	}
	for _, want := range []string{"s.agents", "s.change", "s.sub", "act(row.action)", `copyButton("Copy", row.snippet)`, `"pill pill-" + row.tone`,
		"s.agentsToggle", `"How to"`, "This is exactly what will change on this computer.", `" will ask you to confirm."`,
		"Nothing else in the file changes.", "A backup is saved beside it first.", "sheet-actions", ".inert", `"Escape"`} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js lacks %q", want)
		}
	}
	css, _ := fs.ReadFile(Assets, "static/style.css")
	for _, want := range []string{".agent-row", ".agent-how", ".change", ".veil", ".sheet", "rgba(20, 20, 30, 0.28)", "0 20px 50px -10px rgba(0, 0, 0, 0.35)", ".chg"} {
		if !strings.Contains(string(css), want) {
			t.Fatalf("style.css lacks %q", want)
		}
	}
}

// Every screen draws the gradient panel: the aside with the inline
// server-stack icon, every Panel and PanelChip field the flow sends, and a
// stylesheet that stacks the panel above the content in a narrow window.
func TestThePageDrawsThePanel(t *testing.T) {
	js, _ := fs.ReadFile(Assets, "static/app.js")
	html, _ := fs.ReadFile(Assets, "index.html")
	css, _ := fs.ReadFile(Assets, "static/style.css")
	for _, want := range []string{`id="panel"`, "<svg", `class="panel-badge"`} {
		if !strings.Contains(string(html), want) {
			t.Fatalf("index lacks %s", want)
		}
	}
	if strings.Contains(string(html), `id="rail"`) {
		t.Fatal("index still has the rail")
	}
	panel, _ := json.Marshal(flow.Panel{Title: "a", Text: []string{"a"}, Items: []string{"a"}, Who: "a",
		Steps: []flow.RailItem{{}}, Chip: &flow.PanelChip{}, Footer: "a", Actions: []flow.Action{{}}})
	chip, _ := json.Marshal(flow.PanelChip{Text: "a", Action: "a", ActionLabel: "a"})
	for prefix, data := range map[string][]byte{"panel.": panel, "chip.": chip} {
		var keys map[string]any
		json.Unmarshal(data, &keys)
		if len(keys) == 0 {
			t.Fatalf("no %s keys", prefix)
		}
		for k := range keys {
			if !strings.Contains(string(js), prefix+k) {
				t.Errorf("app.js does not draw %s%s", prefix, k)
			}
		}
	}
	for _, want := range []string{"renderPanel(s)", "s.panel"} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js lacks %q", want)
		}
	}
	for _, want := range []string{".panel", "--accent: #0071E3", "--panel: #f2f2f5", "@media (max-width: 640px)"} {
		if !strings.Contains(string(css), want) {
			t.Fatalf("style.css lacks %q", want)
		}
	}
	// Under 640 px the panel stacks above the content: one column.
	i := strings.Index(string(css), "@media (max-width: 640px)")
	if i < 0 || !strings.Contains(string(css)[i:], "grid-template-columns: 1fr") {
		t.Fatal("the narrow layout does not stack the panel")
	}
}

// The welcome draws its two cards and the add link: every Welcome and
// WelcomeChoice field the flow sends, each posting its own action, and a
// stylesheet that lays the cards side by side where there is room.
func TestThePageDrawsTheWelcome(t *testing.T) {
	js, _ := fs.ReadFile(Assets, "static/app.js")
	html, _ := fs.ReadFile(Assets, "index.html")
	css, _ := fs.ReadFile(Assets, "static/style.css")
	if !strings.Contains(string(html), `id="welcome"`) {
		t.Fatal("index lacks the welcome")
	}
	welcome, _ := json.Marshal(flow.Welcome{AgentTitle: "a", AgentText: "a", AgentSafe: "a", AgentAction: &flow.Action{}, AgentHelp: "a",
		ManualTitle: "a", Manual: []flow.WelcomeChoice{{}}, AddText: "a", AddAction: flow.Action{}})
	choice, _ := json.Marshal(flow.WelcomeChoice{Action: "a", Label: "a", Sub: "a"})
	for prefix, data := range map[string][]byte{"welcome.": welcome, "choice.": choice} {
		var keys map[string]any
		json.Unmarshal(data, &keys)
		if len(keys) == 0 {
			t.Fatalf("no %s keys", prefix)
		}
		for k := range keys {
			if !strings.Contains(string(js), prefix+k) {
				t.Errorf("app.js does not draw %s%s", prefix, k)
			}
		}
	}
	for _, want := range []string{"renderWelcome(s)", "s.welcome", "act(choice.action)", "act(welcome.agentAction.id)", "act(welcome.addAction.id)", "#welcome button"} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js lacks %q", want)
		}
	}
	for _, want := range []string{".welcome-card", ".agent-card", ".agent-card { background: var(--accent-soft)", ".welcome-choice", ".welcome-add"} {
		if !strings.Contains(string(css), want) {
			t.Fatalf("style.css lacks %q", want)
		}
	}
}

// The list draws every ServerRow and Pill field the flow sends, each row
// action posting its own id, the list's own actions in the header beside
// the title, and row cards on the pill tokens.
func TestThePageDrawsTheList(t *testing.T) {
	js, _ := fs.ReadFile(Assets, "static/app.js")
	html, _ := fs.ReadFile(Assets, "index.html")
	css, _ := fs.ReadFile(Assets, "static/style.css")
	for _, want := range []string{`id="servers"`, `id="head-actions"`} {
		if !strings.Contains(string(html), want) {
			t.Fatalf("index lacks %q", want)
		}
	}
	row, _ := json.Marshal(flow.ServerRow{Ask: "a"})
	pill, _ := json.Marshal(flow.Pill{})
	for prefix, data := range map[string][]byte{"row.": row, "pill.": pill} {
		var keys map[string]any
		json.Unmarshal(data, &keys)
		if len(keys) == 0 {
			t.Fatalf("no %s keys", prefix)
		}
		for k := range keys {
			if !strings.Contains(string(js), prefix+k) {
				t.Errorf("app.js does not draw %s%s", prefix, k)
			}
		}
	}
	for _, want := range []string{"renderServers(s)", "s.servers", "screen.servers ? head : actions", `"pill pill-" + pill.tone`, "#servers button", `a.id === "open-app"`} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js lacks %q", want)
		}
	}
	for _, want := range []string{".server-row", ".server-meta", ".server-open", ".head-actions", ".pill-ok", ".pill-warn", ".pill-bad"} {
		if !strings.Contains(string(css), want) {
			t.Fatalf("style.css lacks %q", want)
		}
	}
}

// A job window draws the line under its title, a safe callout with its
// padlock, a link field opening outside the window, the muted line under
// the actions and the log below all of them, and the reveal as bordered
// rows, a plain one without Copy and the join link cut to one line with
// its full value still copied.
func TestThePageDrawsTheJobWindow(t *testing.T) {
	js, _ := fs.ReadFile(Assets, "static/app.js")
	html, _ := fs.ReadFile(Assets, "index.html")
	css, _ := fs.ReadFile(Assets, "static/style.css")
	order := []string{`id="form"`, `id="actions"`, `id="busy"`, `id="foot"`, `id="log-wrap"`}
	last := -1
	for _, id := range order {
		i := strings.Index(string(html), id)
		if i < 0 || i < last {
			t.Fatalf("index does not draw %v in that order (at %s)", order, id)
		}
		last = i
	}
	for _, want := range []string{"s.foot", "item.plain", `field.kind === "safe"`, `field.kind === "link"`, "lockIcon()",
		`target: "_blank", rel: "noopener", text: field.label`, `copyButton("Copy", s.joinLink)`, "reveal-row join"} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js lacks %q", want)
		}
	}
	// A finished job's Close button sits on the right like every other
	// screen's actions, and only while it is shown: a bare display rule
	// would override hidden.
	for _, want := range []string{".foot", ".reveal-row", "grid-template-columns: 118px", "text-overflow: ellipsis", ".field[data-kind=safe]",
		"#job-close:not([hidden]) { display: block; margin: 20px 0 0 auto; }"} {
		if !strings.Contains(string(css), want) {
			t.Fatalf("style.css lacks %q", want)
		}
	}
	item, _ := json.Marshal(flow.RevealItem{Key: "a", Label: "a", Value: "a", Multiline: true, Plain: true})
	var keys map[string]any
	json.Unmarshal(item, &keys)
	for k := range keys {
		if k == "key" {
			continue // the key only names the row
		}
		if !strings.Contains(string(js), "item."+k) {
			t.Errorf("app.js does not draw item.%s", k)
		}
	}
}

// What was typed belongs to the flow it was typed in: a screen of another
// flow (a job's screens counting as their own) drops every typed value,
// every "Another path" row and every Show toggle before it draws, so a
// password typed for one host never pre-fills a form for another. Back
// from a flow's first step lands on the list or the welcome, which are
// flows of their own.
func TestThePageForgetsTypingWhenTheFlowChanges(t *testing.T) {
	js, _ := fs.ReadFile(Assets, "static/app.js")
	src := string(js)
	for _, want := range []string{
		`const flowKey = (isJobScreen(s.screen) ? "job:" : "") + (s.flow || "");`,
		"if (flowKey !== lastFlow) {",
		"for (const k in values) delete values[k];",
		"for (const k in others) delete others[k];",
		"for (const k in shown) delete shown[k];",
	} {
		if !strings.Contains(src, want) {
			t.Fatalf("app.js lacks %q", want)
		}
	}
	start := strings.Index(src, "function render(s) {")
	if start < 0 {
		t.Fatal("app.js has no render(s)")
	}
	body := src[start:]
	forget, loop := strings.Index(body, "forgetTyped();"), strings.Index(body, "for (const f of s.fields || [])")
	if forget < 0 || loop < 0 || forget > loop {
		t.Fatal("render does not forget the typing of another flow before it reads the new screen's values")
	}
}

// A toggle the screen carries as it carried it before keeps what the
// person made of it: a job's screen is sent again on any change to the job,
// and it carries the proposal, not the person's choice. A screen that
// opens, or carries another value, sets the toggle; another flow forgets
// what was carried.
func TestAToggleSentAgainKeepsThePersonsChoice(t *testing.T) {
	js, _ := fs.ReadFile(Assets, "static/app.js")
	src := string(js)
	for _, want := range []string{
		"const carried = {};",
		"for (const k in carried) delete carried[k];",
		`const kept = f.kind === "toggle" && !opened && f.value === carried[f.id];`,
		`if (f.kind !== "secret" && f.value !== undefined && (f.value !== "" || opened) && !kept) values[f.id] = f.value;`,
		`if (f.kind === "toggle") carried[f.id] = f.value;`,
	} {
		if !strings.Contains(src, want) {
			t.Fatalf("app.js lacks %q", want)
		}
	}
}

// Every row's action buttons name their row to assistive technology: a
// list row's "Check", "Reset 2FA", "Remove" or "Forget" and an agent row's
// button read with the row's title, not alone.
func TestRowActionsNameTheirRow(t *testing.T) {
	js, _ := fs.ReadFile(Assets, "static/app.js")
	for _, want := range []string{
		`"aria-label": a.label + " " + row.title`,
		`"aria-label": row.actionLabel + " " + row.name`,
		`"aria-label": "How to " + row.name`,
	} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js lacks %s", want)
		}
	}
}

// The panel never scrolls with the content: the document itself does not
// scroll, and the panel and the content are each their own scroller, so a
// long screen or an overscroll bounce moves only the content.
func TestThePanelScrollsApartFromTheContent(t *testing.T) {
	html, _ := fs.ReadFile(Assets, "index.html")
	if !strings.Contains(string(html), "<div class=\"content\">\n  <main>") {
		t.Fatal("main is not inside the content scroller")
	}
	css, _ := fs.ReadFile(Assets, "static/style.css")
	for _, want := range []string{
		"html, body { overscroll-behavior: none; }",
		"height: 100dvh; overflow: hidden; }",
		".panel { overflow-y: auto; overscroll-behavior: contain;",
		".content { min-width: 0; overflow-y: auto; overscroll-behavior: contain; }",
	} {
		if !strings.Contains(string(css), want) {
			t.Fatalf("style.css lacks %q", want)
		}
	}
}

// With the page itself fixed, the scroll keys pressed on the body scroll
// the content pane, which no browser does on its own for a pane that has
// not been clicked.
func TestScrollKeysOnTheBodyScrollTheContent(t *testing.T) {
	js, _ := fs.ReadFile(Assets, "static/app.js")
	for _, want := range []string{
		`const content = document.querySelector(".content");`,
		`if (e.target !== document.body && e.target !== document.documentElement) return;`,
		`case "PageDown": content.scrollBy({ top: page }); break;`,
		`case " ": content.scrollBy({ top: e.shiftKey ? -page : page }); break;`,
	} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("app.js lacks %s", want)
		}
	}
}

// A finished job's Close works on every system the page is shown on: in the
// program's window it calls the window's close binding (window.hdpCloseWindow,
// which window.show binds), since no system webview closes its window on
// window.close() and the job's page server has closed by then; in a browser
// it asks the tab to close and, when the tab is still showing a moment
// later, says to close it by hand. closeJobWindow is run in node.
func TestAFinishedJobsCloseClosesItsWindow(t *testing.T) {
	js, _ := fs.ReadFile(Assets, "static/app.js")
	html, _ := fs.ReadFile(Assets, "index.html")
	text := string(js)
	if !strings.Contains(text, `getElementById("job-close").addEventListener("click", () => closeJobWindow(window, document.getElementById("job-close-tab")))`) {
		t.Fatal("the Close button does not close the window through closeJobWindow")
	}
	if !strings.Contains(string(html), `id="job-close-tab"`) {
		t.Fatal("index has no line telling a browser's user to close the tab")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; the checks above pin the Close button by its text")
	}
	start := strings.Index(text, "  function closeJobWindow(")
	if start < 0 {
		t.Fatal("app.js has no closeJobWindow")
	}
	end := strings.Index(text[start:], "\n  }\n")
	if end < 0 {
		t.Fatal("closeJobWindow has no end")
	}
	fn := text[start : start+end+5]
	prog := fn + `
const out = [];
function fakeWindow(bound) {
  const w = { calls: [], timers: [] };
  w.close = () => w.calls.push("close");
  w.setTimeout = (f) => w.timers.push(f);
  if (bound) w.hdpCloseWindow = (s) => w.calls.push("bound:" + JSON.stringify(s));
  return w;
}
for (const bound of [true, false]) {
  const w = fakeWindow(bound), hint = { hidden: true };
  closeJobWindow(w, hint);
  const beforeTimers = hint.hidden;
  for (const f of w.timers) f();
  out.push(JSON.stringify({ calls: w.calls, hintBeforeTimers: !beforeTimers, hintAfterTimers: !hint.hidden }));
}
console.log(out.join("\n"));
`
	out, err := exec.Command(node, "-e", prog).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	want := `{"calls":["bound:\"\""],"hintBeforeTimers":false,"hintAfterTimers":false}
{"calls":["close"],"hintBeforeTimers":false,"hintAfterTimers":true}`
	if got := strings.TrimSpace(string(out)); got != want {
		t.Fatalf("closeJobWindow\n%s\nwant\n%s", got, want)
	}
}
