// The renderer: draws whatever screen the wizard sends and posts back the
// action the person took with the form's values. No screen names or field
// ids are known here beyond the field kinds.
(function () {
  "use strict";
  let screen = null;
  // working is true from an action's click until the next screen arrives or
  // the action's request ends; the buttons are disabled meanwhile, and
  // while the screen says it is busy.
  let working = false;
  // acted is true from an action's click until a screen that is not busy
  // arrives, which is the screen answering it: that one focuses its first
  // field in error.
  let acted = false;
  let finished = false;
  // jobFinished is true once a finished JOB screen has drawn: it keeps its
  // own final notice and Close button on screen instead of closing the
  // window or falling back to the wizard's generic "Done" text.
  let jobFinished = false;
  let lastScreen = "";
  const values = {};
  // others holds what was typed into a path field's "Another path" row, so
  // picking a suggested key and coming back keeps it.
  const others = {};
  // shown holds the secret fields whose Show toggle is on.
  const shown = {};
  // carried holds each toggle's value as the screen drawn last carried it.
  // Any change to a job redraws its screen, so a toggle the screen carries
  // as it did before keeps what the person made of it.
  const carried = {};
  // lastFlow names the flow of the screen drawn last ("job:" before a job's
  // own); what was typed in one flow is dropped when another flow's screen
  // arrives.
  let lastFlow = "";
  const inputKinds = { text: true, secret: true, path: true, choice: true, toggle: true };

  function el(tag, attrs, children) {
    const n = document.createElement(tag);
    for (const k in (attrs || {})) {
      if (k === "text") n.textContent = attrs[k];
      else n.setAttribute(k, attrs[k]);
    }
    for (const c of (children || [])) n.appendChild(c);
    return n;
  }

  function busy() { return working || !!(screen && screen.busy); }

  // isJobScreen tells an agent job's own screens (job-running, job-done,
  // ...) from the wizard's, whose names never start with "job-".
  function isJobScreen(name) { return typeof name === "string" && name.indexOf("job-") === 0; }

  function visible(field) {
    if (!field.when) return true;
    return (values[field.when.field] || "") === field.when.equals;
  }

  function copyBySelection(text) {
    const area = el("textarea", { class: "offscreen" });
    area.value = text;
    document.body.appendChild(area);
    area.select();
    document.execCommand("copy");
    area.remove();
  }

  // writeClipboard uses the async clipboard when it exists and falls back
  // to a selected textarea when it is missing or refuses.
  function writeClipboard(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(() => copyBySelection(text));
    }
    copyBySelection(text);
    return Promise.resolve();
  }

  // wireCopy makes b copy text (a string, or a function read at click time)
  // and read "Copied" for two seconds before returning to label.
  function wireCopy(b, label, text) {
    b.addEventListener("click", () => {
      writeClipboard(typeof text === "function" ? text() : text).then(() => {
        b.textContent = "Copied";
        setTimeout(() => { b.textContent = label; }, 2000);
      });
    });
    return b;
  }

  function copyButton(label, text) {
    return wireCopy(el("button", { type: "button", class: "copy", text: label }), label, text);
  }

  function errorLine(field) {
    return el("p", { class: "error", id: "e-" + field.id, "aria-live": "polite", text: field.error });
  }

  function textInput(field, type) {
    const input = el("input", { type: type, id: "f-" + field.id, name: field.id });
    if (field.error) {
      input.setAttribute("aria-invalid", "true");
      input.setAttribute("aria-describedby", "e-" + field.id);
    }
    input.value = values[field.id] || "";
    input.addEventListener("input", () => { values[field.id] = input.value; });
    return input;
  }

  function renderPath(field) {
    const suggestions = field.suggestions || [];
    if (!suggestions.length) return textInput(field, "text");
    const current = values[field.id] || "";
    const chosenOther = current !== "" && suggestions.indexOf(current) < 0;
    if (chosenOther) others[field.id] = current;
    const list = el("div", { class: "paths", role: "radiogroup", "aria-label": field.label || field.id });
    suggestions.forEach((path, i) => {
      const id = "f-" + field.id + "-" + i;
      const radio = el("input", { type: "radio", name: "path-" + field.id, id: id, value: path });
      if (current === path) radio.checked = true;
      radio.addEventListener("change", () => { values[field.id] = path; renderForm(); });
      list.appendChild(el("label", { for: id, class: "path-row" }, [radio, el("span", { class: "mono", text: path })]));
    });
    const otherId = "f-" + field.id + "-other";
    const otherRadio = el("input", { type: "radio", name: "path-" + field.id, id: otherId, value: "" });
    const otherText = el("input", { type: "text", id: "f-" + field.id, name: field.id, class: "mono", placeholder: "Another path" });
    otherText.value = others[field.id] || "";
    if (chosenOther) otherRadio.checked = true;
    otherRadio.addEventListener("change", () => { values[field.id] = otherText.value; renderForm(); });
    otherText.addEventListener("focus", () => {
      if (!otherRadio.checked) { otherRadio.checked = true; values[field.id] = otherText.value; }
    });
    otherText.addEventListener("input", () => { others[field.id] = otherText.value; otherRadio.checked = true; values[field.id] = otherText.value; });
    if (field.error) otherText.setAttribute("aria-invalid", "true");
    list.appendChild(el("div", { class: "path-row other" }, [otherRadio,
      el("label", { for: otherId, class: "other-label", text: "Another path" }), otherText]));
    return list;
  }

  function renderField(field) {
    const wrap = el("div", { class: "field" + (field.error ? " has-error" : ""), "data-id": field.id, "data-kind": field.kind });
    if (field.kind === "note") {
      if (field.label) wrap.appendChild(el("p", { class: "label", text: field.label }));
      wrap.appendChild(el("p", { class: "note", text: field.value }));
      if (field.help) {
        const isLink = /^https:\/\//.test(field.help);
        wrap.appendChild(isLink
          ? el("a", { href: field.help, target: "_blank", rel: "noopener", text: field.help })
          : el("p", { class: "help", text: field.help }));
      }
      if (field.error) wrap.appendChild(errorLine(field));
      return wrap;
    }
    if (field.kind === "safe") {
      wrap.appendChild(el("p", { class: "safe" }, [lockIcon(), el("span", { text: field.value })]));
      return wrap;
    }
    if (field.kind === "link") {
      wrap.appendChild(el("p", { class: "link-line" }, [el("a", { href: field.value, target: "_blank", rel: "noopener", text: field.label })]));
      if (field.help) wrap.appendChild(el("p", { class: "help", text: field.help }));
      return wrap;
    }
    if (field.kind === "code") {
      // One line sits beside its Copy button; several lines above it.
      const value = field.value || "";
      if (field.label) wrap.appendChild(el("p", { class: "label", text: field.label }));
      const block = [el("pre", { class: "code", text: value }), copyButton("Copy", value)];
      if (value.indexOf("\n") < 0) wrap.appendChild(el("div", { class: "code-line" }, block));
      else block.forEach((n) => wrap.appendChild(n));
      if (field.help) wrap.appendChild(el("p", { class: "help", text: field.help }));
      return wrap;
    }
    if (field.kind === "toggle") {
      const box = el("input", { type: "checkbox", id: "f-" + field.id, name: field.id });
      box.checked = values[field.id] === "on";
      if (field.error) {
        box.setAttribute("aria-invalid", "true");
        box.setAttribute("aria-describedby", "e-" + field.id);
      }
      box.addEventListener("change", () => { values[field.id] = box.checked ? "on" : ""; renderForm(); });
      wrap.appendChild(el("label", { for: "f-" + field.id, class: "toggle" }, [box, el("span", { text: field.label })]));
      if (field.help) wrap.appendChild(el("p", { class: "help", text: field.help }));
      if (field.error) wrap.appendChild(errorLine(field));
      return wrap;
    }
    if (field.label) {
      wrap.appendChild(field.kind === "choice" || (field.kind === "path" && (field.suggestions || []).length)
        ? el("p", { class: "label", text: field.label })
        : el("label", { for: "f-" + field.id, text: field.label }));
    }
    let input;
    if (field.kind === "choice") {
      input = el("div", { class: "choices", role: "radiogroup", "aria-label": field.label || field.id });
      for (const o of field.options || []) {
        const id = "f-" + field.id + "-" + o.id;
        const radio = el("input", { type: "radio", name: field.id, id: id, value: o.id });
        if ((values[field.id] || "") === o.id) radio.checked = true;
        radio.addEventListener("change", () => { values[field.id] = o.id; renderForm(); });
        input.appendChild(el("label", { for: id, class: "choice" }, [radio, el("span", { text: o.title })]));
      }
    } else if (field.kind === "path") {
      input = renderPath(field);
    } else if (field.kind === "secret") {
      const box = textInput(field, shown[field.id] ? "text" : "password");
      const toggle = el("button", { type: "button", class: "reveal-toggle", "aria-controls": "f-" + field.id,
        "aria-pressed": shown[field.id] ? "true" : "false", text: shown[field.id] ? "Hide" : "Show" });
      toggle.addEventListener("click", () => {
        shown[field.id] = !shown[field.id];
        box.type = shown[field.id] ? "text" : "password";
        toggle.textContent = shown[field.id] ? "Hide" : "Show";
        toggle.setAttribute("aria-pressed", shown[field.id] ? "true" : "false");
      });
      input = el("div", { class: "secret" }, [box, toggle]);
    } else {
      input = textInput(field, "text");
    }
    wrap.appendChild(input);
    if (field.help) wrap.appendChild(el("p", { class: "help", text: field.help }));
    if (field.error) wrap.appendChild(errorLine(field));
    return wrap;
  }

  // renderForm redraws the fields and gives focus back to the control that
  // held it, since every control is created anew.
  function renderForm() {
    const form = document.getElementById("form");
    const active = document.activeElement && form.contains(document.activeElement) ? document.activeElement.id : "";
    form.replaceChildren();
    for (const f of screen.fields || []) {
      if (visible(f)) form.appendChild(renderField(f));
    }
    if (active) {
      const again = document.getElementById(active);
      if (again) again.focus();
    }
  }

  // focusTarget is the control a field's focus lands on.
  function focusTarget(field) {
    const wrap = document.querySelector('#form .field[data-id="' + CSS.escape(field.id) + '"]');
    if (!wrap) return null;
    return wrap.querySelector("input:checked") || wrap.querySelector("input");
  }

  function placeFocus(s, opened) {
    if (s.busy) return;
    const fields = (s.fields || []).filter(visible);
    const wrong = fields.find((f) => f.error);
    if (wrong && acted) {
      const t = focusTarget(wrong);
      if (t) { t.focus(); return; }
    }
    if (!opened) return;
    for (const f of fields) {
      if (f.kind !== "text" && f.kind !== "secret" && f.kind !== "path") continue;
      const input = document.getElementById("f-" + f.id);
      if (input && input.value === "") { input.focus(); return; }
    }
  }

  // fill replaces an element's children and hides it when there are none.
  function fill(id, children) {
    const box = document.getElementById(id);
    box.replaceChildren(...children);
    box.hidden = !children.length;
  }

  // renderPanel draws the grey left side: who asked for a job, the
  // title, its paragraphs and numbered list, the steps (a done step the
  // person may go back to is a button posting its action), the agent chip
  // with its one link, and the footer line. The panel's buttons are drawn
  // by renderActions with the content's.
  function renderPanel(s) {
    const panel = s.panel || {};
    const who = document.getElementById("panel-who");
    who.textContent = panel.who || "";
    who.hidden = !panel.who;
    document.getElementById("panel-title").textContent = panel.title || "";
    fill("panel-text", (panel.text || []).map((t) => el("p", { text: t })));
    fill("panel-items", (panel.items || []).map((t) => el("li", { text: t })));
    fill("panel-steps", (panel.steps || []).map((r) => {
      const cls = "panel-step " + r.state;
      if (r.action) {
        const b = el("button", { type: "button", class: cls + " step-back", text: r.title });
        if (busy()) b.disabled = true;
        b.addEventListener("click", () => act(r.action));
        return b;
      }
      const item = el("div", { class: cls, text: r.title });
      if (r.state === "current") item.setAttribute("aria-current", "step");
      return item;
    }));
    const chip = panel.chip;
    const chipChildren = [];
    if (chip) {
      chipChildren.push(el("span", { class: "chip-text", text: chip.text }));
      if (chip.action) {
        const b = el("button", { type: "button", class: "chip-action", text: chip.actionLabel || chip.action });
        b.addEventListener("click", () => act(chip.action));
        chipChildren.push(b);
      }
    }
    fill("panel-chip", chipChildren);
    const footer = document.getElementById("panel-footer");
    footer.textContent = panel.footer || "";
    footer.hidden = !panel.footer;
  }

  // lockIcon is a copy of the padlock the safe callout leads with.
  function lockIcon() {
    return document.getElementById("lock-icon").content.firstElementChild.cloneNode(true);
  }

  // renderWelcome draws the welcome's two cards side by side and the add
  // link under them: the agent card with its safe callout and its button
  // (or, with no button, the line saying where to connect one by hand), and
  // the manual card whose rows each post their own action.
  function renderWelcome(s) {
    const box = document.getElementById("welcome");
    box.replaceChildren();
    const welcome = s.welcome;
    box.hidden = !welcome;
    if (!welcome) return;
    const agent = el("section", { class: "welcome-card agent-card" }, [
      el("h2", { class: "welcome-card-title agent-title", text: welcome.agentTitle }),
      el("p", { class: "welcome-card-text", text: welcome.agentText }),
      el("p", { class: "safe" }, [lockIcon(), el("span", { text: welcome.agentSafe })])]);
    if (welcome.agentHelp) agent.appendChild(el("p", { class: "help", text: welcome.agentHelp }));
    if (welcome.agentAction) {
      const b = el("button", { type: "button", class: welcome.agentAction.primary ? "primary" : "", text: welcome.agentAction.label });
      b.addEventListener("click", () => act(welcome.agentAction.id));
      agent.appendChild(el("div", { class: "welcome-card-action" }, [b]));
    }
    const manual = el("section", { class: "welcome-card manual-card" }, [
      el("h2", { class: "welcome-card-title", text: welcome.manualTitle })]);
    for (const choice of welcome.manual || []) {
      const b = el("button", { type: "button", class: "welcome-choice", "data-action": choice.action }, [
        el("span", { class: "welcome-choice-label", text: choice.label }),
        el("span", { class: "welcome-choice-sub", text: choice.sub })]);
      b.addEventListener("click", () => act(choice.action));
      manual.appendChild(b);
    }
    const add = el("button", { type: "button", class: "link", text: welcome.addAction.label });
    add.addEventListener("click", () => act(welcome.addAction.id));
    box.appendChild(el("div", { class: "welcome-cards" }, [agent, manual]));
    box.appendChild(el("p", { class: "welcome-add" }, [el("span", { text: welcome.addText + " " }), add]));
  }

  // renderServers draws the list's rows: the name and its status pills, the
  // line saying how the server is reached, and the row's actions as links,
  // Open HyperDrop at the far end. A row asking before it forgets a server
  // shows the question with its two answers instead. Each button's
  // accessible name carries the row's title, so each row's Forget differs.
  function renderServers(s) {
    const box = document.getElementById("servers");
    box.replaceChildren();
    box.hidden = !s.servers;
    for (const row of s.servers || []) {
      const top = el("div", { class: "server-top" }, [el("span", { class: "server-title", text: row.title })]);
      for (const pill of row.pills || []) top.appendChild(el("span", { class: "pill pill-" + pill.tone, text: pill.text }));
      const item = el("div", { class: "server-row", "data-id": row.id }, [top, el("p", { class: "server-meta", text: row.meta })]);
      if (row.ask) item.appendChild(el("p", { class: "server-ask", text: row.ask }));
      const acts = el("div", { class: "server-actions" });
      for (const a of row.actions || []) {
        const cls = a.primary ? "primary" : a.id === "open-app" ? "link server-open" : row.ask ? "" : "link";
        const b = el("button", { type: "button", class: cls, "data-action": a.id, "data-label": a.label,
          "aria-label": a.label + " " + row.title, text: a.label });
        b.addEventListener("click", () => act(a.id));
        acts.appendChild(b);
      }
      item.appendChild(acts);
      box.appendChild(item);
    }
  }

  // renderReveal draws the values a screen shows once as bordered rows:
  // the label, the value and its Copy (none on a plain row), then the join
  // code on one line, cut short on screen while Copy takes all of it.
  function renderReveal(s) {
    const reveal = document.getElementById("reveal");
    reveal.replaceChildren();
    for (const item of s.reveal || []) {
      if (!item.value) continue;
      const value = item.multiline ? el("pre", { class: "value", text: item.value }) : el("code", { class: "value", text: item.value });
      const row = [el("span", { class: "key", text: item.label }), value];
      if (!item.plain) row.push(copyButton(item.multiline ? "Copy " + item.label.toLowerCase() : "Copy", item.value));
      reveal.appendChild(el("div", { class: "reveal-row" + (item.multiline ? " multiline" : "") + (item.plain ? " plain" : "") }, row));
    }
    // The join link, not the bare code: HyperDrop has no field to paste a
    // code into, and an opened link fills its sign-in.
    if (s.joinLink) {
      reveal.appendChild(el("div", { class: "reveal-row join" },
        [el("span", { class: "key", text: "Join link" }), el("code", { class: "value", text: s.joinLink }), copyButton("Copy", s.joinLink)]));
    }
    reveal.hidden = !reveal.children.length;
  }

  // howOpen holds the rows whose How to is open, so a redraw keeps their
  // steps on screen.
  const howOpen = {};

  // renderAgents draws the agents screen's rows: the agent and how it is
  // connected, its pill with its last use beside it, and the row's one
  // button, which posts the row's own action; an agent set up by hand
  // offers How to instead, which shows the steps with Copy. The detail and
  // the step that loads a new entry sit under the row, and the link that
  // lists the agents not found under the rows. A row's button's accessible
  // name carries the agent's name.
  function renderAgents(s) {
    const box = document.getElementById("agents");
    box.replaceChildren();
    for (const row of s.agents || []) {
      const who = el("div", { class: "agent-who" }, [el("span", { class: "agent-name", text: row.name })]);
      if (row.how) who.appendChild(el("span", { class: "agent-how", text: row.how }));
      const state = el("div", { class: "agent-state" }, [el("span", { class: "pill pill-" + row.tone, text: row.status })]);
      if (row.used) state.appendChild(el("span", { class: "agent-used", text: row.used }));
      const end = el("div", { class: "agent-act" });
      if (row.action) {
        // Disconnecting is the quiet choice; connecting and repairing lead.
        const ghost = row.action.indexOf("agent-disconnect:") === 0;
        const b = el("button", { type: "button", class: "row-action" + (ghost ? "" : " primary"), "data-action": row.action,
          "data-label": row.actionLabel, "aria-label": row.actionLabel + " " + row.name, text: row.actionLabel });
        if (busy()) b.disabled = true;
        b.addEventListener("click", () => act(row.action));
        end.appendChild(b);
      } else if (row.snippet) {
        const b = el("button", { type: "button", class: "link how-to", id: "how-" + row.id,
          "aria-expanded": howOpen[row.id] ? "true" : "false", "aria-label": "How to " + row.name, text: "How to" });
        b.addEventListener("click", () => {
          howOpen[row.id] = !howOpen[row.id];
          renderAgents(screen);
          const again = document.getElementById("how-" + row.id);
          if (again) again.focus();
        });
        end.appendChild(b);
      }
      const quiet = row.state === "manual" || row.state === "not-detected";
      const item = el("div", { class: "agent-row" + (quiet ? " agent-quiet" : ""), "data-id": row.id, "data-state": row.state },
        [el("div", { class: "agent-line" }, [who, state, end])]);
      if (row.detail) item.appendChild(el("p", { class: "agent-detail" + (row.tone === "bad" ? " agent-detail-bad" : ""), text: row.detail }));
      if (row.restart) item.appendChild(el("p", { class: "agent-detail", text: "Next: " + row.restart }));
      if (row.snippet && howOpen[row.id]) {
        item.appendChild(el("pre", { class: "code", text: row.snippet }));
        item.appendChild(copyButton("Copy", row.snippet));
      }
      box.appendChild(item);
    }
    const toggle = s.agentsToggle;
    if (toggle) {
      const b = el("button", { type: "button", class: "link row-action agents-toggle", "data-action": toggle.id,
        "data-label": toggle.label, text: toggle.label });
      if (busy()) b.disabled = true;
      b.addEventListener("click", () => act(toggle.id));
      box.appendChild(el("p", { class: "agents-more" }, [b]));
    }
  }

  // renderPrompts draws the agent-ready screen's example requests, one row
  // each with its own Copy, which copies the request exactly as shown and
  // whose accessible name carries the request.
  function renderPrompts(s) {
    const box = document.getElementById("prompts");
    box.replaceChildren();
    for (const prompt of s.prompts || []) {
      const copy = wireCopy(el("button", { type: "button", class: "copy", "aria-label": "Copy " + prompt, text: "Copy" }), "Copy", prompt);
      box.appendChild(el("div", { class: "prompt-row" }, [el("span", { class: "prompt-text", text: prompt }), copy]));
    }
  }

  // changeVerbs name what a planned change does with its display: the
  // command it runs, the link it opens or the file it edits.
  const changeVerbs = { cli: "Runs", link: "Opens", config: "Edit" };

  // sentence is text as the rest of a sentence after "Then": its first
  // letter lowered and a full stop at its end.
  function sentence(text) {
    const t = text.charAt(0).toLowerCase() + text.slice(1);
    return /[.!?]$/.test(t) ? t : t + ".";
  }

  // renderChange draws the planned change as a sheet over a veil, exactly
  // as the flow planned it: what is edited, run or opened, the entry, the
  // step after, whether the agent asks too, the notice and busy line of
  // the screen, and the screen's actions as the sheet's buttons. The app
  // behind it is inert while it is up.
  function renderChange(s) {
    const veil = document.getElementById("change");
    veil.replaceChildren();
    const change = s.change;
    veil.hidden = !change;
    document.getElementById("app").inert = !!change;
    if (!change) return;
    const sheet = el("div", { class: "sheet", role: "dialog", "aria-modal": "true", "aria-labelledby": "sheet-title", tabindex: "-1" }, [
      el("h2", { id: "sheet-title", class: "sheet-title", text: change.title }),
      el("p", { class: "sheet-sub", text: "This is exactly what will change on this computer." })]);
    if (s.notice) sheet.appendChild(el("p", { class: "notice notice-" + (s.noticeTone || "info"), "aria-live": "polite", text: s.notice }));
    const block = (head) => {
      const b = el("div", { class: "chg" }, [el("p", { class: "chg-head" }, head)]);
      sheet.appendChild(b);
      return b;
    };
    const verb = el("b", { text: changeVerbs[change.how] || "Changes" });
    const mono = (text) => el("pre", { class: "chg-code", text: text });
    const small = (children) => el("p", { class: "chg-text" }, children);
    if (change.how === "config") {
      const b = block([verb, el("span", { text: " " + change.display })]);
      const what = change.op === "disconnect" ? "Removes one entry, " : "Adds one entry, ";
      b.appendChild(small([el("span", { text: what }), el("b", { text: change.name }),
        el("span", { text: ". Nothing else in the file changes." + (change.backup ? " A backup is saved beside it first." : "") })]));
      if (change.entry) b.appendChild(mono(change.entry));
    } else {
      const b = block(change.how === "link" ? [verb, el("span", { text: " " + change.agent + "'s install link" })] : [verb]);
      b.appendChild(mono(change.display));
      if (change.entry) b.appendChild(mono(change.entry));
      if (change.file && change.file !== change.display) {
        const where = change.op === "disconnect" ? " removes the entry from " : " saves the entry in ";
        b.appendChild(small([el("span", { text: change.agent + where + change.file + "." })]));
      }
    }
    if (change.restart) block([el("b", { text: "Then" }), el("span", { text: " " + sentence(change.restart) })]);
    if (change.asksToConfirm) sheet.appendChild(el("p", { class: "sheet-note", text: change.agent + " will ask you to confirm." }));
    if (s.busy) {
      sheet.appendChild(el("p", { class: "sheet-busy", "aria-live": "polite" }, [
        el("span", { class: "spinner", "aria-hidden": "true" }), el("span", { text: s.busy })]));
    }
    sheet.appendChild(el("div", { id: "sheet-actions", class: "sheet-actions" }));
    veil.appendChild(sheet);
  }

  // renderUpdate draws the banner naming a newer release, or hides it when
  // the flow carries none. A notice that can be installed here offers
  // Update now beside the download link; renderActions disables it while
  // the screen is busy.
  function renderUpdate(s) {
    const box = document.getElementById("update");
    box.replaceChildren();
    if (!s.update) { box.hidden = true; return; }
    box.appendChild(el("p", { class: "update-text", text: "Server Management " + s.update.version + " is available." }));
    if ((s.update.notes || []).length) {
      const list = el("ul", { class: "update-notes" });
      for (const note of s.update.notes) list.appendChild(el("li", { text: note }));
      box.appendChild(list);
    }
    // A copy installed from a package updates with the system's own updates;
    // the link then adds the package repository for a copy installed from a file.
    if (s.update.command) {
      box.appendChild(el("p", { class: "update-text", text: "Your system's updates install it, or run:" }));
      box.appendChild(el("pre", { class: "code", text: s.update.command }));
    }
    const links = el("p", { class: "update-actions" });
    if (s.update.install) {
      const b = el("button", { type: "button", class: "primary", text: "Update now" });
      b.addEventListener("click", () => act("update-now"));
      links.appendChild(b);
    }
    if (s.update.url) {
      links.appendChild(el("a", { href: s.update.url, target: "_blank", rel: "noopener",
        text: s.update.command ? "Add the package repository" : "Download it" }));
    }
    box.appendChild(links);
    box.hidden = false;
  }

  // forgetTyped drops every typed value, "Another path" row and Show
  // toggle, so a password or passphrase never reaches another flow's form.
  function forgetTyped() {
    for (const k in values) delete values[k];
    for (const k in others) delete others[k];
    for (const k in shown) delete shown[k];
    for (const k in carried) delete carried[k];
  }

  function render(s) {
    // The list and the welcome are flows of their own, so Back from a
    // flow's first step forgets what it typed too.
    const flowKey = (isJobScreen(s.screen) ? "job:" : "") + (s.flow || "");
    if (flowKey !== lastFlow) {
      forgetTyped();
      lastFlow = flowKey;
    }
    // A busy screen does not count as opening its step, so the screen that
    // follows it still gets the opening focus.
    const opened = !s.busy && s.screen !== lastScreen;
    if (!s.busy) lastScreen = s.screen;
    screen = s;
    working = false;
    for (const f of s.fields || []) {
      if (!inputKinds[f.kind]) continue;
      // A value the screen carries wins over a stale one. On a step that has
      // just opened, the flow's value wins even when empty, so a field id
      // another step also uses never arrives pre-filled; the flow echoes
      // every value that travels between steps. A secret is never carried,
      // so the person's typing stays until they change it.
      // A toggle the screen carries unchanged keeps the person's choice.
      const kept = f.kind === "toggle" && !opened && f.value === carried[f.id];
      if (f.kind !== "secret" && f.value !== undefined && (f.value !== "" || opened) && !kept) values[f.id] = f.value;
      if (f.kind === "toggle") carried[f.id] = f.value;
      if (f.kind === "secret" && f.error) values[f.id] = "";
    }
    document.title = "HyperDrop Server Management";
    renderUpdate(s);
    document.getElementById("title").textContent = s.title || "";
    const sub = document.getElementById("sub");
    sub.textContent = s.sub || "";
    sub.hidden = !s.sub;
    // A sheet draws the notice itself.
    const notice = document.getElementById("notice");
    notice.textContent = s.notice || "";
    notice.className = "notice notice-" + (s.noticeTone || "info");
    notice.hidden = !s.notice || !!s.change;

    renderPanel(s);

    const progress = document.getElementById("progress");
    progress.replaceChildren();
    for (const row of s.progress || []) {
      progress.appendChild(el("div", { class: "row " + row.state }, [
        el("span", { class: "mark" }), el("span", { text: row.label }),
        el("span", { class: "detail", text: row.detail || "" })]));
    }

    const records = document.getElementById("records");
    records.replaceChildren();
    if ((s.records || []).length) {
      records.appendChild(el("p", { class: "help", text: "Create these DNS records at your registrar:" }));
      const table = el("table");
      for (const r of s.records) {
        table.appendChild(el("tr", {}, [el("td", { text: r.type }), el("td", { text: r.host }),
          el("td", { text: r.value }), el("td", { text: "TTL " + r.ttl })]));
      }
      records.appendChild(table);
    }

    const log = document.getElementById("log");
    log.textContent = (s.log || []).join("\n");
    document.getElementById("log-wrap").hidden = !(s.log || []).length;
    log.scrollTop = log.scrollHeight;

    renderForm();
    renderWelcome(s);
    renderServers(s);
    renderReveal(s);
    renderAgents(s);
    renderPrompts(s);
    renderChange(s);
    renderActions(null);

    const busyLine = document.getElementById("busy");
    document.getElementById("busy-text").textContent = s.busy || "";
    busyLine.hidden = !s.busy;
    const foot = document.getElementById("foot");
    foot.textContent = s.foot || "";
    foot.hidden = !s.foot;

    placeFocus(s, opened);
    if (s.change && opened) document.querySelector("#change .sheet").focus();
    if (!s.busy) acted = false;
    if (s.finished) {
      finished = true;
      if (isJobScreen(s.screen)) {
        // The job's own final screen already says how it ended (above, as
        // its title and notice); it stays on screen with a Close button
        // instead of the window closing itself.
        jobFinished = true;
        document.getElementById("job-close").hidden = false;
      } else {
        // The wizard exits after its last screen; a tab the browser opened
        // for it cannot be closed by script, so the page says the run is
        // over instead of reporting the closed stream as a failure.
        window.close();
      }
    }
  }

  // renderActions draws the screen's buttons and the panel's; pending
  // names the action whose request is running, which shows "Working…"
  // while every button is disabled. They stay disabled while the screen is
  // busy.
  function renderActions(pending) {
    const button = (a, cls) => {
      const b = el("button", { type: "button", class: cls, text: a.id === pending ? "Working…" : a.label });
      if (pending !== null || screen.busy) b.disabled = true;
      b.addEventListener("click", () => act(a.id));
      return b;
    };
    // The list's own actions sit in its header, beside the title, and a
    // sheet's are its own buttons.
    const actions = document.getElementById("actions");
    const head = document.getElementById("head-actions");
    actions.replaceChildren();
    head.replaceChildren();
    const into = screen.change ? document.getElementById("sheet-actions") : screen.servers ? head : actions;
    for (const a of screen.actions || []) into.appendChild(button(a, a.primary ? "primary" : ""));
    const panelActions = document.getElementById("panel-actions");
    panelActions.replaceChildren();
    for (const a of (screen.panel && screen.panel.actions) || []) panelActions.appendChild(button(a, "panel-action"));
    for (const b of document.querySelectorAll("#panel-steps button, #panel-chip button, #welcome button, #update button")) b.disabled = pending !== null || !!screen.busy;
    for (const b of document.querySelectorAll("#agents button.row-action, #servers button")) {
      b.disabled = pending !== null || !!screen.busy;
      b.textContent = b.dataset.action === pending ? "Working…" : b.dataset.label;
    }
  }

  async function act(id) {
    if (busy()) return;
    working = true;
    acted = true;
    const shownScreen = screen;
    renderActions(id);
    const payload = { action: id, values: {} };
    for (const f of screen.fields || []) {
      if (inputKinds[f.kind] && visible(f) && values[f.id] !== undefined) payload.values[f.id] = values[f.id];
    }
    try {
      const r = await fetch("/act", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
      if (r.status === 401) disconnected();
    } catch (e) {
      disconnected();
    } finally {
      // An action that produced no new screen gives the buttons back.
      if (working && screen === shownScreen) { working = false; acted = false; renderActions(null); }
    }
  }

  function disconnected() {
    if (jobFinished) return;
    if (finished) {
      document.getElementById("finished").hidden = false;
      return;
    }
    // A job's page names the job ending; the wizard keeps its own sentence.
    const line = document.getElementById("disconnected");
    if (screen && isJobScreen(screen.screen)) line.textContent = line.dataset.jobText;
    line.hidden = false;
  }

  function reconnected() {
    document.getElementById("disconnected").hidden = true;
  }

  async function start() {
    const m = /(?:^|[#&])t=([^&]+)/.exec(location.hash);
    history.replaceState(null, "", location.pathname);
    if (m) {
      const r = await fetch("/session", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token: m[1] }) });
      if (r.status !== 204) { disconnected(); return; }
    }
    const es = new EventSource("/events");
    es.onopen = () => reconnected();
    es.onmessage = (e) => render(JSON.parse(e.data));
    es.onerror = () => {
      // The wizard exits after its last screen; the stream must not keep
      // reconnecting to a program that is gone.
      if (finished) es.close();
      disconnected();
    };
  }

  // The form never submits itself: Return is handled below.
  document.getElementById("form").addEventListener("submit", (e) => e.preventDefault());

  wireCopy(document.getElementById("log-copy"), "Copy", () => document.getElementById("log").textContent);

  document.getElementById("job-close").addEventListener("click", () => closeJobWindow(window, document.getElementById("job-close-tab")));

  // closeJobWindow closes a finished job's window. The program's window
  // binds hdpCloseWindow, which ends the window from the program's side:
  // no system webview closes its window on window.close(), and the job's
  // page server has already closed, so nothing else can. A browser tab gets
  // window.close(), which a browser may refuse for a tab no script opened;
  // a tab still showing a moment later says to close it by hand.
  function closeJobWindow(win, tabHint) {
    if (typeof win.hdpCloseWindow === "function") {
      win.hdpCloseWindow("");
      return;
    }
    win.close();
    win.setTimeout(() => { tabHint.hidden = false; }, 300);
  }

  // Escape closes a sheet with its Cancel. Return inside a text field fires
  // the one action the screen marks enter; a screen with none does nothing.
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && screen && screen.change && !busy() && (screen.actions || []).some((a) => a.id === "cancel")) {
      e.preventDefault();
      act("cancel");
      return;
    }
    if (e.key !== "Enter" || !screen || e.target.tagName !== "INPUT") return;
    if (e.target.type !== "text" && e.target.type !== "password") return;
    e.preventDefault();
    if (busy()) return;
    const enter = (screen.actions || []).find((a) => a.enter);
    if (enter) act(enter.id);
  });

  // The page itself does not scroll in the two-pane layout, so a scroll key
  // pressed with nothing focused scrolls the content pane, as it would a
  // page. A focused control keeps its keys, an open sheet scrolls itself,
  // and the narrow layout, where the page scrolls, is left to the browser.
  const content = document.querySelector(".content");
  document.addEventListener("keydown", (e) => {
    if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey) return;
    if (e.target !== document.body && e.target !== document.documentElement) return;
    if (!document.getElementById("change").hidden) return;
    if (content.scrollHeight <= content.clientHeight) return;
    const page = content.clientHeight * 0.9;
    switch (e.key) {
      case "PageDown": content.scrollBy({ top: page }); break;
      case "PageUp": content.scrollBy({ top: -page }); break;
      case " ": content.scrollBy({ top: e.shiftKey ? -page : page }); break;
      case "ArrowDown": content.scrollBy({ top: 40 }); break;
      case "ArrowUp": content.scrollBy({ top: -40 }); break;
      case "Home": content.scrollTop = 0; break;
      case "End": content.scrollTop = content.scrollHeight; break;
      default: return;
    }
    e.preventDefault();
  });

  start();
})();
