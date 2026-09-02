package api

import (
	"html/template"
	"net/http"

	"hyperdrop/server/internal/store"
)

// The "it's coming" page: served on /view, /download and /zip while the
// requested content is still uploading. Self-contained like the listing page,
// plus a small poller against /share/{id}/status that live-updates the
// progress bar and reloads the page the moment the content is ready (the
// reload then serves the real view/download/zip).
var waitingTmpl = template.Must(template.New("waiting").Parse(`<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} — HyperDrop</title>
<meta name="robots" content="noindex">
<style>
  :root {
    --ink: #1D1D1F; --paper: #FFFFFF; --muted: #6E6E73; --hairline: #E5E5EA;
    --indigo: #6B52F2; --sky: #1CADF8;
  }
  @media (prefers-color-scheme: dark) {
    :root { --ink: #F2F2F7; --paper: #161618; --hairline: #3A3A3C; }
  }
  * { box-sizing: border-box; }
  body {
    font-family: -apple-system, system-ui, "Segoe UI", sans-serif;
    max-width: 560px; margin: 0 auto; padding: 4rem 1.2rem 1rem;
    color: var(--ink); background: var(--paper); text-align: center;
  }
  h1 { font-size: 1.25rem; margin: 1.2rem 0 .3rem; letter-spacing: -.01em;
       overflow-wrap: anywhere; }
  .meta { color: var(--muted); font-size: .9rem; }
  .bar { height: 6px; border-radius: 3px; background: var(--hairline);
         margin: 1.6rem 0 .6rem; overflow: hidden; }
  .bar > div { height: 100%; width: 0%;
         background: linear-gradient(90deg, var(--indigo), var(--sky));
         border-radius: 3px; transition: width .6s ease; }
  .pct { color: var(--muted); font-size: .85rem;
         font-family: ui-monospace, Menlo, monospace; }
  .gone { color: var(--muted); margin-top: 1.6rem; }
  footer { margin-top: 4rem; padding: .9rem 0; border-top: 1px solid var(--hairline);
           display: flex; align-items: center; justify-content: center; gap: .45rem;
           color: var(--muted); font-size: .8rem; }
  footer strong { color: var(--ink); }
</style>
</head>
<body>
{{template "mark" 44}}
<h1>{{.Title}}</h1>
<div class="meta" id="status">{{.Waiting}}</div>
<div class="bar"><div id="fill"></div></div>
<div class="pct" id="pct">waiting for the first bytes…</div>
<footer>{{template "mark" 14}}<span>Shared with <strong>HyperDrop</strong></span></footer>
<script>
const shareID = {{.ID}};
const slug = {{.Slug}};
const goneMsg = {{.Gone}};
function human(n) {
  if (n < 1024) return n + " B";
  const u = ["KB","MB","GB","TB"]; let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return n.toFixed(1) + " " + u[i];
}
async function tick() {
  try {
    const res = await fetch("/share/" + shareID + "/status" + (slug ? "?slug=" + encodeURIComponent(slug) : ""), {cache: "no-store"});
    if (res.status === 404) {
      // The share existed when this page was served, so vanishing mid-wait
      // means the sender canceled (or removed) it — say so, and drop the
      // frozen progress bar that would otherwise look stuck.
      document.getElementById("status").textContent = goneMsg;
      document.getElementById("status").className = "gone";
      document.getElementById("pct").textContent = "";
      document.querySelector(".bar").style.display = "none";
      return; // stop polling
    }
    if (res.status === 401) { location.reload(); return; } // password gate re-renders
    const st = await res.json();
    // The server returns just this slug's entry (a big share sends no
    // per-file array at all).
    const f = slug ? (st.file || (st.files || []).find(x => x.slug === slug)) : null;
    const done = slug ? (f ? f.complete : st.complete) : st.complete;
    if (done) { location.reload(); return; }
    const bytes = f ? f.bytes : st.uploadedBytes;
    const size = f ? f.size : st.totalBytes;
    const pct = Math.min(100, Math.floor(bytes * 100 / Math.max(size, 1)));
    document.getElementById("fill").style.width = pct + "%";
    document.getElementById("pct").textContent =
      pct + "% · " + human(bytes) + " of " + human(size);
  } catch (e) { /* transient network error — keep polling */ }
  setTimeout(tick, 1500);
}
tick();
</script>
</body>
</html>
{{define "mark"}}<svg class="mark" width="{{.}}" height="{{.}}" viewBox="0 0 64 64" aria-hidden="true"><defs><linearGradient id="g{{.}}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#6B52F2"/><stop offset="1" stop-color="#1CADF8"/></linearGradient></defs><rect width="64" height="64" rx="14" fill="url(#g{{.}})"/><path d="M32 14 L46 31 H38 V46 H26 V31 H18 Z" fill="#fff"/></svg>{{end}}`))

type waitingData struct {
	ID    string
	Slug  string // "" = whole-share mode (/zip)
	Title string
	// Waiting tells the visitor what happens when the upload finishes —
	// the file appearing right here (view) vs a download starting.
	Waiting string
	// Gone is shown when the share 404s mid-wait: it existed when this page
	// was served, so it was canceled/removed on the sender's side.
	Gone string
}

// renderWaiting serves the still-uploading page. f selects single-file mode
// (progress for that slug; reload serves the file) — nil means whole-share
// (/zip: progress across all files; reload starts the zip). willView says the
// finished reload renders the content in the browser (a /view of a viewable
// file), as opposed to starting a download.
func (h *handler) renderWaiting(w http.ResponseWriter, sh store.Share, f *store.FileEntry, willView bool) {
	d := waitingData{ID: sh.ID}
	switch {
	case f != nil && willView:
		d.Waiting = "Still uploading — the file will appear right here the moment it's ready."
	case f != nil:
		d.Waiting = "Still uploading — your download will start automatically the moment it's ready."
	case willView:
		d.Waiting = "Still uploading — this website will open automatically when all files are ready."
	default:
		d.Waiting = "Still uploading — your download will start automatically when all files are ready."
	}
	if f != nil {
		d.Gone = "The upload was canceled or the share was removed on the sender's side — the file isn't coming. Ask the sender to share it again."
	} else {
		d.Gone = "The upload was canceled or the share was removed on the sender's side — the files aren't coming. Ask the sender to share them again."
	}
	if f != nil {
		d.Slug = f.Slug
		d.Title = f.Path
	} else {
		d.Title = sh.Name
		if d.Title == "" {
			d.Title = "Files"
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	waitingTmpl.Execute(w, d)
}
