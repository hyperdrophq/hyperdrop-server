package api

import (
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strings"
)

// The share listing page: branded, folder-aware, fully self-contained
// (inline CSS + SVG, no JavaScript except the pending-upload poller, which
// appears only while a manifest file is still uploading). Folders are
// native <details> disclosures — collapsible with zero script.
var listingTmpl = template.Must(template.New("listing").Parse(`<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} — HyperDrop</title>
{{.OG}}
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
    max-width: 760px; margin: 0 auto; padding: 2.2rem 1.2rem 1rem;
    color: var(--ink); background: var(--paper);
  }
  header { display: flex; align-items: center; gap: .9rem; }
  header .mark { flex: none; }
  h1 { font-size: 1.35rem; margin: 0; letter-spacing: -.01em; }
  .meta { color: var(--muted); font-size: .85rem; margin-top: .15rem; }
  .rule { height: 2px; border: 0; margin: 1.1rem 0 1.2rem;
          background: linear-gradient(90deg, var(--indigo), var(--sky)); border-radius: 1px; }
  .zip {
    display: inline-block; margin: 0 0 1.2rem; padding: .5rem 1rem;
    color: #fff; font-weight: 600; font-size: .9rem; text-decoration: none;
    background: linear-gradient(135deg, var(--indigo), var(--sky));
    border-radius: 9px; box-shadow: 0 1px 4px rgba(107, 82, 242, .35);
  }
  .zip:hover { filter: brightness(1.07); text-decoration: none; }
  .filter { display: flex; align-items: center; gap: .6rem; margin: 0 0 .9rem; }
  .filter input { flex: 1; min-width: 0; padding: .45rem .6rem; font: inherit; font-size: .92rem;
                  color: inherit; background: var(--card, transparent);
                  border: 1px solid var(--hairline); border-radius: 8px; }
  .filter input:focus { outline: 2px solid var(--sky); outline-offset: 1px; }
  .hidden { display: none !important; }
  .empty { color: var(--muted); padding: 1.2rem 0; }
  .row { display: flex; align-items: baseline; gap: .8rem;
         padding: .45rem .3rem; border-top: 1px solid var(--hairline); }
  .row .name { flex: 1; min-width: 0; overflow-wrap: anywhere; }
  a.name { color: var(--ink); }
  .row .size { color: var(--muted); font-size: .82rem;
               font-family: ui-monospace, Menlo, monospace; white-space: nowrap; }
  .row .actions { white-space: nowrap; font-size: .9rem; }
  a { color: var(--indigo); text-decoration: none; }
  a:hover { text-decoration: underline; }
  @media (prefers-color-scheme: dark) { a { color: var(--sky); } }
  details.dir { border-top: 1px solid var(--hairline); }
  details.dir > summary {
    cursor: pointer; list-style: none; display: flex; align-items: center;
    gap: .5rem; padding: .45rem .3rem; font-weight: 600; user-select: none;
  }
  details.dir > summary > span:first-of-type { min-width: 0; overflow-wrap: anywhere; }
  details.dir > summary::-webkit-details-marker { display: none; }
  .chev { flex: none; transition: transform .12s ease; color: var(--muted); }
  details[open] > summary .chev { transform: rotate(90deg); }
  .count { color: var(--muted); font-weight: 400; font-size: .8rem; }
  .children { margin-left: .55rem; padding-left: .8rem; border-left: 1px solid var(--hairline); }
  footer { margin-top: 2.5rem; padding: .9rem 0; border-top: 1px solid var(--hairline);
           display: flex; align-items: center; gap: .45rem;
           color: var(--muted); font-size: .8rem; }
  footer strong { color: var(--ink); }
  footer .sp { flex: 1 1 auto; }
  footer a { color: var(--muted); text-decoration: underline; }
  .pending { color: var(--muted); font-style: italic; }
  .note { color: var(--muted); font-size: .84rem; margin: 0 0 1.2rem; }
</style>
</head>
<body>
<header>
{{if .Folder}}{{template "foldermark" 40}}{{else}}{{template "filemark" 40}}{{end}}
<div>
  <h1>{{.Title}}</h1>
  <div class="meta">{{.Count}} file{{if ne .Count 1}}s{{end}} · {{.TotalSize}}</div>
</div>
</header>
<hr class="rule">
{{if .Site}}<a class="zip" href="{{.Site}}">Open site</a> {{end}}{{if .Count}}<a class="zip" href="/zip/{{.ID}}">Download all (.zip)</a>{{end}}
{{if .NoSiteReason}}<div class="note">{{.NoSiteReason}}</div>{{end}}
{{if .Offline}}<div class="note">The person sharing this is offline right now. The download links will work again when they reconnect.</div>{{end}}
{{if .Filter}}<div class="filter"><input id="q" type="search" placeholder="Filter {{.Count}} files by file or folder name…" autocomplete="off" spellcheck="false"><span id="qn" class="meta"></span></div>{{end}}
<main>
{{if .Count}}{{template "node" .Tree}}{{else}}<div class="empty">No files yet.</div>{{end}}
</main>
<footer>{{template "mark" 14}}<span>Shared with <strong>HyperDrop</strong></span>{{if .Gallery}}<span class="sp"></span><a href="{{.Gallery}}">View as a gallery</a>{{end}}</footer>
{{if .Filter}}<script>
// Client-side filter: a share with thousands of rows is otherwise navigable
// only by Cmd-F over a multi-megabyte page. Matching is a case-insensitive
// substring of the FILE name OR of any FOLDER name on its path — searching
// "2024" should find the folder called 2024 and everything in it, not
// nothing. A directory hides when neither it nor anything inside it matches,
// and opens while a filter is active so matches aren't buried in a collapsed
// <details>.
(function () {
  const q = document.getElementById("q"), out = document.getElementById("qn");
  const rows = Array.from(document.querySelectorAll("main .row"));
  const dirs = Array.from(document.querySelectorAll("main details.dir"));
  const names = rows.map(r => (r.querySelector(".name")?.textContent || "").toLowerCase());
  const dirNames = dirs.map(d => (d.querySelector(":scope > summary > span")?.textContent || "").toLowerCase());
  let timer;
  function apply() {
    const term = q.value.trim().toLowerCase();
    // Which directories match by their own name: everything inside one of
    // those counts as a match, however deep.
    const selfHit = dirNames.map(n => term !== "" && n.includes(term));
    const inHitDir = dirs.map((d, i) => selfHit[i] || dirs.some((o, j) => selfHit[j] && o !== d && o.contains(d)));
    let shown = 0;
    rows.forEach((row, i) => {
      const underHit = dirs.some((d, j) => inHitDir[j] && d.contains(row));
      const hit = term === "" || names[i].includes(term) || underHit;
      row.classList.toggle("hidden", !hit);
      if (hit) shown++;
    });
    // A directory is relevant if its own name matched or it still contains a
    // visible row, and its count must describe what's VISIBLE — leaving
    // "314 files" next to one match reads as a broken filter.
    dirs.forEach((d, i) => {
      const visible = d.querySelectorAll(".row:not(.hidden)").length;
      const hit = term === "" || inHitDir[i] || visible > 0;
      d.classList.toggle("hidden", !hit);
      if (term !== "" && hit) d.open = true;
      const c = d.querySelector(":scope > summary .count");
      if (c) {
        const total = c.dataset.total;
        const n = term === "" ? total : visible;
        c.textContent = n + " file" + (n === "1" || n === 1 ? "" : "s") +
          (term !== "" && visible < Number(total) ? " matching" : "");
      }
    });
    out.textContent = term === "" ? "" : shown + " of " + rows.length + " match";
  }
  q.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(apply, 120); });
  q.addEventListener("search", apply);
})();
</script>{{end}}
{{if .AnyPending}}<script>
const shareID = {{.ID}};
async function tick() {
  try {
    const res = await fetch("/share/" + shareID + "/status", {cache: "no-store"});
    if (res.status === 404 || res.status === 401) { location.reload(); return; }
    const st = await res.json();
    if (st.complete) { location.reload(); return; }
    for (const f of st.files) {
      const row = document.querySelector('[data-slug="' + f.slug + '"]');
      if (!row) continue;
      const pct = Math.min(100, Math.floor(f.bytes * 100 / Math.max(f.size, 1)));
      row.querySelector(".pendpct").textContent =
        f.complete ? "ready — refresh" : "uploading… " + pct + "%";
    }
  } catch (e) { /* keep polling */ }
  setTimeout(tick, 1500);
}
tick();
</script>{{end}}
</body>
</html>
{{define "mark"}}<svg class="mark" width="{{.}}" height="{{.}}" viewBox="0 0 64 64" aria-hidden="true"><defs><linearGradient id="g{{.}}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#6B52F2"/><stop offset="1" stop-color="#1CADF8"/></linearGradient></defs><rect width="64" height="64" rx="14" fill="url(#g{{.}})"/><path d="M32 14 L46 31 H38 V46 H26 V31 H18 Z" fill="#fff"/></svg>{{end}}
{{define "foldermark"}}<svg class="mark" width="{{.}}" height="{{.}}" viewBox="0 0 64 64" aria-hidden="true"><defs><linearGradient id="gdir{{.}}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#6B52F2"/><stop offset="1" stop-color="#1CADF8"/></linearGradient></defs><rect width="64" height="64" rx="14" fill="url(#gdir{{.}})"/><path d="M12 20 a3 3 0 0 1 3 -3 h11 l5 5 h18 a3 3 0 0 1 3 3 v19 a3 3 0 0 1 -3 3 H15 a3 3 0 0 1 -3 -3 Z" fill="#fff"/></svg>{{end}}
{{define "filemark"}}<svg class="mark" width="{{.}}" height="{{.}}" viewBox="0 0 64 64" aria-hidden="true"><defs><linearGradient id="gdoc{{.}}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#6B52F2"/><stop offset="1" stop-color="#1CADF8"/></linearGradient></defs><rect width="64" height="64" rx="14" fill="url(#gdoc{{.}})"/><path d="M22 14 h13 l9 9 v25 a3 3 0 0 1 -3 3 H22 a3 3 0 0 1 -3 -3 V17 a3 3 0 0 1 3 -3 Z" fill="#fff"/><path d="M35 14 l9 9 h-9 Z" fill="#6B52F2" fill-opacity=".45"/></svg>{{end}}
{{define "node"}}{{range .Dirs}}<details class="dir"{{if .Open}} open{{end}}>
<summary><svg class="chev" width="10" height="10" viewBox="0 0 10 10"><path d="M3 1 L7 5 L3 9" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg><span>{{.Name}}</span><span class="count" data-total="{{.Count}}">{{.Count}} file{{if ne .Count 1}}s{{end}}</span></summary>
<div class="children">{{template "node" .}}</div>
</details>{{end}}{{range .Files}}{{if .Pending}}<div class="row" data-slug="{{.Slug}}">
<span class="name pending">{{.Name}}</span>
<span class="size">{{.Size}}</span>
<span class="actions pending pendpct">uploading…</span>
</div>{{else}}<div class="row">
<a class="name" href="{{.View}}">{{.Name}}</a>
<span class="size">{{.Size}}</span>
<span class="actions"><a href="{{.View}}">View</a> · <a href="{{.Down}}">Download</a></span>
</div>{{end}}{{end}}{{end}}`))

// listingFile is one file row. Name is display-only (basename after tree
// building); View/Down are prebuilt slug hrefs so URLs never carry names.
type listingFile struct {
	Name    string
	View    string
	Down    string
	Size    string
	Pending bool
	Slug    string // set only for pending rows (the poller's row key)
}

// treeNode is one folder level of a share's file tree.
type treeNode struct {
	Name  string
	Count int // files anywhere beneath this node
	Dirs  []*treeNode
	Files []listingFile
	// Open renders this directory expanded. Set per node (not read off the
	// page data) because the recursive "node" template rebinds $ to the node
	// it was handed.
	Open bool
	// byName indexes Dirs while the tree is being built. A linear scan per
	// path segment made buildTree O(files × sibling dirs) — a node_modules-
	// shaped share (50k files over 5k sibling directories) is ~10^8 string
	// compares per uncached /share request on a 1-vCPU box. Dropped after the
	// build so it never reaches the template.
	byName map[string]*treeNode
}

// setTreeOpen marks every directory in the tree expanded (or not).
func setTreeOpen(n *treeNode, open bool) {
	if n == nil {
		return
	}
	n.Open = open
	for _, d := range n.Dirs {
		setTreeOpen(d, open)
	}
}

// buildTree turns slash-separated relative paths (in Name) into a nested
// tree: folders first, then files, both sorted case-insensitively; file
// Names are reduced to basenames.
func buildTree(files []listingFile) *treeNode {
	root := &treeNode{}
	for _, f := range files {
		segs := strings.Split(f.Name, "/")
		node := root
		for _, dir := range segs[:len(segs)-1] {
			node.Count++
			node = node.child(dir)
		}
		node.Count++
		f.Name = segs[len(segs)-1]
		node.Files = append(node.Files, f)
	}
	root.sortRec()
	return root
}

func (n *treeNode) child(name string) *treeNode {
	if d, ok := n.byName[name]; ok {
		return d
	}
	d := &treeNode{Name: name}
	if n.byName == nil {
		n.byName = map[string]*treeNode{}
	}
	n.byName[name] = d
	n.Dirs = append(n.Dirs, d)
	return d
}

// sortRec orders each level case-insensitively and releases the build index.
// The sort keys are computed once per node rather than inside the comparator,
// which used to lowercase both operands on every one of the O(n log n)
// comparisons.
func (n *treeNode) sortRec() {
	n.byName = nil
	sortByLowerName(n.Dirs, func(d *treeNode) string { return d.Name })
	sortByLowerName(n.Files, func(f listingFile) string { return f.Name })
	for _, d := range n.Dirs {
		d.sortRec()
	}
}

func sortByLowerName[T any](items []T, name func(T) string) {
	keys := make([]string, len(items))
	for i, it := range items {
		keys[i] = strings.ToLower(name(it))
	}
	sort.Sort(&byKey[T]{items: items, keys: keys})
}

// byKey sorts items alongside their precomputed keys.
type byKey[T any] struct {
	items []T
	keys  []string
}

func (b *byKey[T]) Len() int           { return len(b.items) }
func (b *byKey[T]) Less(i, j int) bool { return b.keys[i] < b.keys[j] }
func (b *byKey[T]) Swap(i, j int) {
	b.items[i], b.items[j] = b.items[j], b.items[i]
	b.keys[i], b.keys[j] = b.keys[j], b.keys[i]
}

type listingData struct {
	ID         string
	Title      string
	Folder     bool
	Count      int
	TotalSize  string
	Tree       *treeNode
	AnyPending bool
	// Expand: open every directory on load. Cheap and friendly for a normal
	// share; past listingCollapseAbove files it makes the browser lay out
	// thousands of rows at once, so big shares open collapsed instead.
	Expand bool
	// Filter: show the name filter box (only worth its script past a size
	// where scanning by eye stops working).
	Filter bool
	// Site is the /site URL of this share's entry point, when it has one that
	// resolves. Non-empty only on ?files=1, since otherwise the page would
	// have redirected there.
	Site string
	// Gallery is /share/{id} when this share is a media share, whose plain
	// address renders the gallery. Non-empty only on ?files=1, for the same
	// reason as Site, and never alongside it: media with entry is refused.
	// Rendered as the footer's "View as a gallery" link, the mirror of the
	// gallery page's own "View as a file list", so the two ways across read
	// as the same control.
	Gallery string
	// NoSiteReason explains, in one line, why a share holding HTML does not
	// render as a site. Only the password case: an unstyled page with no
	// explanation is the confusing outcome this prevents.
	NoSiteReason string
	// Offline marks a stream share whose owner's client is not connected right
	// now: the listing itself still renders (its metadata never lived on
	// disk in the first place), but every link on it would 503 until the
	// owner reconnects, so the page says so instead of leaving that to be
	// discovered one dead link at a time.
	Offline bool
	OG      template.HTML
}

func (h *handler) sharePage(w http.ResponseWriter, r *http.Request) {
	sh, ok := h.loadPublicShare(w, r)
	if !ok {
		return
	}
	// Every unfurler is answered here, before the single-file redirect:
	// unfurlers that don't follow redirects would otherwise see nothing at
	// all.
	if isUnfurler(r.UserAgent()) {
		if len(sh.Files) == 1 {
			h.renderCard(w, h.fileCard(r, sh, sh.Files[0]))
		} else {
			h.renderCard(w, h.shareCard(r, sh))
		}
		return
	}
	id := sh.ID
	// A media share IS a gallery: the link opens the pictures rather than the
	// file list they are built from. ?files=1 is the listing's own address and
	// the way back, the same escape hatch a site entry uses.
	//
	// Ahead of the single-file redirect, so a gallery of one photo still opens
	// as a gallery: the owner chose the kind deliberately, and handing over
	// the raw image instead would answer a different question.
	if sh.Media && r.URL.Query().Get("files") != "1" {
		h.galleryPage(w, r, sh)
		return
	}
	// A share with an entry point IS a site: the link opens the page rather
	// than the file list it is built from. ?files=1 is the listing's own
	// address and the only way back, since the site page is the user's own
	// HTML and injecting a way back into it would corrupt their document.
	//
	// Ahead of the single-file redirect so a one-page share with an entry
	// still lands on its /site URL, where a relative reference could resolve,
	// rather than on the /view slug URL, where none can.
	if site := siteEntryURL(sh); site != "" && r.URL.Query().Get("files") != "1" {
		if sh.AnyPending() {
			h.renderWaiting(w, sh, nil, true)
			return
		}
		http.Redirect(w, r, site, http.StatusFound)
		return
	}
	// A share of one file hands out that file, which is what a link to a
	// single document should do. Listing opts out: the owner asked for the
	// page, and for a file no browser renders it is the only View link there
	// is. After the gallery and site branches, which answer the same question
	// and already won.
	if len(sh.Files) == 1 && !sh.Listing {
		http.Redirect(w, r, "/view/"+id+"/"+sh.Files[0].Slug, http.StatusFound)
		return
	}

	title := sh.Name
	if title == "" {
		title = fmt.Sprintf("%d files", len(sh.Files))
	}
	var total int64
	files := make([]listingFile, 0, len(sh.Files))
	for _, f := range sh.Files {
		total += f.Size
		files = append(files, listingFile{
			Name:    f.Path,
			View:    viewURL(sh, f),
			Down:    "/download/" + id + "/" + f.Slug,
			Size:    humanSize(f.Size),
			Pending: f.Pending,
			Slug:    f.Slug,
		})
	}
	tree := buildTree(files)
	setTreeOpen(tree, len(sh.Files) <= listingCollapseAbove)
	data := listingData{ID: id, Title: title, Folder: sh.Folder, Count: len(sh.Files),
		TotalSize: humanSize(total), Tree: tree, AnyPending: sh.AnyPending(),
		Expand: len(sh.Files) <= listingCollapseAbove,
		Filter: len(sh.Files) >= listingFilterAbove,
		Site:   siteEntryURL(sh), NoSiteReason: noSiteReason(sh),
		Gallery: galleryBackURL(sh),
		Offline: sh.Stream && !h.streamReg.Online(sh.ID),
		OG:      h.shareCard(r, sh).tags()}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	noIndex(w)
	listingTmpl.Execute(w, data)
}

// Listing behaviour thresholds. Below collapse, everything opens as before;
// at/above filter, the page gains a name filter (a thousand rows can't be
// scanned by eye).
const (
	listingCollapseAbove = 200
	listingFilterAbove   = 50
)

// humanSize renders a size in binary units (1024): the listing page and the
// preview cards. byteText (health.go) is the decimal twin; both share
// formatBytes so the loop is maintained once.
func humanSize(n int64) string { return formatBytes(n, 1024, "KMGTPE") }

func formatBytes(n, unit int64, units string) string {
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := unit, 0
	for v := n / unit; v >= unit && exp < len(units)-1; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), units[exp])
}
