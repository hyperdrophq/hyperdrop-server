package api

import "html/template"

// galleryTmpl is a media share's public page: a justified thumbnail grid, a
// lightbox, sorting, filtering, search and a slideshow.
//
// Self-contained like every other public page here: inline CSS, inline
// vanilla JS, inline SVG, no request to anything but this server. It renders
// on the APP origin (isPagePath) while every picture it points at is an
// absolute URL on the FILE origin, so a viewer's cookie reaches the bytes
// (openDests honours image, video and audio) and no uploaded file is ever
// same-origin with this page.
//
// Two mechanical constraints shape the source below. A Go raw string cannot
// hold a backtick, so the script uses no template literals; and html/template
// parses what is inside <script>, so the script carries no regex literals and
// the one action in a script is the item JSON, which json.Marshal has already
// escaped out of </script>.
//
// The grid is justified by FLEXBOX rather than by measurement: each tile
// carries a flex-grow proportional to its aspect ratio, and flex-wrap fills
// each line, so a 2,000-item gallery lays out as fast as a 20-item one and a
// resize costs no JavaScript except at the one breakpoint where the tile
// height itself changes. Tiles crop (object-fit: cover) rather than
// distorting, and the grid's ::after with an enormous flex-grow stops the
// last line stretching its two survivors across the whole width.
var galleryTmpl = template.Must(template.New("gallery").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>{{.Title}}</title>
{{.OG}}
<style>
:root{
  --ink:#1D1D1F; --paper:#FFFFFF; --muted:#6E6E73; --hairline:#E5E5EA;
  --tile:#EFEFF4; --chip:#F2F2F7; --chipOn:#1D1D1F; --chipOnInk:#FFFFFF;
  --indigo:#6B52F2; --sky:#1CADF8; --rh:180px; --gap:5px;
}
@media (prefers-color-scheme: dark){
  :root{ --ink:#F5F5F7; --paper:#131315; --muted:#9A9AA0; --hairline:#2E2E33;
         --tile:#1E1E22; --chip:#232329; --chipOn:#F5F5F7; --chipOnInk:#131315; }
}
*{box-sizing:border-box}
html,body{overflow-x:hidden}
body{margin:0;background:var(--paper);color:var(--ink);
     font:15px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
     -webkit-text-size-adjust:100%}
a{color:inherit;text-decoration:none}
.wrap{max-width:1600px;margin:0 auto;padding:0 14px 60px}
.bar{display:flex;align-items:center;gap:12px;padding:18px 0 12px}
.bar .mark{flex:none;border-radius:9px}
h1{font-size:19px;margin:0;letter-spacing:-.01em;overflow-wrap:anywhere}
.sub{color:var(--muted);font-size:12.5px;margin-top:2px}
.grow{flex:1 1 auto;min-width:0}
.btn{display:inline-flex;align-items:center;gap:6px;min-height:36px;padding:0 13px;
     border:1px solid var(--hairline);border-radius:9px;background:transparent;
     color:inherit;font:inherit;font-size:13.5px;cursor:pointer;white-space:nowrap}
.btn:hover{border-color:var(--muted)}
.btn.primary{border:0;color:#fff;font-weight:600;
             background:linear-gradient(135deg,var(--indigo),var(--sky))}
.btn.primary:hover{filter:brightness(1.07)}
.tools{display:flex;align-items:center;gap:8px;padding:4px 0 12px;
       position:sticky;top:0;z-index:5;background:var(--paper);
       border-bottom:1px solid var(--hairline);margin-bottom:14px}
.chips{display:flex;gap:6px;overflow-x:auto;scrollbar-width:none;-ms-overflow-style:none}
.chips::-webkit-scrollbar{display:none}
.chip{min-height:32px;padding:0 12px;border-radius:16px;border:0;background:var(--chip);
      color:inherit;font:inherit;font-size:13px;cursor:pointer;white-space:nowrap;
      display:inline-flex;align-items:center;gap:5px}
.chip[aria-pressed="true"]{background:var(--chipOn);color:var(--chipOnInk)}
.chip .n{opacity:.6;font-variant-numeric:tabular-nums}
input[type=search],select{min-height:34px;padding:0 9px;font:inherit;font-size:13.5px;
  color:inherit;background:var(--chip);border:1px solid transparent;border-radius:9px}
input[type=search]{width:190px}
input[type=search]:focus,select:focus{outline:2px solid var(--sky);outline-offset:1px}
.ghead{font-size:14px;font-weight:600;margin:22px 0 9px;color:var(--muted)}
.ghead:first-child{margin-top:0}
.grid{display:flex;flex-wrap:wrap;gap:var(--gap)}
.grid::after{content:"";flex-grow:999999}
.tile{position:relative;height:var(--rh);flex:1 1 auto;min-width:80px;
      border-radius:8px;overflow:hidden;background:var(--tile);display:block;cursor:zoom-in}
.tile img{width:100%;height:100%;object-fit:cover;display:block;
          transition:transform .18s ease}
.tile:hover img{transform:scale(1.035)}
.tile:focus{outline:3px solid var(--sky);outline-offset:2px}
.tile .glyph{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;
             color:var(--muted)}
.tile .cap{position:absolute;left:0;right:0;bottom:0;padding:16px 8px 6px;font-size:11.5px;
           color:#fff;background:linear-gradient(transparent,rgba(0,0,0,.62));
           overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.badge{position:absolute;right:6px;bottom:6px;padding:1px 6px;border-radius:5px;
       background:rgba(0,0,0,.62);color:#fff;font-size:11px;font-variant-numeric:tabular-nums;
       display:flex;align-items:center;gap:4px}
.pend{display:flex;align-items:center;justify-content:center;color:var(--muted);
      font-size:12px;padding:8px;text-align:center;height:100%;
      background:repeating-linear-gradient(115deg,var(--tile),var(--tile) 12px,transparent 12px,transparent 24px)}
.rows{border-top:1px solid var(--hairline)}
.row{display:flex;align-items:center;gap:12px;padding:9px 4px;
     border-bottom:1px solid var(--hairline)}
.row .nm{flex:1 1 auto;min-width:0;overflow-wrap:anywhere}
.row .sz{color:var(--muted);font-size:12.5px;font-variant-numeric:tabular-nums;white-space:nowrap}
.row .lk{white-space:nowrap;font-size:13px}
.row .lk a{color:var(--indigo)}
@media (prefers-color-scheme: dark){.row .lk a{color:var(--sky)}}
.row .lk a:hover{text-decoration:underline}
.empty{color:var(--muted);padding:40px 0;text-align:center}
footer{margin-top:36px;padding:14px 0;border-top:1px solid var(--hairline);
       display:flex;align-items:center;gap:10px;flex-wrap:wrap;
       color:var(--muted);font-size:12.5px}
footer strong{color:var(--ink)}
footer .sp{flex:1 1 auto}
footer a{color:var(--muted);text-decoration:underline}
.hide{display:none !important}
/* The lightbox covers the page, so the page must stop scrolling under it.
   overflow-x:hidden above makes HTML the scroll container, which is why this
   cannot be set on body. */
html.lbopen,html.lbopen body{overflow:hidden}

/* The lightbox is always dark: that is what a picture wants behind it. */
.lb{position:fixed;inset:0;z-index:50;background:#000;color:#fff;
    display:flex;flex-direction:column}
.lb:focus{outline:none}
.lb .top,.lb .bot{display:flex;align-items:center;gap:10px;padding:10px 14px;
                  background:rgba(0,0,0,.55);flex:none;z-index:2}
.lb .top{padding-top:calc(10px + env(safe-area-inset-top))}
.lb .bot{padding-bottom:calc(10px + env(safe-area-inset-bottom));font-size:12.5px;color:#c9c9cf}
.lb .name{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
          font-size:14px}
.lb .stage{flex:1 1 auto;position:relative;display:flex;align-items:center;
           justify-content:center;overflow:auto;min-height:0}
.lb .stage img{max-width:100%;max-height:100%;object-fit:contain;display:block;cursor:zoom-in}
.lb .stage img.zoom{max-width:none;max-height:none;cursor:zoom-out}
.lb .stage video{max-width:100%;max-height:100%;background:#000}
.lb .pane{display:flex;flex-direction:column;align-items:center;gap:18px;padding:20px;
          width:min(560px,92vw);text-align:center}
.lb .pane img{width:230px;height:230px;object-fit:cover;border-radius:12px}
.lb .pane audio{width:100%}
.lb .nav{position:absolute;top:50%;transform:translateY(-50%);width:46px;height:76px;
         border:0;border-radius:10px;background:rgba(255,255,255,.10);color:#fff;
         cursor:pointer;display:flex;align-items:center;justify-content:center;z-index:3}
.lb .nav:hover{background:rgba(255,255,255,.2)}
.lb .prev{left:10px} .lb .next{right:10px}
.lb .ico{width:38px;height:38px;min-height:38px;padding:0;border:0;border-radius:9px;
         background:rgba(255,255,255,.10);color:#fff;cursor:pointer;
         display:inline-flex;align-items:center;justify-content:center}
.lb .ico:hover{background:rgba(255,255,255,.2)}
.lb .ico[aria-pressed="true"]{background:#fff;color:#000}
#lbplay .halt{display:none}
#lbplay[aria-pressed="true"] .go{display:none}
#lbplay[aria-pressed="true"] .halt{display:inline}
.lb .count{font-variant-numeric:tabular-nums;color:#c9c9cf;font-size:12.5px}
.lb .flash{position:absolute;left:50%;bottom:76px;transform:translateX(-50%);
           padding:7px 14px;border-radius:999px;background:rgba(255,255,255,.16);
           font-size:12.5px;opacity:0;transition:opacity .18s ease;pointer-events:none;z-index:4}
.lb .flash.on{opacity:1}
@media (max-width:700px){
  :root{--gap:3px}
  .wrap{padding:0 8px 40px}
  /* The kind chips get their own line on a phone. Sharing one with the
     search box and the sort menu squeezed them to "Vi..." and hid the rest,
     which is worse than a second row. */
  .tools{flex-wrap:wrap}
  .tools .grow{display:none}
  .chips{order:3;flex:1 0 100%;padding-top:5px}
  input[type=search]{flex:1 1 auto;width:auto;min-width:0}
  .lb .nav{width:38px;height:60px;background:rgba(255,255,255,.06)}
}
@media (prefers-reduced-motion: reduce){
  .tile img,.lb .flash{transition:none}
  .tile:hover img{transform:none}
}
</style>
</head>
<body>
<div class="wrap">

<header class="bar">
<svg class="mark" width="34" height="34" viewBox="0 0 64 64" aria-hidden="true"><defs><linearGradient id="gm" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#6B52F2"/><stop offset="1" stop-color="#1CADF8"/></linearGradient></defs><rect width="64" height="64" rx="14" fill="url(#gm)"/><path d="M32 14 L46 31 H38 V46 H26 V31 H18 Z" fill="#fff"/></svg>
<div class="grow">
  <h1>{{.Title}}</h1>
  <div class="sub" id="sub">{{.Count}} file{{if ne .Count 1}}s{{end}} &middot; {{.TotalSize}}</div>
</div>
<a class="btn primary" href="{{.ZipURL}}">Download all</a>
</header>

<nav class="tools">
  <div class="chips" id="chips"></div>
  <div class="grow"></div>
  <input id="q" type="search" placeholder="Search" autocomplete="off" spellcheck="false" aria-label="Search this gallery"{{if not .Search}} class="hide"{{end}}>
  <select id="sort" aria-label="Sort by">
    <option value="date-desc">Newest first</option>
    <option value="date-asc">Oldest first</option>
    <option value="name-asc">Name A to Z</option>
    <option value="name-desc">Name Z to A</option>
    <option value="size-desc">Largest first</option>
    <option value="size-asc">Smallest first</option>
  </select>
  <button class="btn" id="dens" title="Thumbnail size" aria-label="Thumbnail size">
    <svg width="15" height="15" viewBox="0 0 16 16" aria-hidden="true"><rect x="1" y="1" width="6" height="6" rx="1.4" fill="currentColor"/><rect x="9" y="1" width="6" height="6" rx="1.4" fill="currentColor"/><rect x="1" y="9" width="6" height="6" rx="1.4" fill="currentColor"/><rect x="9" y="9" width="6" height="6" rx="1.4" fill="currentColor"/></svg>
  </button>
</nav>

<main>
  <div id="groups"></div>
  <section id="filesec" class="hide">
    <h2 class="ghead">Files</h2>
    <div class="rows" id="filelist"></div>
  </section>
  <p id="empty" class="empty hide">Nothing here matches.</p>
</main>

<footer>
  <span>Shared with <strong>HyperDrop</strong></span>
  <span class="sp"></span>
  <a href="{{.FilesURL}}">View as a file list</a>
</footer>
</div>

<div id="lb" class="lb hide" role="dialog" aria-modal="true" aria-label="Media viewer" tabindex="-1">
  <div class="top">
    <span class="name" id="lbname"></span>
    <span class="count" id="lbcount"></span>
    <button class="ico" id="lbplay" aria-pressed="false" title="Slideshow" aria-label="Slideshow">
      <svg class="go" width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><path d="M4 2.5 L13 8 L4 13.5 Z" fill="currentColor"/></svg>
      <svg class="halt" width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><rect x="3.5" y="3.5" width="9" height="9" rx="1.5" fill="currentColor"/></svg>
    </button>
    <button class="ico" id="lbclose" title="Close" aria-label="Close">
      <svg width="15" height="15" viewBox="0 0 16 16" aria-hidden="true"><path d="M3 3 L13 13 M13 3 L3 13" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"/></svg>
    </button>
  </div>
  <div class="stage" id="lbstage"></div>
  <button class="nav prev" id="lbprev" title="Previous" aria-label="Previous">
    <svg width="17" height="17" viewBox="0 0 16 16" aria-hidden="true"><path d="M10.5 2 L4.5 8 L10.5 14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/></svg>
  </button>
  <button class="nav next" id="lbnext" title="Next" aria-label="Next">
    <svg width="17" height="17" viewBox="0 0 16 16" aria-hidden="true"><path d="M5.5 2 L11.5 8 L5.5 14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/></svg>
  </button>
  <div class="flash" id="lbflash"></div>
  <div class="bot">
    <span class="name" id="lbmeta"></span>
    <button class="ico" id="lbcopy" title="Copy link to this item" aria-label="Copy link to this item">
      <svg width="15" height="15" viewBox="0 0 16 16" aria-hidden="true"><path d="M6.5 9.5 a3 3 0 0 0 4.2 0 l2-2 a3 3 0 0 0 -4.2 -4.2 l-1 1 M9.5 6.5 a3 3 0 0 0 -4.2 0 l-2 2 a3 3 0 0 0 4.2 4.2 l1 -1" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>
    </button>
    <a class="ico" id="lbdown" title="Download" aria-label="Download" download>
      <svg width="15" height="15" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 2 V10 M4.5 7 L8 10.5 L11.5 7 M3 13 H13" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>
    </a>
  </div>
</div>

<script type="application/json" id="data" data-share="{{.ID}}">{{.Items}}</script>
<script>
(function(){
"use strict";
var dataEl = document.getElementById("data");
var ITEMS = [];
try { ITEMS = JSON.parse(dataEl.textContent) || []; } catch (e) { ITEMS = []; }

var groupsEl = document.getElementById("groups");
var fileSec = document.getElementById("filesec");
var fileList = document.getElementById("filelist");
var emptyEl = document.getElementById("empty");
var chipsEl = document.getElementById("chips");
var qEl = document.getElementById("q");
var sortEl = document.getElementById("sort");
var densEl = document.getElementById("dens");
var subEl = document.getElementById("sub");

var KINDS = ["photo", "video", "audio", "file"];
var LABELS = {photo: "Photos", video: "Videos", audio: "Audio", file: "Files"};
var ONE = {photo: "photo", video: "video", audio: "audio file", file: "file"};
// Tile heights, smallest first, indexed by state.dens. Two sets, because a
// 180 px row that fits eight photos on a laptop fits ONE on a phone: the tile
// width is this times the aspect ratio, so the number has to know how wide
// the viewport is. The script sets --rh from it as an inline style, which is
// why there is no media query for the height.
var WIDE = [130, 180, 250], NARROW = [90, 120, 170];
var NARROW_AT = 700;
var SLIDE_MS = 4000;

function densities(){
  return window.innerWidth < NARROW_AT ? NARROW : WIDE;
}

var state = {kind: "all", q: "", sort: "", dens: 1, shown: []};

/* ---------- formatting ---------- */

function esc(s){
  return String(s).split("&").join("&amp;").split("<").join("&lt;")
                  .split(">").join("&gt;").split('"').join("&quot;");
}

function fmtSize(n){
  if (n < 1024) return n + " B";
  var u = ["KB", "MB", "GB", "TB"], i = -1, v = n;
  do { v = v / 1024; i++; } while (v >= 1024 && i < u.length - 1);
  return (v < 10 ? v.toFixed(1) : Math.round(v)) + " " + u[i];
}

function fmtDur(ms){
  if (!ms || ms < 0) return "";
  var s = Math.round(ms / 1000);
  var h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), r = s % 60;
  var two = function(x){ return x < 10 ? "0" + x : "" + x; };
  return h > 0 ? h + ":" + two(m) + ":" + two(r) : m + ":" + two(r);
}

function dateOf(it){
  var raw = it.ta || it.ca;
  if (!raw) return null;
  var d = new Date(raw);
  return isNaN(d.getTime()) ? null : d;
}

function fmtDate(d){
  if (!d) return "";
  try {
    return d.toLocaleDateString(undefined, {year: "numeric", month: "long", day: "numeric"});
  } catch (e) { return d.toDateString(); }
}

function sameDay(a, b){
  return a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() &&
         a.getDate() === b.getDate();
}

function groupLabel(d){
  if (!d) return "No date";
  var now = new Date();
  if (sameDay(d, now)) return "Today";
  if (sameDay(d, new Date(now.getTime() - 86400000))) return "Yesterday";
  try {
    if (d.getFullYear() === now.getFullYear()) {
      return d.toLocaleDateString(undefined, {month: "long"});
    }
    return d.toLocaleDateString(undefined, {year: "numeric", month: "long"});
  } catch (e) { return "" + d.getFullYear(); }
}

function aspect(it){
  if (it.w > 0 && it.h > 0) return Math.min(3.2, Math.max(0.4, it.w / it.h));
  return 1;
}

function lower(s){ return String(s).toLowerCase(); }

/* ---------- selection ---------- */

function matches(it, term){
  if (term === "") return true;
  return lower(it.p || it.n).indexOf(term) >= 0;
}

function counts(){
  var c = {all: 0, photo: 0, video: 0, audio: 0, file: 0};
  for (var i = 0; i < ITEMS.length; i++) {
    if (!matches(ITEMS[i], state.q)) continue;
    c.all++;
    c[ITEMS[i].k] = (c[ITEMS[i].k] || 0) + 1;
  }
  return c;
}

function sortItems(list){
  var parts = state.sort.split("-");
  var key = parts[0], dir = parts[1] === "asc" ? 1 : -1;
  list.sort(function(a, b){
    var r = 0;
    if (key === "name") {
      r = lower(a.n) < lower(b.n) ? -1 : (lower(a.n) > lower(b.n) ? 1 : 0);
    } else if (key === "size") {
      r = a.z - b.z;
    } else {
      var da = dateOf(a), db = dateOf(b);
      r = (da ? da.getTime() : 0) - (db ? db.getTime() : 0);
    }
    if (r !== 0) return r * dir;
    // A stable tiebreak, so two photos taken in the same second do not swap
    // places between renders.
    return lower(a.n) < lower(b.n) ? -1 : (lower(a.n) > lower(b.n) ? 1 : 0);
  });
  return list;
}

function selected(){
  var out = [];
  for (var i = 0; i < ITEMS.length; i++) {
    var it = ITEMS[i];
    if (state.kind !== "all" && it.k !== state.kind) continue;
    if (!matches(it, state.q)) continue;
    out.push(it);
  }
  return sortItems(out);
}

/* ---------- rendering ---------- */

var PLAY_SVG = '<svg width="11" height="11" viewBox="0 0 16 16" aria-hidden="true"><path d="M4 2.5 L13 8 L4 13.5 Z" fill="currentColor"/></svg>';
var NOTE_SVG = '<svg width="34" height="34" viewBox="0 0 24 24" aria-hidden="true"><path d="M9 18V6l10-2v12" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/><circle cx="7" cy="18" r="2" fill="none" stroke="currentColor" stroke-width="1.6"/><circle cx="17" cy="16" r="2" fill="none" stroke="currentColor" stroke-width="1.6"/></svg>';
var DOC_SVG = '<svg width="30" height="30" viewBox="0 0 24 24" aria-hidden="true"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><path d="M14 3v5h5" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/></svg>';

function tileHTML(it, index, rowHeight){
  var a = aspect(it);
  var w = Math.round(rowHeight * a);
  var style = "flex-grow:" + a.toFixed(4) + ";flex-basis:" + w + "px;width:" + w + "px";
  var inner;
  if (it.pd) {
    inner = '<div class="pend">' + esc(it.n) + '<br>uploading&hellip;</div>';
  } else if (it.k === "audio") {
    inner = it.t
      ? '<img loading="lazy" decoding="async" src="' + esc(it.t) + '" alt="">'
      : '<div class="glyph">' + NOTE_SVG + '</div>';
    inner += '<div class="cap">' + esc(it.n) + '</div>';
  } else {
    inner = '<img loading="lazy" decoding="async" src="' + esc(it.t || it.v) +
            '" alt="' + esc(it.n) + '">';
  }
  if (it.k === "video" && !it.pd) {
    inner += '<span class="badge">' + PLAY_SVG + (fmtDur(it.ms) || "") + '</span>';
  }
  // A pending tile is a div rather than a link (there is nothing to open
  // yet), so it is given a tab stop of its own: without one the arrows would
  // dead-end on it and its place in the grid would not match its index.
  var tag = it.pd ? "div" : "a";
  var href = it.pd ? ' tabindex="0"' : ' href="' + esc(it.v) + '"';
  return "<" + tag + ' class="tile" style="' + style + '"' + href +
         ' data-i="' + index + '">' + inner + "</" + tag + ">";
}

function rowHTML(it){
  var right = it.pd
    ? '<span class="sz">uploading&hellip;</span>'
    : '<span class="sz">' + fmtSize(it.z) + '</span>' +
      '<span class="lk"><a href="' + esc(it.v) + '">View</a> &middot; ' +
      '<a href="' + esc(it.d) + '">Download</a></span>';
  return '<div class="row"><span class="nm">' + esc(it.p || it.n) + '</span>' + right + '</div>';
}

function render(){
  var list = selected();
  state.shown = [];
  var media = [], files = [];
  for (var i = 0; i < list.length; i++) {
    if (list[i].k === "file") files.push(list[i]); else media.push(list[i]);
  }
  var rowHeight = densities()[state.dens];
  document.documentElement.style.setProperty("--rh", rowHeight + "px");

  var byDate = state.sort.indexOf("date") === 0;
  var html = "", open = false, last = null;
  for (var j = 0; j < media.length; j++) {
    var it = media[j];
    state.shown.push(it);
    if (byDate) {
      var label = groupLabel(dateOf(it));
      if (label !== last) {
        if (open) html += "</div>";
        html += '<h2 class="ghead">' + esc(label) + '</h2><div class="grid">';
        open = true;
        last = label;
      }
    } else if (!open) {
      html += '<div class="grid">';
      open = true;
    }
    html += tileHTML(it, state.shown.length - 1, rowHeight);
  }
  if (open) html += "</div>";
  groupsEl.innerHTML = html;
  tileList = Array.prototype.slice.call(groupsEl.querySelectorAll(".tile"));

  if (files.length) {
    var fh = "";
    for (var k = 0; k < files.length; k++) fh += rowHTML(files[k]);
    fileList.innerHTML = fh;
    fileSec.classList.remove("hide");
  } else {
    fileList.innerHTML = "";
    fileSec.classList.add("hide");
  }
  emptyEl.classList.toggle("hide", media.length + files.length > 0);
  renderChips();
}

// Which chips EXIST is a property of the whole gallery, computed once. Only
// the counts follow the search: recomputing the set as well made the row
// vanish the moment a search narrowed to one kind, taking the way back to
// All with it.
var presentKinds = (function(){
  var seen = {}, out = [];
  for (var i = 0; i < ITEMS.length; i++) seen[ITEMS[i].k] = true;
  for (var j = 0; j < KINDS.length; j++) if (seen[KINDS[j]]) out.push(KINDS[j]);
  return out;
})();

function renderChips(){
  // With one kind the chips would say nothing the header does not.
  if (presentKinds.length < 2) { chipsEl.innerHTML = ""; return; }
  var c = counts();
  var html = '<button class="chip" data-k="all" aria-pressed="' + (state.kind === "all") +
             '">All <span class="n">' + c.all + '</span></button>';
  for (var j = 0; j < presentKinds.length; j++) {
    var k = presentKinds[j];
    html += '<button class="chip" data-k="' + k + '" aria-pressed="' + (state.kind === k) +
            '">' + LABELS[k] + ' <span class="n">' + c[k] + '</span></button>';
  }
  chipsEl.innerHTML = html;
}

/* A thumbnail that will not decode is a picture no browser could open (a raw
   file shared from a terminal, say). The error event does not bubble, so this
   listens in the capture phase and swaps the tile for a glyph rather than
   leaving a broken-image icon in the grid. */
groupsEl.addEventListener("error", function(ev){
  var t = ev.target;
  if (!t || t.tagName !== "IMG") return;
  var tile = t.parentNode;
  if (!tile || !tile.classList || !tile.classList.contains("tile")) return;
  t.style.display = "none";
  if (!tile.querySelector(".glyph")) {
    var g = document.createElement("div");
    g.className = "glyph";
    g.innerHTML = DOC_SVG;
    tile.appendChild(g);
  }
}, true);

/* ---------- lightbox ---------- */

var lb = document.getElementById("lb");
var stage = document.getElementById("lbstage");
var lbName = document.getElementById("lbname");
var lbMeta = document.getElementById("lbmeta");
var lbCount = document.getElementById("lbcount");
var lbDown = document.getElementById("lbdown");
var lbCopy = document.getElementById("lbcopy");
var lbPlay = document.getElementById("lbplay");
var lbFlash = document.getElementById("lbflash");
var lbPrev = document.getElementById("lbprev");
var lbNext = document.getElementById("lbnext");
var current = -1;
var slideOn = false;
var slideTimer = null;
var lastFocus = null;

// A clip advances the slideshow when it ENDS. Browsers refuse to autoplay
// audible media until the viewer has interacted with the page, so a refused
// play would leave the slideshow parked on a clip that will never end: fall
// back to the ordinary timer when that happens.
function playOrFallBack(el){
  var p = el.play();
  if (!p || !p.catch) return;
  p.catch(function(){
    if (!slideOn || slideTimer !== null) return;
    slideTimer = setTimeout(function(){ step(1); }, SLIDE_MS);
  });
}

function stageMedia(it){
  var el;
  if (it.k === "video") {
    el = document.createElement("video");
    el.src = it.v;
    el.controls = true;
    el.autoplay = true;
    el.setAttribute("playsinline", "");
    if (it.t) el.poster = it.t;
    el.addEventListener("ended", function(){ if (slideOn) step(1); });
    playOrFallBack(el);
  } else if (it.k === "audio") {
    el = document.createElement("div");
    el.className = "pane";
    el.innerHTML = (it.t ? '<img src="' + esc(it.t) + '" alt="">' : '<div>' + NOTE_SVG + '</div>') +
                   '<div>' + esc(it.n) + '</div>' +
                   '<audio controls autoplay src="' + esc(it.v) + '"></audio>';
    var au = el.querySelector("audio");
    if (au) {
      au.addEventListener("ended", function(){ if (slideOn) step(1); });
      playOrFallBack(au);
    }
  } else {
    el = document.createElement("img");
    el.src = it.v;
    el.alt = it.n;
    el.addEventListener("click", function(ev){
      ev.stopPropagation();
      el.classList.toggle("zoom");
    });
  }
  return el;
}

function show(i, hashMode){
  if (i < 0 || i >= state.shown.length) return;
  current = i;
  var it = state.shown[i];
  stage.innerHTML = "";
  stage.appendChild(stageMedia(it));

  lbName.textContent = it.n;
  lbCount.textContent = (i + 1) + " / " + state.shown.length;
  var bits = [];
  var d = dateOf(it);
  if (d) bits.push(fmtDate(d));
  if (it.w > 0 && it.h > 0) bits.push(it.w + " x " + it.h);
  if (it.ms > 0) bits.push(fmtDur(it.ms));
  bits.push(fmtSize(it.z));
  lbMeta.textContent = bits.join("  ·  ");
  lbDown.setAttribute("href", it.d);
  var single = state.shown.length < 2;
  lbPrev.classList.toggle("hide", single);
  lbNext.classList.toggle("hide", single);

  // The lightbox is ONE history entry, replaced as you move: arrowing through
  // 200 photos must not cost 200 presses of Back to leave.
  if (hashMode === "push") history.pushState({lb: 1}, "", "#" + it.s);
  else if (hashMode === "replace") history.replaceState({lb: 1}, "", "#" + it.s);

  preload(i + 1);
  preload(i - 1);
  armSlide();
}

function preload(i){
  if (i < 0 || i >= state.shown.length) return;
  var it = state.shown[i];
  if (it.k !== "photo" || it.pd) return;
  var img = new Image();
  img.src = it.v;
}

function openAt(i, hashMode){
  if (i < 0 || i >= state.shown.length || state.shown[i].pd) return;
  if (!lb.classList.contains("hide") && hashMode === "push") hashMode = "replace";
  lastFocus = document.activeElement;
  lb.classList.remove("hide");
  document.documentElement.classList.add("lbopen");
  show(i, hashMode);
  lb.focus();
}

function close(fromPop){
  if (lb.classList.contains("hide")) return;
  stopSlide();
  // Where the reader actually IS, which is not where they came in: after
  // arrowing through a gallery full screen, the cursor belongs on the picture
  // that was on screen, not on the tile that opened the lightbox.
  var landed = current;
  stage.innerHTML = "";
  lb.classList.add("hide");
  document.documentElement.classList.remove("lbopen");
  current = -1;
  if (landed >= 0) focusTileAt(landed);
  else if (lastFocus && lastFocus.focus) lastFocus.focus();
  if (!fromPop && history.state && history.state.lb) history.back();
}

function step(d){
  if (state.shown.length === 0) return;
  var next = current + d;
  if (next < 0) next = state.shown.length - 1;
  if (next >= state.shown.length) next = 0;
  show(next, "replace");
}

function indexOfSlug(slug){
  for (var i = 0; i < state.shown.length; i++) if (state.shown[i].s === slug) return i;
  return -1;
}

function flash(msg){
  lbFlash.textContent = msg;
  lbFlash.classList.add("on");
  setTimeout(function(){ lbFlash.classList.remove("on"); }, 1300);
}

function armSlide(){
  if (slideTimer !== null) { clearTimeout(slideTimer); slideTimer = null; }
  if (!slideOn) return;
  var it = state.shown[current];
  // A clip advances when it ENDS, not on a clock: cutting a video off
  // mid-sentence is not a slideshow.
  if (it && (it.k === "video" || it.k === "audio")) return;
  slideTimer = setTimeout(function(){ step(1); }, SLIDE_MS);
}

function startSlide(){
  slideOn = true;
  lbPlay.setAttribute("aria-pressed", "true");
  lbPlay.setAttribute("title", "Stop slideshow");
  lbPlay.setAttribute("aria-label", "Stop slideshow");
  armSlide();
}

function stopSlide(){
  slideOn = false;
  if (slideTimer !== null) { clearTimeout(slideTimer); slideTimer = null; }
  lbPlay.setAttribute("aria-pressed", "false");
  lbPlay.setAttribute("title", "Slideshow");
  lbPlay.setAttribute("aria-label", "Slideshow");
}

/* ---------- the grid cursor ---------- */

/* The grid is walked with the arrows and opened with Space, so a gallery
   works without a mouse. FOCUS is the cursor rather than a class of our own:
   the tiles are already links, so the browser gives them the ring, the tab
   order and the accessible name, and the lightbox's close (which restores
   focus) puts the cursor back on the picture that was being looked at. */

/* The tiles in render order. Cached because the cursor asks for them several
   times per keypress and a gallery holds thousands: the set only changes when
   render() rebuilds the grid, which is where it is refreshed. */
var tileList = [];

function tiles(){ return tileList; }

function focusedTile(){
  var el = document.activeElement;
  return el && el.classList && el.classList.contains("tile") ? el : null;
}

function focusTileAt(i){
  var all = tiles();
  if (i < 0 || i >= all.length) return;
  // preventScroll, then scrollIntoView: focus() scrolls on its own terms, and
  // "nearest" is what keeps the row being read where it is (a tile already on
  // screen does not move at all). Letting both scroll costs two layouts and
  // the wrong one wins.
  all[i].focus({preventScroll: true});
  if (all[i].scrollIntoView) all[i].scrollIntoView({block: "nearest"});
}

/* The tile one visual row up or down. The rows are ragged (each tile keeps
   its own aspect, and a date heading can sit between two of them), so the
   neighbour is found by geometry rather than by counting columns: the nearest
   row in that direction, then the tile in it whose centre is closest. */
function rowNeighbour(from, dir){
  var all = tiles(), r = from.getBoundingClientRect();
  var mid = (r.left + r.right) / 2, row = null, best = -1, bestDx = 0;
  // Tiles are in reading order and rows stack downward, so only the tiles on
  // the far side of this one can be in the next row: the walk starts at the
  // neighbour and stops once it is past that row. One rect per tile examined,
  // and on a large gallery that is a row's worth rather than the whole set.
  var start = parseInt(from.getAttribute("data-i"), 10) + dir;
  for (var i = start; i >= 0 && i < all.length; i += dir) {
    var q = all[i].getBoundingClientRect();
    if (dir > 0 ? q.top <= r.top + 1 : q.top >= r.top - 1) continue;
    if (row === null) row = q.top;
    else if (Math.abs(q.top - row) > 1) break;
    var dx = Math.abs((q.left + q.right) / 2 - mid);
    if (best < 0 || dx < bestDx) { best = i; bestDx = dx; }
  }
  return best;
}

function isSpace(key){ return key === " " || key === "Spacebar"; }

/* A key meant for the search box or the sort menu is theirs. */
function typing(el){
  if (!el || !el.tagName) return false;
  return el.tagName === "INPUT" || el.tagName === "SELECT" || el.tagName === "TEXTAREA";
}

/* Along the grid in reading order. It CLAMPS rather than wrapping: the
   lightbox is a carousel and wraps, but a cursor that jumps from the last
   tile back to the first loses the reader's place. */
/* The keys the grid answers. Tested before anything is collected: every other
   keystroke that reaches the document while a tile has focus would otherwise
   pay for the lookup and get nothing for it. */
function gridKey(ev){
  if (ev.key.indexOf("Arrow") !== 0 && ev.key !== "Home" && ev.key !== "End"
      && !isSpace(ev.key) && ev.key !== "Enter") return;
  var n = tiles().length;
  if (n === 0) return;
  var cur = focusedTile();
  if (!cur) {
    // The first arrow enters the grid, so the keyboard is reachable without
    // tabbing to a tile first.
    if (ev.key.indexOf("Arrow") === 0) { ev.preventDefault(); focusTileAt(0); }
    return;
  }
  var i = parseInt(cur.getAttribute("data-i"), 10);
  if (isNaN(i)) return;
  if (ev.key === "ArrowRight") { ev.preventDefault(); focusTileAt(Math.min(i + 1, n - 1)); }
  else if (ev.key === "ArrowLeft") { ev.preventDefault(); focusTileAt(Math.max(i - 1, 0)); }
  else if (ev.key === "ArrowDown") { ev.preventDefault(); focusTileAt(rowNeighbour(cur, 1)); }
  else if (ev.key === "ArrowUp") { ev.preventDefault(); focusTileAt(rowNeighbour(cur, -1)); }
  else if (ev.key === "Home") { ev.preventDefault(); focusTileAt(0); }
  else if (ev.key === "End") { ev.preventDefault(); focusTileAt(n - 1); }
  else if (isSpace(ev.key) || ev.key === "Enter") { ev.preventDefault(); openAt(i, "push"); }
}

/* ---------- wiring ---------- */

groupsEl.addEventListener("click", function(ev){
  var t = ev.target;
  while (t && t !== groupsEl && !(t.classList && t.classList.contains("tile"))) t = t.parentNode;
  if (!t || t === groupsEl) return;
  var i = parseInt(t.getAttribute("data-i"), 10);
  if (isNaN(i)) return;
  ev.preventDefault();
  openAt(i, "push");
});

chipsEl.addEventListener("click", function(ev){
  var t = ev.target;
  while (t && t !== chipsEl && !(t.classList && t.classList.contains("chip"))) t = t.parentNode;
  if (!t || t === chipsEl) return;
  state.kind = t.getAttribute("data-k");
  render();
});

var qTimer = null;
function applyQuery(){
  state.q = lower(qEl.value.trim());
  render();
}
qEl.addEventListener("input", function(){
  clearTimeout(qTimer);
  qTimer = setTimeout(applyQuery, 120);
});
qEl.addEventListener("search", applyQuery);

sortEl.addEventListener("change", function(){
  state.sort = sortEl.value;
  render();
});

var wasNarrow = window.innerWidth < NARROW_AT;
var resizeTimer = null;
window.addEventListener("resize", function(){
  // Flexbox justifies every other resize by itself. Only crossing the
  // breakpoint changes a number the script computed.
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(function(){
    var narrow = window.innerWidth < NARROW_AT;
    if (narrow === wasNarrow) return;
    wasNarrow = narrow;
    render();
  }, 150);
});

densEl.addEventListener("click", function(){
  state.dens = (state.dens + 1) % densities().length;
  render();
});

lbPrev.addEventListener("click", function(ev){ ev.stopPropagation(); stopSlide(); step(-1); });
lbNext.addEventListener("click", function(ev){ ev.stopPropagation(); stopSlide(); step(1); });
document.getElementById("lbclose").addEventListener("click", function(){ close(false); });
lbPlay.addEventListener("click", function(){
  if (slideOn) stopSlide(); else startSlide();
});
lbCopy.addEventListener("click", function(){
  var it = state.shown[current];
  if (!it) return;
  var url = location.origin + location.pathname + location.search + "#" + it.s;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(url).then(function(){ flash("Link copied"); },
                                           function(){ flash("Could not copy"); });
  } else {
    flash("Could not copy");
  }
});

stage.addEventListener("click", function(ev){
  if (ev.target === stage) close(false);
});

document.addEventListener("keydown", function(ev){
  if (lb.classList.contains("hide")) {
    if (typing(document.activeElement)) return;
    if (ev.key === "/" && !qEl.classList.contains("hide")) {
      ev.preventDefault();
      qEl.focus();
      return;
    }
    gridKey(ev);
    return;
  }
  // Space opened it, so Space closes it. That costs the video element its
  // native play/pause on the same key, which is the trade the one-key
  // open-and-close is worth: the controls and click-to-play still toggle it.
  if (ev.key === "Escape" || isSpace(ev.key)) { ev.preventDefault(); close(false); }
  else if (ev.key === "ArrowRight") { ev.preventDefault(); stopSlide(); step(1); }
  else if (ev.key === "ArrowLeft") { ev.preventDefault(); stopSlide(); step(-1); }
  else if (ev.key === "Home") { ev.preventDefault(); stopSlide(); show(0, "replace"); }
  else if (ev.key === "End") { ev.preventDefault(); stopSlide(); show(state.shown.length - 1, "replace"); }
});

/* Touch: swipe across to move, swipe down to close. Bound on the stage and
   passive, so the browser keeps pinch-zoom and the media controls keep their
   own gestures. */
var tx = 0, ty = 0, tracking = false;
stage.addEventListener("touchstart", function(ev){
  tracking = ev.touches.length === 1;
  if (!tracking) return;
  tx = ev.touches[0].clientX;
  ty = ev.touches[0].clientY;
}, {passive: true});
stage.addEventListener("touchend", function(ev){
  if (!tracking || !ev.changedTouches.length) return;
  tracking = false;
  var dx = ev.changedTouches[0].clientX - tx;
  var dy = ev.changedTouches[0].clientY - ty;
  if (Math.abs(dx) > 55 && Math.abs(dx) > Math.abs(dy)) {
    stopSlide();
    step(dx < 0 ? 1 : -1);
  } else if (dy > 90 && Math.abs(dy) > Math.abs(dx)) {
    close(false);
  }
}, {passive: true});

window.addEventListener("popstate", function(){
  var slug = location.hash.replace("#", "");
  if (!slug) { close(true); return; }
  var i = indexOfSlug(slug);
  if (i < 0) { close(true); return; }
  if (lb.classList.contains("hide")) openAt(i, "none"); else show(i, "none");
});

/* ---------- boot ---------- */

function anyTaken(){
  for (var i = 0; i < ITEMS.length; i++) if (ITEMS[i].ta) return true;
  return false;
}

// A phone album wants time order; a folder of renders wants its filenames.
state.sort = anyTaken() ? "date-desc" : "name-asc";
sortEl.value = state.sort;

var total = subEl.textContent.split("·").pop().trim();
var c0 = counts(), parts = [];
for (var ki = 0; ki < KINDS.length; ki++) {
  var kk = KINDS[ki];
  if (!c0[kk]) continue;
  parts.push(c0[kk] + " " + (c0[kk] === 1 ? ONE[kk] : lower(LABELS[kk])));
}
if (parts.length) subEl.textContent = parts.join(", ") + "  ·  " + total;

render();

var startSlug = location.hash.replace("#", "");
if (startSlug) {
  var si = indexOfSlug(startSlug);
  if (si >= 0) openAt(si, "replace");
}
})();
</script>
{{if .AnyPending}}<script>
(function(){
var id = document.getElementById("data").getAttribute("data-share");
function tick(){
  fetch("/share/" + id + "/status", {cache: "no-store"}).then(function(res){
    if (res.status === 404 || res.status === 401) { location.reload(); return null; }
    return res.json();
  }).then(function(st){
    if (st && st.complete) { location.reload(); return; }
    setTimeout(tick, 2000);
  }).catch(function(){ setTimeout(tick, 2000); });
}
tick();
})();
</script>{{end}}
</body>
</html>`))
