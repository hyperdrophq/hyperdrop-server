package api

import "html/template"

// receiveData is what the /req/{id} upload page renders: page copy only,
// never the request's content. The uploader sees their own session's
// progress and nothing anyone else sent (blind drop).
type receiveData struct {
	ID     string
	Name   string
	Note   string
	Closed bool
}

// receiveTmpl is the public upload page: inline CSS and vanilla JS like
// every other public page (no assets on disk, no external resources).
// Uploads are sequential XHR PUTs, XHR because fetch exposes no upload
// progress. The PUT URL is built absolute from the request id: the page
// URL /req/{id} has no trailing slash, so a relative "files/x" would
// resolve outside the request.
var receiveTmpl = template.Must(template.New("receive").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Name}}</title>
<style>
:root { --ink:#1D1D1F; --paper:#FFFFFF; --muted:#6E6E73; --hairline:#E5E5EA;
        --indigo:#6B52F2; --sky:#1CADF8; --ok:#34A853; --bad:#D93025; }
@media (prefers-color-scheme: dark) {
  :root { --ink:#F5F5F7; --paper:#1C1C1E; --muted:#98989D; --hairline:#3A3A3C; }
}
* { box-sizing: border-box; }
body { margin:0; background:var(--paper); color:var(--ink);
       font:16px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
main { max-width:560px; margin:0 auto; padding:48px 20px 60px; }
h1 { font-size:22px; margin:0 0 6px; }
.note { color:var(--muted); margin:0 0 26px; white-space:pre-line; }
.closed { border:1px solid var(--hairline); border-radius:12px; padding:28px 22px;
          text-align:center; color:var(--muted); }
#zone { border:2px dashed var(--hairline); border-radius:14px; padding:44px 20px;
        text-align:center; color:var(--muted); cursor:pointer; transition:border-color .15s; }
#zone.hot { border-color:var(--indigo); color:var(--ink); }
#zone strong { display:block; color:var(--ink); font-size:17px; margin-bottom:4px; }
#rows { margin-top:18px; }
.row { display:flex; align-items:center; gap:12px; padding:10px 2px;
       border-bottom:1px solid var(--hairline); font-size:14px; }
.row .fn { flex:1; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.row .st { color:var(--muted); flex-shrink:0; min-width:64px; text-align:right; }
.row .st.ok { color:var(--ok); }
.row .st.bad { color:var(--bad); }
.bar { width:110px; height:5px; border-radius:3px; background:var(--hairline);
       overflow:hidden; flex-shrink:0; }
.bar i { display:block; height:100%; width:0; background:var(--sky); }
footer { margin-top:34px; color:var(--muted); font-size:12px; text-align:center; }
</style>
</head>
<body>
<main>
<h1>{{.Name}}</h1>
{{if .Note}}<p class="note">{{.Note}}</p>{{end}}
{{if .Closed}}
<div class="closed">This request is no longer accepting files.</div>
{{else}}
<div id="zone">
  <strong>Drop files here</strong>
  or click to choose
</div>
<input id="pick" type="file" multiple hidden>
<div id="rows"></div>
{{end}}
<footer>Powered by HyperDrop. Files go directly to the person who sent this link.</footer>
</main>
{{if not .Closed}}
<script>
"use strict";
var REQ = "{{.ID}}";
var zone = document.getElementById("zone");
var pick = document.getElementById("pick");
var rows = document.getElementById("rows");
var queue = [], busy = false;

zone.addEventListener("click", function () { pick.click(); });
pick.addEventListener("change", function () { addFiles(pick.files); pick.value = ""; });
zone.addEventListener("dragover", function (e) { e.preventDefault(); zone.classList.add("hot"); });
zone.addEventListener("dragleave", function () { zone.classList.remove("hot"); });
zone.addEventListener("drop", function (e) {
  e.preventDefault(); zone.classList.remove("hot");
  addFiles(e.dataTransfer.files);
});

function addFiles(list) {
  for (var i = 0; i < list.length; i++) {
    var f = list[i];
    var row = document.createElement("div");
    row.className = "row";
    var fn = document.createElement("span"); fn.className = "fn"; fn.textContent = f.name;
    var bar = document.createElement("span"); bar.className = "bar";
    var fill = document.createElement("i"); bar.appendChild(fill);
    var st = document.createElement("span"); st.className = "st"; st.textContent = "waiting";
    row.appendChild(fn); row.appendChild(bar); row.appendChild(st);
    rows.appendChild(row);
    queue.push({ file: f, fill: fill, st: st });
  }
  pump();
}

function pump() {
  if (busy || queue.length === 0) return;
  busy = true;
  var job = queue.shift();
  var xhr = new XMLHttpRequest();
  xhr.open("PUT", "/req/" + REQ + "/files/" + encodeURIComponent(job.file.name));
  xhr.upload.onprogress = function (e) {
    if (e.lengthComputable) {
      job.fill.style.width = Math.round(e.loaded * 100 / e.total) + "%";
      job.st.textContent = Math.round(e.loaded * 100 / e.total) + "%";
    }
  };
  xhr.onload = function () {
    if (xhr.status === 201) {
      job.fill.style.width = "100%";
      job.st.textContent = "done"; job.st.className = "st ok";
    } else {
      job.st.className = "st bad";
      if (xhr.status === 401) {
        job.st.textContent = "reload page";
      } else if (xhr.status === 403) {
        job.st.textContent = "closed";
      } else {
        var msg = "failed";
        try { msg = JSON.parse(xhr.responseText).error || msg; } catch (e) {}
        job.st.textContent = msg;
        job.st.title = msg;
      }
    }
    busy = false; pump();
  };
  xhr.onerror = function () {
    job.st.textContent = "failed"; job.st.className = "st bad";
    busy = false; pump();
  };
  job.st.textContent = "0%";
  xhr.send(job.file);
}
</script>
{{end}}
</body>
</html>
`))
